import fs from "fs";
import path from "path";
import { BranchDependencyDiff, RepositorySbom } from "./types.js";

export interface SerializeOptions {
  outDir: string;
  flatten?: boolean; // if true, use repo-replaced-with-dash.json
}

export function writeAll(sboms: RepositorySbom[], { outDir, flatten = false }: SerializeOptions) {
  for (const s of sboms) {
    writeOne(s, { outDir, flatten });
  }
}

export function writeOne(sbom: RepositorySbom, { outDir, flatten = false }: SerializeOptions) {
  assertCacheable(sbom);
  const filePath = cacheFilePath(outDir, sbom.repo, flatten);
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  atomicWriteFile(filePath, JSON.stringify(prepareForWrite(sbom), null, 2));
}

export function resolveCacheScope(outDir: string, scope?: string): string {
  if (!scope) return outDir;
  return resolveCaseInsensitivePath(outDir, cacheSegments(scope, false));
}

function cacheFilePath(outDir: string, repo: string, flatten: boolean): string {
  const segments = repoSegments(repo);
  if (flatten) {
    const expected = `${segments.join("-").toLowerCase()}.json`;
    const existing = findCaseInsensitiveEntry(outDir, expected);
    return path.join(outDir, existing ?? expected);
  }
  return path.join(resolveCaseInsensitivePath(outDir, segments), "sbom.json");
}

function repoSegments(repo: string): string[] {
  return cacheSegments(repo, true);
}

function cacheSegments(scope: string, requireRepo: boolean): string[] {
  const segments = scope.split("/");
  if ((requireRepo && segments.length !== 2) || (!requireRepo && (segments.length < 1 || segments.length > 2)) ||
      segments.some(segment => !segment || segment === "." || segment === ".." || segment.includes("\\"))) {
    throw new Error(`Invalid repository cache key: ${scope}`);
  }
  return segments;
}

function resolveCaseInsensitivePath(base: string, segments: string[]): string {
  let current = base;
  for (const segment of segments) {
    const canonical = segment.toLowerCase();
    const existing = findCaseInsensitiveEntry(current, canonical, true);
    current = path.join(current, existing ?? canonical);
  }
  return current;
}

function findCaseInsensitiveEntry(dir: string, expected: string, directoriesOnly = false): string | undefined {
  if (!fs.existsSync(dir)) return undefined;
  const match = fs.readdirSync(dir, { withFileTypes: true }).find(entry =>
    (!directoriesOnly || entry.isDirectory()) && entry.name.toLowerCase() === expected.toLowerCase()
  );
  return match?.name;
}

function atomicWriteFile(filePath: string, contents: string) {
  const tempPath = `${filePath}.${process.pid}.${Date.now()}.${Math.random().toString(16).slice(2)}.tmp`;
  try {
    fs.writeFileSync(tempPath, contents, "utf8");
    fs.renameSync(tempPath, filePath);
  } catch (error) {
    try { fs.unlinkSync(tempPath); } catch { /* temporary file may not exist */ }
    throw error;
  }
}

function assertCacheable(sbom: RepositorySbom) {
  if (sbom.error) throw new Error(`Refusing to cache failed SBOM for ${sbom.repo}`);
  if (!sbom.sbom || typeof sbom.sbom.spdxVersion !== "string" || !Array.isArray(sbom.sbom.packages) || !Array.isArray(sbom.packages)) {
    throw new Error(`Refusing to cache invalid SPDX SBOM for ${sbom.repo}`);
  }
}

export interface ReadOptions {
  /** Treat directory as flattened (owner-repo.json). */
  flatten?: boolean;
  /** Log parse errors (filename + message). */
  logParseErrors?: boolean;
  /** Stop after reading this many valid SBOMs (safety for huge trees). */
  maxFiles?: number;
}

/**
 * Read all serialized SBOMs below a directory.
 * Modes:
 *  - Hierarchical (default): recurse and only accept files named exactly `sbom.json` (tightened from previous any *.json behavior).
 *  - Flattened: do not recurse; accept top-level *.json where filename (without extension) contains at least one dash (owner-repo convention).
 */
export function readAll(dir: string, opts: ReadOptions = {}): RepositorySbom[] {
  const { flatten = false, logParseErrors = false, maxFiles } = opts;
  const results = new Map<string, RepositorySbom>();
  if (!fs.existsSync(dir)) throw new Error(`Directory not found: ${dir}`);

  const pushIfValid = (filePath: string) => {
    try {
      const raw = fs.readFileSync(filePath, "utf8");
      const obj = reviveAfterRead(JSON.parse(raw) as unknown);
      if (isRecord(obj) && typeof obj.repo === "string" && Array.isArray(obj.packages)) {
        const sbom = obj as unknown as RepositorySbom;
        const key = sbom.repo.toLowerCase();
        const existing = results.get(key);
        if (!existing || Date.parse(sbom.retrievedAt) > Date.parse(existing.retrievedAt)) results.set(key, sbom);
      }
    } catch (e) {
      if (logParseErrors) {
        // eslint-disable-next-line no-console
        console.warn(`Skipping malformed SBOM JSON ${filePath}: ${(e as Error).message}`);
      }
    }
  };

  if (flatten) {
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    for (const ent of entries) {
      if (!ent.isFile()) continue;
      if (!ent.name.endsWith('.json')) continue;
      // Require at least one dash to loosely match owner-repo.json (avoid pulling unrelated JSON)
      const baseName = ent.name.slice(0, -5); // remove .json
      if (!baseName.includes('-')) continue;
      pushIfValid(path.join(dir, ent.name));
      if (maxFiles && results.size >= maxFiles) break;
    }
  } else {
    const visit = (current: string) => {
      const stat = fs.statSync(current);
      if (stat.isDirectory()) {
        const entries = fs.readdirSync(current);
        for (const e of entries) {
          visit(path.join(current, e));
          if (maxFiles && results.size >= maxFiles) return; // early exit
        }
      } else if (stat.isFile()) {
        const base = path.basename(current);
        if (base === "sbom.json") {
          pushIfValid(current);
        }
      }
    };
    visit(dir);
  }
  return Array.from(results.values());
}

// Convert Maps to plain serializable structures before JSON.stringify
function prepareForWrite(sbom: RepositorySbom): unknown {
  const clone: Record<string, unknown> = { ...sbom };
  if (sbom.branchDiffs instanceof Map) {
    // store as array of diff objects for backward compatibility
    clone.branchDiffs = Array.from(sbom.branchDiffs.values());
  }
  return clone;
}

// Convert array representations back into Maps after JSON.parse
function reviveAfterRead(value: unknown): unknown {
  if (!isRecord(value)) return value;
  if (Array.isArray(value.branchDiffs)) {
    const map = new Map<string, BranchDependencyDiff>();
    for (const diff of value.branchDiffs) {
      if (isRecord(diff) && typeof diff.head === "string") {
        map.set(diff.head, diff as unknown as BranchDependencyDiff);
      }
    }
    value.branchDiffs = map;
  }
  return value;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

import type {
  RepositorySbom,
  SbomChecksum,
  SbomExternalRef,
  SbomRelationship,
  SbomSpdxPackage
} from "./types.js";

type UnknownRecord = Record<string, unknown>;

export function canonicalizeRepositorySbom(input: RepositorySbom): RepositorySbom {
  const output = cloneValue(input) as RepositorySbom;

  output.packages = sortBy(output.packages, pkg => [pkg.purl, pkg.type, pkg.name, pkg.version]);

  if (output.sbom) {
    if (Array.isArray(output.sbom.packages)) {
      output.sbom.packages = output.sbom.packages.map(canonicalizeSpdxPackage);
      output.sbom.packages = sortBy(output.sbom.packages, pkg => [
        packagePurl(pkg), pkg.SPDXID, pkg.name, pkg.version
      ]);
    }
    if (Array.isArray(output.sbom.relationships)) {
      output.sbom.relationships = sortBy(output.sbom.relationships, relationshipKeys);
    }
    if (Array.isArray(output.sbom.creationInfo?.creators)) {
      output.sbom.creationInfo.creators = [...output.sbom.creationInfo.creators].sort(compareText);
    }
    if (Array.isArray(output.sbom.documentDescribes)) {
      output.sbom.documentDescribes = [...output.sbom.documentDescribes].sort(compareText);
    }
  }

  const serialized = output as unknown as UnknownRecord;
  if (Array.isArray(serialized.branchDiffs)) {
    serialized.branchDiffs = sortBy(serialized.branchDiffs, diff => {
      const record = isRecord(diff) ? diff : {};
      return [textValue(record.head) || textValue(record.branch)];
    });
  }

  return output;
}

export function compareText(a = "", b = ""): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function canonicalizeSpdxPackage(pkg: SbomSpdxPackage): SbomSpdxPackage {
  if (Array.isArray(pkg.externalRefs)) {
    pkg.externalRefs = sortBy(pkg.externalRefs, externalRefKeys);
  }
  if (Array.isArray(pkg.checksums)) {
    pkg.checksums = sortBy(pkg.checksums, checksumKeys);
  }
  return pkg;
}

function packagePurl(pkg: SbomSpdxPackage): string {
  return (pkg.externalRefs ?? [])
    .filter(ref => ref.referenceType?.toLowerCase() === "purl")
    .map(ref => ref.referenceLocator ?? "")
    .sort(compareText)
    .join("\u0000");
}

function externalRefKeys(ref: SbomExternalRef): Array<string | undefined> {
  return [ref.referenceCategory, ref.referenceType, ref.referenceLocator];
}

function checksumKeys(checksum: SbomChecksum): Array<string | undefined> {
  return [checksum.algorithm, checksum.checksumValue];
}

function relationshipKeys(relationship: SbomRelationship): Array<string | undefined> {
  return [relationship.spdxElementId, relationship.relationshipType, relationship.relatedSpdxElement];
}

function sortBy<T>(values: T[], keys: (value: T) => Array<string | undefined>): T[] {
  return [...values].sort((a, b) => {
    const aKeys = keys(a);
    const bKeys = keys(b);
    for (let index = 0; index < Math.max(aKeys.length, bKeys.length); index += 1) {
      const comparison = compareText(aKeys[index], bKeys[index]);
      if (comparison !== 0) return comparison;
    }
    return compareText(stableJson(a), stableJson(b));
  });
}

function stableJson(value: unknown): string {
  return JSON.stringify(sortObjectKeys(value)) ?? "";
}

function sortObjectKeys(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortObjectKeys);
  if (!isRecord(value)) return value;
  const sorted: UnknownRecord = {};
  for (const key of Object.keys(value).sort(compareText)) sorted[key] = sortObjectKeys(value[key]);
  return sorted;
}

function cloneValue(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(cloneValue);
  if (value instanceof Map) {
    return new Map(Array.from(value.entries(), ([key, entry]) => [key, cloneValue(entry)]));
  }
  if (!isRecord(value)) return value;
  const clone: UnknownRecord = {};
  for (const [key, entry] of Object.entries(value)) clone[key] = cloneValue(entry);
  return clone;
}

function textValue(value: unknown): string {
  return typeof value === "string" ? value : "";
}

function isRecord(value: unknown): value is UnknownRecord {
  return typeof value === "object" && value !== null;
}

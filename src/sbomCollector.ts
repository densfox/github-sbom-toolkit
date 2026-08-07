import { createOctokit } from "./octokit.js";
import type { RepositorySbom, CollectionSummary, CollectionFailure, CollectionFailureCategory, SbomPackage, Sbom, BranchDependencyDiff, DependencyReviewPackageChange } from "./types.js";
import * as semver from "semver";
import { readAll, resolveCacheScope, writeOne } from "./serialization.js";
import { submitSnapshotIfPossible } from "./componentSubmission.js";
// p-limit lacks bundled types in some versions; declare minimal shape
// eslint-disable-next-line @typescript-eslint/ban-ts-comment
// @ts-ignore
import pLimit from "p-limit";
import chalk from "chalk";
import crossFetch from "cross-fetch";
import fs from "fs";
import https from "https";

export interface CollectorOptions {
  token: string | undefined; // GitHub token with repo + security_events scope
  enterprise?: string; // Enterprise slug to enumerate orgs
  org?: string; // Single org alternative
  repo?: string; // Single repo alternative
  baseUrl?: string; // For GHES, EMU and Data Residency
  ghes?: boolean; // Is this a GHES instance?
  concurrency?: number; // parallel repo SBOM fetches
  includePrivate?: boolean;
  excludeArchived?: boolean; // skip archived repositories before SBOM collection
  delayMsBetweenRepos?: number;
  lightDelayMs?: number; // delay for lightweight (non-SBOM) requests
  sbomPollIntervalMs?: number; // initial delay between asynchronous SBOM status checks
  sbomPollTimeoutMs?: number; // maximum polling time for one repository
  sbomOverallTimeoutMs?: number; // maximum polling window for the whole collection
  loadFromDir?: string; // optional pre-existing serialized SBOM directory
  syncSboms?: boolean; // if true, fetch SBOMs from GitHub (requires token)
  autoEnableDependencyGraph?: boolean; // attempt to enable Dependency Graph if disabled
  showProgressBar?: boolean; // render a simple progress bar when fetching SBOMs
  suppressSecondaryRateLimitLogs?: boolean; // suppress secondary rate limit warning logs (so they don't break the progress bar)
  quiet?: boolean; // suppress non-error logging (does not affect progress bar)
  caBundlePath?: string; // path to PEM CA bundle for self-signed/internal certs
  includeBranches?: boolean; // when true, fetch SBOM for non-default branches
  branchLimit?: number; // limit number of branches per repo (excluding default)
  branchDiffBase?: string; // override base branch for diffs (defaults to default branch)
  submitOnMissingSnapshot?: boolean; // run component detection submission when diff 404
  forceSubmission?: boolean; // always submit snapshot for branches prior to diff
  submitLanguages?: string[]; // limit submission to these languages
  componentDetectionBinPath?: string; // optional path to component-detection executable
  snapshotIngestionDelayMs?: number; // delay after snapshot submission to allow ingestion before dependency review (default: 1500ms)
  retryIngestionDelayMs?: number; // delay after snapshot submission before retrying dependency review on 404 (default: 3000ms)
}

interface ParsedQuery {
  raw: string;
  lower: string;
  isPrefixWildcard: boolean;
  exact?: string;
  type?: string;
  name?: string;
  versionConstraint?: string;
}

interface RepoMeta {
  name: string;
  pushed_at?: string;
  updated_at?: string;
  default_branch?: string;
  archived?: boolean;
}

interface RequestFailureMetadata {
  status?: number;
  retryCount?: number;
  timedOut?: boolean;
  samlRequired?: boolean;
  rateLimited?: boolean;
}

type DownloadRequestInit = RequestInit & { agent?: https.Agent };
type DownloadFetch = (input: string | URL, init?: DownloadRequestInit) => Promise<Response>;

export class SbomCollector {
  private octokit: ReturnType<typeof createOctokit> | undefined; // explicit type
  private opts: Required<CollectorOptions>;
  private sboms: RepositorySbom[] = [];
  private summary: CollectionSummary;
  private baselineMap: Map<string, RepositorySbom> = new Map();
  private decisions: Record<string, string> = {}; // repo -> reason
  private sbomOverallDeadline?: number;
  private downloadFetch: DownloadFetch = crossFetch as unknown as DownloadFetch;
  private downloadAgent?: https.Agent;

  constructor(options: CollectorOptions) {
    if (!options.loadFromDir && !options.enterprise && !options.org && !options.repo) {
      throw new Error("One of enterprise/org/repo or loadFromDir must be specified");
    }
    // Validate repo format if provided
    if (options.repo) {
      if (typeof options.repo !== "string" || !options.repo.includes("/")) {
        throw new Error('If specifying "repo", it must be in the format "org/repo".');
      }
      const [orgPart, repoPart] = options.repo.split("/");
      if (!orgPart || !repoPart) {
        throw new Error('If specifying "repo", it must be in the format "org/repo" with both parts non-empty.');
      }
    }
    // Spread user options first then apply defaults via nullish coalescing so that
    // passing undefined does not erase defaults
    const o = { ...options };
    this.opts = {
      token: o.token,
      enterprise: o.enterprise,
      ghes: o.ghes ?? false,
      org: o.org,
      repo: o.repo,
      baseUrl: o.baseUrl,
      concurrency: o.concurrency ?? 5,
      includePrivate: o.includePrivate ?? true,
      excludeArchived: o.excludeArchived ?? false,
      delayMsBetweenRepos: o.delayMsBetweenRepos ?? 5000,
      lightDelayMs: o.lightDelayMs ?? 500,
      sbomPollIntervalMs: o.sbomPollIntervalMs ?? 1000,
      sbomPollTimeoutMs: o.sbomPollTimeoutMs ?? 120_000,
      sbomOverallTimeoutMs: o.sbomOverallTimeoutMs ?? 1_800_000,
      loadFromDir: o.loadFromDir,
      syncSboms: o.syncSboms ?? false,
      autoEnableDependencyGraph: o.autoEnableDependencyGraph ?? true,
      showProgressBar: o.showProgressBar ?? false,
      suppressSecondaryRateLimitLogs: o.suppressSecondaryRateLimitLogs ?? false,
      quiet: o.quiet ?? false,
      caBundlePath: o.caBundlePath,
      includeBranches: o.includeBranches ?? false,
      branchLimit: o.branchLimit,
      branchDiffBase: o.branchDiffBase,
      submitOnMissingSnapshot: o.submitOnMissingSnapshot ?? false,
      forceSubmission: o.forceSubmission ?? false,
      submitLanguages: o.submitLanguages ?? undefined,
      componentDetectionBinPath: o.componentDetectionBinPath,
      snapshotIngestionDelayMs: o.snapshotIngestionDelayMs ?? 1500,
      retryIngestionDelayMs: o.retryIngestionDelayMs ?? 3000
    } as Required<CollectorOptions>;

    if (this.opts.token) {
      this.octokit = createOctokit({
        token: this.opts.token,
        baseUrl: this.opts.baseUrl,
        suppressSecondaryRateLimitLogs: this.opts.suppressSecondaryRateLimitLogs || this.opts.quiet,
        onSecondaryRateLimitHit: () => {
          // Increase SBOM delay (delayMsBetweenRepos) by 10% each time to reduce pressure.
          const oldDelay = this.opts.delayMsBetweenRepos;
          const newDelay = Math.ceil(oldDelay * 1.1 + 1);
          this.opts.delayMsBetweenRepos = newDelay as unknown as typeof this.opts.delayMsBetweenRepos;
          if (!this.opts.quiet) {
            console.warn(chalk.yellow(`Adaptive backoff: increased SBOM delay from ${oldDelay}ms to ${newDelay}ms after secondary rate limit.`));
          }
        },
        caBundlePath: this.opts.caBundlePath
      });
    }

    this.summary = {
      enterprise: this.opts.enterprise,
      orgs: [],
      repositoryCount: 0,
      successCount: 0,
      failedCount: 0,
      skippedCount: 0,
      archivedSkippedCount: 0,
      failures: [],
      startedAt: new Date().toISOString()
    };

    if (this.opts.caBundlePath) {
      try {
        this.downloadAgent = new https.Agent({ ca: fs.readFileSync(this.opts.caBundlePath, "utf8") });
      } catch (error) {
        console.warn(`Failed to load CA bundle for SBOM downloads at ${this.opts.caBundlePath}: ${error instanceof Error ? error.message : String(error)}`);
      }
    }
  }

  getAllSboms(): RepositorySbom[] { return this.sboms; }
  getSummary(): CollectionSummary { return this.summary; }
  getDecisions(): Record<string, string> { return this.decisions; }

  async collect(): Promise<RepositorySbom[]> {
    // Offline mode: load from directory if provided
    if (this.opts.loadFromDir) {
      // find just the path for a single org or repo, if given
      const loadPath = resolveCacheScope(this.opts.loadFromDir, this.opts.org ?? this.opts.repo);

      if (!this.opts.quiet) process.stderr.write(chalk.blue(`Loading SBOMs from cache at ${loadPath}`) + "\n");

      try {
        this.sboms = readAll(loadPath);
      } catch (error) {
        console.error(chalk.yellow(`Didn't load any SBOMs from cache: ${error as Error}`));
      }

      this.summary.repositoryCount = this.sboms.length;
      this.summary.successCount = this.sboms.filter(s => !s.error).length;
      this.summary.failedCount = this.sboms.filter(s => !!s.error).length;
      this.summary.finishedAt = new Date().toISOString();

      for (const sbom of this.sboms) this.baselineMap.set(sbom.repo.toLowerCase(), sbom);

      // Derive org list if present
      const orgSet = new Set<string>();
      for (const s of this.sboms) orgSet.add(s.org);
      this.summary.orgs = Array.from(orgSet);
    }

    if (!this.opts.syncSboms) {
      return this.sboms;
    }

    // Online mode: fetch from GitHub
    if (!this.octokit && this.opts.syncSboms) {
      throw new Error("No Octokit instance; token may be missing");
    }

    if (this.opts.enterprise && !this.opts.quiet) {
      process.stderr.write(chalk.blue(`Getting list of organizations for enterprise ${this.opts.enterprise}`) + "\n");
    }

    this.summary.successCount = 0;
    this.summary.failedCount = 0;
    this.summary.skippedCount = 0;
    this.summary.archivedSkippedCount = 0;
    this.summary.repositoryCount = 0;
    this.summary.orgs = [];
    this.summary.failures = [];
    this.summary.startedAt = new Date().toISOString();
    delete this.summary.finishedAt;

    let orgs: string[];
    if (this.opts.org) {
      orgs = [this.opts.org];
    } else if (this.opts.enterprise) {
      try {
        orgs = await this.listEnterpriseOrgs(this.opts.enterprise, this.opts.ghes);
      } catch (error) {
        this.failDiscovery(`${this.opts.enterprise}/*`, error, `Failed to list organizations for enterprise ${this.opts.enterprise}`);
      }
    } else {
      orgs = [this.opts.repo.split("/")[0]];
    }
    this.summary.orgs = orgs;

    // Pre-list all repos if showing progress bar so we know the total upfront
    const orgRepoMap: Record<string, RepoMeta[]> = {};
    let totalRepos = 0;

    if (!this.opts.repo) {
      for (const org of orgs) {
        if (!this.opts.quiet) process.stderr.write(chalk.blue(`Listing repositories for org ${org}`) + "\n");
        if (this.opts.lightDelayMs) await new Promise(r => setTimeout(r, this.opts.lightDelayMs));
        let listedRepos: RepoMeta[];
        try {
          listedRepos = await this.listOrgRepos(org);
        } catch (error) {
          this.summary.repositoryCount = totalRepos;
          this.failDiscovery(`${org}/*`, error, `Failed to list repositories for org ${org}`);
        }
        const repos = this.filterArchivedRepos(org, listedRepos);
        orgRepoMap[org] = repos;
        totalRepos += repos.length;
      }
    } else {
      const [org, repoName] = this.opts.repo.split("/");
      this.summary.repositoryCount = 1;
      let repo: RepoMeta;
      try {
        repo = await this.getRepo(org, repoName);
      } catch (error) {
        this.failDiscovery(`${org}/${repoName}`, error, `Failed to get repository metadata for ${org}/${repoName}`);
      }
      const repos = this.filterArchivedRepos(org, [repo]);
      orgRepoMap[org] = repos;
      totalRepos = repos.length;
    }

    this.summary.repositoryCount = totalRepos;
    this.sbomOverallDeadline = this.opts.sbomOverallTimeoutMs > 0 ? Date.now() + this.opts.sbomOverallTimeoutMs : undefined;

    let processed = 0;
    let lastRender = 0;
    const renderBar = () => {
      if (!this.opts.showProgressBar) return;
      const now = Date.now();
      if (now - lastRender < 80) return; // throttle to ~12fps
      lastRender = now;
      const width = 30;
      const ratio = totalRepos === 0 ? 0 : processed / totalRepos;
      const filled = Math.round(ratio * width);
      const bar = `[${"#".repeat(filled).padEnd(width, "-")}] ${(ratio * 100).toFixed(1)}% (${processed}/${totalRepos})`;
      process.stdout.write(`\r${bar}`);
    };

    if (this.opts.showProgressBar && totalRepos > 0 && !this.opts.quiet) {
      process.stdout.write(chalk.blue(`Fetching SBOMs for ${orgs.length} org(s) / ${totalRepos} repositories...`) + "\n");
    }

    for (const org of orgs) {
      if (!this.opts.showProgressBar && !this.opts.quiet) {
        process.stderr.write(chalk.blue(`Collecting SBOMs for org ${org}`) + "\n");
      }
      const repos = orgRepoMap[org];
      const repoNames = new Set(repos.map(r => r.name.toLowerCase()));
      const limit = pLimit(this.opts.concurrency);
      let newSboms: RepositorySbom[] = [];

      const tasks = repos.map(repo => limit(async () => {
        const fullName = `${org}/${repo.name}`;
        const baseline = this.baselineMap.get(fullName.toLowerCase());
        let skipped = false;
        let refreshFailed = false;
        let fetched = false;
        let pendingCommitMeta: { sha?: string; date?: string } | undefined;
        if (baseline && baseline.repoPushedAt && repo.pushed_at) {
          try {
            if (new Date(repo.pushed_at) <= new Date(baseline.repoPushedAt)) {
              // repo pushed_at unchanged -> skip
              this.summary.skippedCount++;
              this.decisions[fullName] = `Skipping (no new pushes since last fetch)`;
              skipped = true;
            } else {
              // There have been pushes; refine by checking default branch head commit date
              if (repo.default_branch) {
                try {
                  if (this.opts.lightDelayMs) await new Promise(r => setTimeout(r, this.opts.lightDelayMs));
                  const commitResp = await this.octokit!.request("GET /repos/{owner}/{repo}/commits/{ref}", { owner: org, repo: repo.name, ref: repo.default_branch });
                  const commit = commitResp.data as { sha?: string; commit?: { author?: { date?: string }; committer?: { date?: string } } };
                  const commitDate = commit.commit?.committer?.date || commit.commit?.author?.date;
                  pendingCommitMeta = { sha: commit.sha, date: commitDate };
                  if (commitDate) {
                    const commitTime = new Date(commitDate).getTime();
                    const previousRetrieval = new Date(baseline.retrievedAt).getTime();
                    if (commitTime <= previousRetrieval) {
                      // Default branch head hasn't advanced since last SBOM retrieval -> skip
                      this.summary.skippedCount++;
                      this.decisions[fullName] = `Skipping (default branch commit not newer than previous SBOM: ${commitDate} <= ${baseline.retrievedAt})`;
                      skipped = true;
                    } else {
                      this.decisions[fullName] = `Fetching (default branch commit is newer: ${commitDate} > ${baseline.retrievedAt})`;
                    }
                  } else {
                    this.decisions[fullName] = `Fetching (commit date missing; pushes detected ${repo.pushed_at} > ${baseline.repoPushedAt})`;
                  }
                } catch (e) {
                  this.decisions[fullName] = `Fetching (failed to get default branch commit for refinement: ${(e as Error).message})`;
                }
              } else {
                this.decisions[fullName] = `Fetching (no default branch info to refine; pushes detected)`;
              }
            }
          } catch {
            this.decisions[fullName] = `Fetching because error comparing pushed_at (${baseline.repoPushedAt} / ${repo.pushed_at})`;
          }
        } else {
          this.decisions[fullName] = baseline ? `Fetching because of missing pushed_at (${baseline.repoPushedAt} / ${repo.pushed_at})` : "Fetching because no baseline";
        }

        let sbom: RepositorySbom | undefined = undefined;

        if (!skipped) {
          const res = await this.fetchSbom(org, repo.name, repo);
          fetched = true;
          if (this.opts.delayMsBetweenRepos) {
            await new Promise(r => setTimeout(r, this.opts.delayMsBetweenRepos));
          }
          if (pendingCommitMeta && !res.error) {
            res.defaultBranchCommitSha = pendingCommitMeta.sha;
            res.defaultBranchCommitDate = pendingCommitMeta.date;
          }
          if (res.error && baseline && !baseline.error) {
            refreshFailed = true;
            sbom = baseline;
            this.decisions[fullName] = `Refresh failed; preserving cached SBOM: ${res.error}`;
          } else {
            refreshFailed = !!res.error;
            sbom = res;
          }
        } else {
          sbom = baseline;
        }

        // Branch scanning (optional)
        if (!refreshFailed && this.opts.includeBranches && sbom && sbom.sbom) {

          console.debug(chalk.blue(`Scanning branches for ${fullName}...`));

          try {
            const branches = await this.listBranches(org, repo.name);

            if (this.opts.lightDelayMs) await new Promise(r => setTimeout(r, this.opts.lightDelayMs));

            const nonDefault = branches.filter(b => b.name !== sbom.defaultBranch);
            const limited = this.opts.branchLimit && this.opts.branchLimit > 0 ? nonDefault.slice(0, this.opts.branchLimit) : nonDefault;
            const branchDiffs: Map<string, BranchDependencyDiff> = new Map();
            for (const b of limited) {

              // get the commits, compare to the stored diff info. If the latest commit is newer, then fetch diff, otherwise skip
              const latestCommit = await this.getLatestCommit(org, repo.name, b.name);

              if (this.opts.lightDelayMs) await new Promise(r => setTimeout(r, this.opts.lightDelayMs));
              
              if (!latestCommit) {
                console.error(chalk.red(`Failed to get latest commit for ${fullName} branch ${b.name}.`));
                continue;
              }

              const existing = sbom.branchDiffs instanceof Map ? sbom.branchDiffs.get(b.name) : undefined;
              if (await this.isCommitNewer(latestCommit, existing) || this.opts.forceSubmission) {
                console.debug(chalk.green(`Fetching branch diff for ${fullName} branch ${b.name}...`));
              } else {
                console.debug(chalk.yellow(`Skipping branch diff for ${fullName} branch ${b.name} (no new commits).`));
                // keep existing diff
                if (existing) {
                  branchDiffs.set(b.name, existing);
                }
                continue;
              }

              const base = this.opts.branchDiffBase || sbom?.defaultBranch;
              if (!base) { console.error(chalk.red(`Cannot compute branch diff for ${fullName} branch ${b.name} because base branch is undefined.`)); continue; }

              // Optionally perform dependency submission up front for the branch
              if (this.opts.forceSubmission) {
                try {
                  console.debug(chalk.blue(`Force-submission enabled: submitting component snapshot for ${fullName} branch ${b.name}...`));
                  if (await submitSnapshotIfPossible({ octokit: this.octokit, owner: org, repo: repo.name, branch: b.name, languages: this.opts.submitLanguages, quiet: this.opts.quiet, componentDetectionBinPath: this.opts.componentDetectionBinPath })) {
                    // Brief delay to allow GitHub to ingest the submitted snapshot before attempting dependency review.
                    // This prevents race conditions where the review diff is requested before the snapshot is available.
                    await new Promise(r => setTimeout(r, this.opts.snapshotIngestionDelayMs));
                  }
                } catch (subErr) {
                  console.error(chalk.red(`Force submission failed for ${fullName} branch ${b.name}: ${(subErr as Error).message}`));
                }
              }
              const diff = await this.fetchDependencyReviewDiff(org, repo.name, base, b.name, 1, latestCommit);
              branchDiffs.set(b.name, diff);
            }
            if (branchDiffs.size) sbom.branchDiffs = branchDiffs;
          } catch (e) {
            // Non-fatal; annotate decision
            this.decisions[fullName] = (this.decisions[fullName] || "") + ` (branch scan error: ${(e as Error).message})`;
            console.debug((e as Error).message);
          }
        }

        // Write freshly fetched SBOM immediately if a cache directory is configured
        let cacheWriteFailed = false;
        if (fetched && !refreshFailed && sbom && !sbom.error && this.opts.loadFromDir && this.opts.syncSboms && this.opts.loadFromDir.length) {
          try {
            writeOne(sbom, { outDir: this.opts.loadFromDir });
          } catch (error) {
            cacheWriteFailed = true;
            const message = `Failed to write SBOM cache for ${fullName}: ${(error as Error).message}`;
            this.decisions[fullName] = message;
            this.recordFailure(fullName, error, "cache_write");
            console.error(chalk.red(message));
          }
        }

        if (!skipped) {
          if (!sbom || sbom.error || refreshFailed || cacheWriteFailed) this.summary.failedCount++;
          else this.summary.successCount++;
        }

        if (sbom) {
          newSboms.push(sbom);
        }
        processed++;
        renderBar();
      }));
      await Promise.all(tasks);

      newSboms = newSboms.filter(s => {
        const repoToCheck = s.repo.includes("/") ? s.repo.split("/")[1].toLowerCase() : s.repo.toLowerCase();
        return repoNames.has(repoToCheck);
      });
      this.sboms.push(...newSboms);
    }
    this.sboms = Array.from(new Map(this.sboms.map(sbom => [sbom.repo.toLowerCase(), sbom])).values());
    if (this.opts.showProgressBar) process.stdout.write("\n");
    this.summary.finishedAt = new Date().toISOString();

    return this.sboms;
  }

  private async getLatestCommit(org: string, repo: string, branch: string): Promise<{ sha?: string; commitDate?: string } | null> {
    if (!this.octokit) throw new Error("No Octokit instance");
    try {
      const resp = await this.octokit.request("GET /repos/{owner}/{repo}/commits", { owner: org, repo, sha: branch });

      await new Promise(r => setTimeout(r, this.opts.lightDelayMs));

      const commitSha = resp.data?.[0]?.sha;
      const commitDate = resp.data?.[0]?.commit?.author?.date;
      return { sha: commitSha, commitDate };
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      console.error(`Failed to get latest commit for ${org}/${repo} branch ${branch}: ${msg}`);
      return null;
    }
  }

  private async isCommitNewer(latestCommit: { sha?: string; commitDate?: string }, existingDiff?: BranchDependencyDiff): Promise<boolean> {
    if (!existingDiff || !existingDiff.latestCommitDate) {
      return true;
    }
    if (latestCommit.commitDate && existingDiff.latestCommitDate) {
      return new Date(latestCommit.commitDate) > new Date(existingDiff.latestCommitDate);
    }
    return false;
  }

  private async listEnterpriseOrgs(enterprise: string, ghes: boolean): Promise<string[]> {
    if (!this.octokit) throw new Error("No Octokit instance");
    interface Org { login: string }
    try {
      const orgs: string[] = [];
      const per_page = 100;
      let page = 1;
      let done = false;
      while (!done) {
        const resp = await this.octokit.request(ghes ? "GET /orgs" : "GET /enterprises/{enterprise}/orgs", { enterprise, per_page, page });
        const items = resp.data as unknown as Org[];
        for (const o of items) orgs.push(o.login);
        if (items.length < per_page) done = true; else page++;
      }
      return orgs;
    } catch (e) {
      throw this.withRequestMetadata(e, this.pluginRetryCount(e) ?? 0);
    }
  }

  private filterArchivedRepos(org: string, repos: RepoMeta[]): RepoMeta[] {
    if (!this.opts.excludeArchived) return repos;
    for (const repo of repos) {
      if (repo.archived) {
        this.summary.archivedSkippedCount++;
        this.decisions[`${org}/${repo.name}`] = "Skipping archived repository";
      }
    }
    return repos.filter(repo => !repo.archived);
  }

  private async listOrgRepos(org: string): Promise<RepoMeta[]> {
    if (!this.octokit) throw new Error("No Octokit instance");

    const repos: RepoMeta[] = [];
    const per_page = 100;
    let page = 1;
    let done = false;
    while (!done) {
      try {
        const resp = await this.octokit.request("GET /orgs/{org}/repos", { org, per_page, page, type: this.opts.includePrivate ? "all" : "public" });

        await new Promise(r => setTimeout(r, this.opts.lightDelayMs));

        const items = resp.data as RepoMeta[];
        for (const r of items) {
          repos.push({ name: r.name, pushed_at: r.pushed_at, updated_at: r.updated_at, default_branch: r.default_branch, archived: r.archived });
        }
        if (items.length < per_page) done = true; else page++;
      } catch (e) {
        throw this.withRequestMetadata(e, this.pluginRetryCount(e) ?? 0);
      }
    }
    return repos;
  }

  private async getRepo(org: string, repo: string): Promise<RepoMeta> {
    if (!this.octokit) throw new Error("No Octokit instance");

    try {
      const resp = await this.octokit.request("GET /repos/{owner}/{repo}", { owner: org, repo });

      await new Promise(r => setTimeout(r, this.opts.lightDelayMs));

      const data = resp.data as RepoMeta;
      return data;
    } catch (e) {
      throw this.withRequestMetadata(e, this.pluginRetryCount(e) ?? 0);
    }
  }

  private async fetchSbom(org: string, repo: string, repoMeta?: { pushed_at?: string; updated_at?: string; default_branch?: string }): Promise<RepositorySbom> {
    if (!this.octokit) throw new Error("No Octokit instance");

    const fullName = `${org}/${repo}`;
    try {
      const response = this.opts.ghes
        ? await this.fetchSbomSynchronously(org, repo)
        : await this.fetchSbomAsynchronously(org, repo);
      const sbomWrapper = this.normalizeSbomPayload(response.data);
      const packages: SbomPackage[] = sbomWrapper.sbom.packages ?? [];
      return {
        repo: fullName,
        org,
        enterprise: this.opts.enterprise,
        retrievedAt: new Date().toISOString(),
        sbom: sbomWrapper.sbom,
        packages,
        repoPushedAt: repoMeta?.pushed_at,
        repoUpdatedAt: repoMeta?.updated_at,
        defaultBranch: repoMeta?.default_branch,
        etag: this.headerValue(response.headers, "etag")
      };
    } catch (e) {
      const failure = this.recordFailure(fullName, e);
      const msg = this.sanitizedFailureMessage(failure.category, failure.httpStatus);
      return {
        repo: fullName,
        org,
        enterprise: this.opts.enterprise,
        retrievedAt: new Date().toISOString(),
        packages: [],
        error: msg,
        repoPushedAt: repoMeta?.pushed_at,
        repoUpdatedAt: repoMeta?.updated_at,
        defaultBranch: repoMeta?.default_branch
      };
    }
  }

  private async fetchSbomSynchronously(org: string, repo: string) {
    return await this.octokit!.request("GET /repos/{owner}/{repo}/dependency-graph/sbom", {
      owner: org,
      repo,
      headers: { Accept: "application/vnd.github+json" }
    });
  }

  private async fetchSbomAsynchronously(org: string, repo: string): Promise<{ data: unknown; headers: Record<string, string | number | undefined> }> {
    const headers = {
      Accept: "application/vnd.github+json",
      "X-GitHub-Api-Version": "2026-03-10"
    };
    const perRepoDeadline = this.opts.sbomPollTimeoutMs > 0 ? Date.now() + this.opts.sbomPollTimeoutMs : undefined;
    this.assertPollingDeadline(perRepoDeadline);
    const generation = await this.octokit!.request("GET /repos/{owner}/{repo}/dependency-graph/sbom/generate-report", {
      owner: org,
      repo,
      headers,
      request: { signal: this.deadlineSignal(perRepoDeadline) }
    });
    const sbomUrl = (generation.data as { sbom_url?: string })?.sbom_url;
    const sbomUuid = this.parseSbomUuid(sbomUrl);
    let attempt = 0;

    while (true) {
      this.assertPollingDeadline(perRepoDeadline, 0, attempt);
      let response;
      try {
        response = await this.octokit!.request("GET /repos/{owner}/{repo}/dependency-graph/sbom/fetch-report/{sbom_uuid}", {
          owner: org,
          repo,
          sbom_uuid: sbomUuid,
          headers,
          request: { signal: this.deadlineSignal(perRepoDeadline) }
        });
      } catch (error) {
        throw this.withRequestMetadata(error, attempt);
      }

      if (response.status === 202) {
        const delay = this.pollDelayMs(response.headers, attempt++);
        this.assertPollingDeadline(perRepoDeadline, delay, attempt);
        if (delay > 0) await new Promise(resolve => setTimeout(resolve, delay));
        continue;
      }

      if (response.status === 302) {
        const location = this.headerValue(response.headers, "location");
        if (!location) throw new Error("Completed SBOM report did not include a download location");
        return await this.downloadSbom(location, perRepoDeadline, attempt);
      }

      if (response.status === 200) {
        return {
          data: response.data,
          headers: response.headers as Record<string, string | number | undefined>
        };
      }

      throw this.requestFailure(`Unexpected SBOM report status ${response.status}`, response.status, attempt);
    }
  }

  private parseSbomUuid(sbomUrl: string | undefined): string {
    if (!sbomUrl) throw new Error("SBOM generation response did not include sbom_url");
    let parsed: URL;
    try {
      parsed = new URL(sbomUrl);
    } catch {
      throw new Error("SBOM generation response included an invalid sbom_url");
    }
    const match = parsed.pathname.match(/\/dependency-graph\/sbom\/fetch-report\/([^/]+)$/);
    if (!match?.[1]) throw new Error("SBOM generation response included an invalid report URL");
    return decodeURIComponent(match[1]);
  }

  private pollDelayMs(headers: unknown, attempt: number): number {
    const retryAfter = this.headerValue(headers, "retry-after");
    if (retryAfter) {
      const seconds = Number(retryAfter);
      if (Number.isFinite(seconds) && seconds >= 0) return seconds * 1000;
      const retryDate = Date.parse(retryAfter);
      if (Number.isFinite(retryDate)) return Math.max(0, retryDate - Date.now());
    }

    const remaining = Number(this.headerValue(headers, "x-ratelimit-remaining"));
    const reset = Number(this.headerValue(headers, "x-ratelimit-reset"));
    if (remaining === 0 && Number.isFinite(reset)) return Math.max(0, reset * 1000 - Date.now());

    const base = Math.max(0, this.opts.sbomPollIntervalMs);
    return Math.min(base * (2 ** Math.min(attempt, 4)), 15_000);
  }

  private assertPollingDeadline(perRepoDeadline?: number, pendingDelay = 0, retryCount = 0) {
    const effectiveDeadline = Math.min(perRepoDeadline ?? Infinity, this.sbomOverallDeadline ?? Infinity);
    if (Date.now() + pendingDelay >= effectiveDeadline) {
      throw this.requestFailure("SBOM report polling timed out", undefined, retryCount, true);
    }
  }

  private deadlineSignal(perRepoDeadline?: number): AbortSignal | undefined {
    const effectiveDeadline = Math.min(perRepoDeadline ?? Infinity, this.sbomOverallDeadline ?? Infinity);
    return Number.isFinite(effectiveDeadline) ? AbortSignal.timeout(Math.max(1, effectiveDeadline - Date.now())) : undefined;
  }

  private async downloadSbom(location: string, perRepoDeadline?: number, retryCount = 0): Promise<{ data: unknown; headers: Record<string, string | number | undefined> }> {
    let url = new URL(location);
    try {
      for (let redirects = 0; redirects <= 5; redirects++) {
        if (url.protocol !== "https:") throw new Error("SBOM download URL must use HTTPS");
        this.assertPollingDeadline(perRepoDeadline, 0, retryCount);
        const response = await this.downloadFetch(url, {
          redirect: "manual",
          signal: this.deadlineSignal(perRepoDeadline) ?? AbortSignal.timeout(30_000),
          agent: this.downloadAgent
        });
        if (response.status >= 300 && response.status < 400) {
          const nextLocation = response.headers.get("location");
          if (!nextLocation) throw new Error("SBOM download redirect did not include a location");
          url = new URL(nextLocation, url);
          continue;
        }
        if (!response.ok) throw this.requestFailure(`SBOM download failed with status ${response.status}`, response.status, retryCount);
        return {
          data: await response.json(),
          headers: Object.fromEntries(response.headers.entries())
        };
      }
      throw new Error("SBOM download exceeded the redirect limit");
    } catch (error) {
      throw this.withRequestMetadata(error, retryCount);
    }
  }

  private requestFailure(message: string, status?: number, retryCount = 0, timedOut = false, samlRequired = false, rateLimited = false): Error & RequestFailureMetadata {
    return Object.assign(new Error(message), { status, retryCount, timedOut, samlRequired, rateLimited });
  }

  private withRequestMetadata(error: unknown, retryCount: number): Error & RequestFailureMetadata {
    const source = error as RequestFailureMetadata & { message?: string; name?: string };
    const timedOut = source.timedOut === true || source.name === "TimeoutError" || source.name === "AbortError";
    return this.requestFailure(
      source.message ?? "GitHub request failed",
      source.status,
      source.retryCount ?? this.pluginRetryCount(error) ?? retryCount,
      timedOut,
      source.samlRequired === true || this.responseHeaderIncludes(error, "x-github-sso", "required"),
      source.rateLimited === true || this.responseHeaderEquals(error, "x-ratelimit-remaining", "0")
    );
  }

  private recordFailure(repository: string, error: unknown, categoryOverride?: CollectionFailureCategory): CollectionFailure {
    const metadata = error as RequestFailureMetadata & { message?: string; name?: string; code?: string };
    const message = (metadata.message ?? "").toLowerCase();
    const httpStatus = typeof metadata.status === "number" ? metadata.status : undefined;
    const timedOut = metadata.timedOut === true || metadata.name === "TimeoutError" || metadata.name === "AbortError" || message.includes("timed out");
    const failure: CollectionFailure = {
      repository,
      category: categoryOverride ?? this.failureCategory(
        httpStatus,
        timedOut,
        message,
        metadata.code,
        metadata.samlRequired === true || this.responseHeaderIncludes(error, "x-github-sso", "required"),
        metadata.rateLimited === true || this.responseHeaderEquals(error, "x-ratelimit-remaining", "0")
      ),
      httpStatus,
      retryCount: typeof metadata.retryCount === "number" ? metadata.retryCount : this.pluginRetryCount(error) ?? 0,
      timedOut
    };
    this.summary.failures.push(failure);
    return failure;
  }

  private failDiscovery(scope: string, error: unknown, context: string): never {
    const failure = this.recordFailure(scope, error);
    this.summary.failedCount++;
    this.summary.finishedAt = new Date().toISOString();
    throw new Error(`${context}: ${this.sanitizedFailureMessage(failure.category, failure.httpStatus)}`);
  }

  private failureCategory(status: number | undefined, timedOut: boolean, message: string, code: string | undefined, samlRequired: boolean, rateLimited: boolean): CollectionFailureCategory {
    if (timedOut) return "timeout";
    if (status === 401) return "authentication";
    if (status === 403 && (samlRequired || message.includes("saml") || message.includes("sso"))) return "saml_required";
    if ((status === 403 && (rateLimited || message.includes("rate limit"))) || status === 429) return "rate_limited";
    if (status === 403) return "authorization";
    if (status === 404) return "dependency_graph_unavailable";
    if (status !== undefined && status >= 500) return "github_api";
    if (message.includes("spdx") || message.includes("sbom generation response") || message.includes("report url") ||
        message.includes("download url") || message.includes("download location") || message.includes("invalid url")) return "invalid_response";
    if (code || message.includes("fetch failed") || message.includes("network")) return "network";
    return "unknown";
  }

  private responseHeaderIncludes(error: unknown, headerName: string, expected: string): boolean {
    const response = (error as { response?: { headers?: Record<string, string | number | undefined> } })?.response;
    const value = response?.headers?.[headerName];
    return value !== undefined && String(value).toLowerCase().includes(expected.toLowerCase());
  }

  private responseHeaderEquals(error: unknown, headerName: string, expected: string): boolean {
    const response = (error as { response?: { headers?: Record<string, string | number | undefined> } })?.response;
    const value = response?.headers?.[headerName];
    return value !== undefined && String(value).trim().toLowerCase() === expected.toLowerCase();
  }

  private pluginRetryCount(error: unknown): number | undefined {
    const retryCount = (error as { request?: { request?: { retryCount?: unknown } } })?.request?.request?.retryCount;
    return typeof retryCount === "number" ? retryCount : undefined;
  }

  private sanitizedFailureMessage(category: CollectionFailureCategory, status?: number): string {
    return `SBOM collection failed (${category}${status === undefined ? "" : `, HTTP ${status}`})`;
  }

  private normalizeSbomPayload(data: unknown): { sbom: Sbom & { packages: SbomPackage[] } } {
    let parsed = data;
    if (typeof parsed === "string") {
      try {
        parsed = JSON.parse(parsed) as unknown;
      } catch {
        throw new Error("Downloaded SPDX SBOM response is not valid JSON");
      }
    }
    const payload = parsed as { sbom?: Sbom; spdxVersion?: unknown; packages?: unknown } | undefined;
    const sbom = payload?.sbom ?? (payload?.spdxVersion ? payload as Sbom : undefined);
    if (!sbom || typeof sbom.spdxVersion !== "string" || !Array.isArray(sbom.packages)) {
      throw new Error("Downloaded SBOM is not a valid SPDX JSON document");
    }
    return { sbom: sbom as Sbom & { packages: SbomPackage[] } };
  }

  private headerValue(headers: unknown, name: string): string | undefined {
    const value = (headers as Record<string, string | number | undefined> | undefined)?.[name];
    return value === undefined ? undefined : String(value);
  }

  private async listBranches(org: string, repo: string): Promise<{ name: string; protected?: boolean; commit?: { sha?: string } }[]> {
    if (!this.octokit) throw new Error("No Octokit instance");
    const branches: { name: string; protected?: boolean; commit?: { sha?: string } }[] = [];
    const per_page = 100; let page = 1; let done = false;
    while (!done) {
      try {
        const resp = await this.octokit.request("GET /repos/{owner}/{repo}/branches", { owner: org, repo, per_page, page });
        await new Promise(r => setTimeout(r, this.opts.lightDelayMs));

        const data = resp.data as Array<{ name: string; protected?: boolean; commit?: { sha?: string } }>;
        branches.push(...data);
        if (data.length < per_page) done = true; else page++;
      } catch (e) {
        throw new Error(`Failed listing branches for ${org}/${repo}: ${(e as Error).message}`);
      }
    }
    return branches;
  }

  private async fetchDependencyReviewDiff(org: string, repo: string, base: string, head: string, retries: number, latestCommit?: { sha?: string; commitDate?: string }): Promise<BranchDependencyDiff> {
    if (!this.octokit) throw new Error("No Octokit instance");
    if (retries < 0) {
      return { latestCommitDate: undefined, base, head, retrievedAt: new Date().toISOString(), changes: [], error: "Exceeded maximum retries for fetching dependency review diff" };
    }
    try {
      const basehead = `${base}...${head}`;
      const resp = await this.octokit.request("GET /repos/{owner}/{repo}/dependency-graph/compare/{basehead}", { owner: org, repo, basehead, headers: { Accept: "application/vnd.github+json" } });
      await new Promise(r => setTimeout(r, this.opts.lightDelayMs));

      // Response shape includes change_set array (per docs). We normalize to DependencyReviewPackageChange[]
      const raw = resp.data;

      const changes: DependencyReviewPackageChange[] = [];
      for (const c of raw) {
        const obj = c as Record<string, unknown>;
        const change: DependencyReviewPackageChange = {
          changeType: String(obj.change_type || "unknown"),
          name: obj.name as string | undefined,
          ecosystem: obj.ecosystem as string | undefined,
          packageURL: obj.package_url as string | undefined,
          license: obj.license as string | undefined,
          manifest: obj.manifest as string | undefined,
          scope: obj.scope as string | undefined,
          version: obj.version as string | undefined
        };
        changes.push(change);
      }
      return { latestCommitDate: latestCommit?.commitDate || new Date().toISOString(), base, head, retrievedAt: new Date().toISOString(), changes };
    } catch (e) {
      const status = (e as { status?: number })?.status;
      let reason = e instanceof Error ? e.message : String(e);
      if (status === 404) {
        reason = "Dependency review unavailable (missing snapshot, feature disabled, or repo not found)";
        // Optional retry path: submit snapshot then retry once
        if (this.opts.submitOnMissingSnapshot) {
          console.log(chalk.blue(`Attempting to submit component snapshot for ${org}/${repo} branch ${head} before retrying dependency review diff...`));
          try {
            const ok = await submitSnapshotIfPossible({ octokit: this.octokit, owner: org, repo: repo, branch: head, languages: this.opts.submitLanguages, quiet: this.opts.quiet, componentDetectionBinPath: this.opts.componentDetectionBinPath });
            if (ok) {
              // Delay after snapshot submission to allow GitHub to ingest and process the snapshot
              // before retrying the dependency review API. This helps avoid 404 errors on retry.
              console.debug(chalk.blue(`Snapshot submission attempted; waiting ${this.opts.retryIngestionDelayMs / 1000} seconds before retrying dependency review diff for ${org}/${repo} ${base}...${head}...`));
              await new Promise(r => setTimeout(r, this.opts.retryIngestionDelayMs));
              return await this.fetchDependencyReviewDiff(org, repo, base, head, retries - 1, latestCommit);
            }
          } catch (subErr) {
            console.error(chalk.red(`Snapshot submission failed for ${org}/${repo} branch ${head}: ${(subErr as Error).message}`));
            reason += ` (submission attempt failed: ${(subErr as Error).message})`;
          }
        }
      }
      return { latestCommitDate: undefined, base, head, retrievedAt: new Date().toISOString(), changes: [], error: reason };
    }
  }

  // New method including the query that produced each match
  searchByPurlsWithReasons(purls: string[]): Map<string, { purl: string; reason: string }[]> {
    purls = purls.map(q => q.startsWith("pkg:") ? q : `pkg:${q}`);

    const looksLikeSemverRange = (v: string) => /[\^~><=]|\|\|/.test(v.trim());
    const parseQuery = (raw: string): ParsedQuery | null => {
      const trimmed = raw.trim();
      if (!trimmed) return null;
      const lower = trimmed.toLowerCase();
      if (lower.endsWith("*")) return { raw: trimmed, lower, isPrefixWildcard: true };
      if (lower.startsWith("pkg:")) {
        const atIdx = trimmed.indexOf("@");
        if (atIdx > -1) {
          const coord = trimmed.slice(4, atIdx);
          const verPart = trimmed.slice(atIdx + 1).trim();
          const slashIdx = coord.indexOf("/");
          if (slashIdx > 0) {
            const type = coord.slice(0, slashIdx).toLowerCase();
            const name = coord.slice(slashIdx + 1);
            if (looksLikeSemverRange(verPart)) {
              return { raw: trimmed, lower, isPrefixWildcard: false, type, name, versionConstraint: verPart };
            }
          }
        }
        return { raw: trimmed, lower, isPrefixWildcard: false, exact: lower };
      }
      return { raw: trimmed, lower, isPrefixWildcard: false, exact: lower };
    };
    const queries: ParsedQuery[] = purls.map(parseQuery).filter((q): q is ParsedQuery => !!q);
    const results = new Map<string, { purl: string; reason: string }[]>();
    if (!queries.length) return results;

    for (const repoSbom of this.sboms) {
      if (repoSbom.error) continue;
      interface ExtRef { referenceType: string; referenceLocator: string }
      const found = new Map<string, string>(); // purl -> query
      for (const pkg of repoSbom.packages as Array<SbomPackage & { externalRefs?: ExtRef[] }>) {
        const refs = pkg.externalRefs;
        const candidatePurls: string[] = [];
        if (refs) for (const r of refs) if (r.referenceType === "purl" && r.referenceLocator) candidatePurls.push(r.referenceLocator);
        if ((pkg as { purl?: string }).purl) candidatePurls.push((pkg as { purl?: string }).purl as string);
        applyQueries(candidatePurls, queries, found, undefined, (pkg.version as string | undefined) || undefined);
      }
      // Include dependency review diff additions/updates (head packages only)
      if (repoSbom.branchDiffs) {
        const diffs = repoSbom.branchDiffs.values();
        for (const diff of diffs) {
          for (const change of diff.changes) {
            if (change.changeType !== "added" && change.changeType !== "updated") continue;
            const candidatePurls: string[] = [];
            if ((change as { purl?: string }).purl) candidatePurls.push((change as { purl?: string }).purl as string);
            if (change.packageURL) candidatePurls.push(change.packageURL);
            applyQueries(candidatePurls, queries, found, diff.head, change.version);
          }
        }
      }
      if (found.size) results.set(repoSbom.repo, Array.from(found.entries()).map(([purl, reason]) => ({ purl, reason })));
    }
    return results;
  }
}

function applyQueries(
  candidatePurls: string[],
  queries: ParsedQuery[],
  found: Map<string, string>,
  branchTag?: string,
  fallbackVersion?: string
) {
  const unique = Array.from(new Set(candidatePurls));
  for (const p of unique) {
    const pLower = p.toLowerCase();
    const outKey = branchTag ? `${p}@${branchTag}` : p;
    for (const q of queries) {
      if (q.isPrefixWildcard) {
        const prefix = q.lower.slice(0, -1);
        if (pLower.startsWith(prefix)) { if (!found.has(outKey)) found.set(outKey, q.raw); }
        continue;
      }
      if (q.versionConstraint && q.type && q.name) {
        if (!pLower.startsWith("pkg:")) continue;
        const body = p.slice(4);
        const atIdx = body.indexOf("@");
        const main = atIdx >= 0 ? body.slice(0, atIdx) : body;
        const ver = atIdx >= 0 ? body.slice(atIdx + 1) : fallbackVersion;
        const slashIdx = main.indexOf("/");
        if (slashIdx < 0) continue;
        const pType = main.slice(0, slashIdx).toLowerCase();
        const pName = main.slice(slashIdx + 1);
        if (pType === q.type && pName.toLowerCase() === q.name.toLowerCase() && ver) {
          try {
            const coerced = semver.coerce(ver)?.version || ver;
            if (semver.valid(coerced) && semver.satisfies(coerced, q.versionConstraint, { includePrerelease: true })) {
              if (!found.has(outKey)) found.set(outKey, q.raw);
            }
          } catch { /* ignore */ }
        }
      } else if (q.exact) {
        if (pLower === q.exact) { if (!found.has(outKey)) found.set(outKey, q.raw); }
      }
    }
  }
}

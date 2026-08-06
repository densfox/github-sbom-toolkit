import path from "path";
import fs from "fs";
import { atomicWriteFile } from "./atomicWrite.js";
import type { CollectionSummary } from "./types.js";

export interface CollectionSummaryReport extends CollectionSummary {
  schemaVersion: 1;
}

export function writeCollectionSummary(filePath: string, summary: CollectionSummary) {
  const report: CollectionSummaryReport = { schemaVersion: 1, ...summary };
  const directory = path.dirname(filePath);
  fs.mkdirSync(directory, { recursive: true });
  atomicWriteFile(filePath, JSON.stringify(report, null, 2) + "\n");
}

import fs from "fs";
import path from "path";
import type { CollectionSummary } from "./types.js";

export interface CollectionSummaryReport extends CollectionSummary {
  schemaVersion: 1;
}

export function writeCollectionSummary(filePath: string, summary: CollectionSummary) {
  const report: CollectionSummaryReport = { schemaVersion: 1, ...summary };
  const directory = path.dirname(filePath);
  const tempPath = `${filePath}.${process.pid}.${Date.now()}.tmp`;
  fs.mkdirSync(directory, { recursive: true });
  try {
    fs.writeFileSync(tempPath, JSON.stringify(report, null, 2) + "\n", "utf8");
    fs.renameSync(tempPath, filePath);
  } catch (error) {
    try { fs.unlinkSync(tempPath); } catch { /* temporary file may not exist */ }
    throw error;
  }
}

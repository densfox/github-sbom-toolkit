import { randomUUID } from "crypto";
import fs from "fs";

export function atomicWriteFile(filePath: string, contents: string) {
  const mode = existingFileMode(filePath);
  const tempPath = `${filePath}.${process.pid}.${randomUUID()}.tmp`;
  try {
    fs.writeFileSync(tempPath, contents, {
      encoding: "utf8",
      flag: "wx",
      ...(mode === undefined ? {} : { mode })
    });
    fs.renameSync(tempPath, filePath);
  } catch (error) {
    try { fs.unlinkSync(tempPath); } catch { /* temporary file may not exist */ }
    throw error;
  }
}

function existingFileMode(filePath: string): number | undefined {
  try {
    const stat = fs.lstatSync(filePath);
    return stat.isFile() ? stat.mode & 0o777 : undefined;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return undefined;
    throw error;
  }
}

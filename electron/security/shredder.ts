import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

// ============================================================================
// BrowseNest Multi-Pass Secure File & Directory Shredder
// Erases temporary runtime profile artifacts on window exit or crash recovery:
//   1. Pass 1: Overwrite full byte length with 0x00 + fsync
//   2. Pass 2: Overwrite full byte length with CSPRNG random stream + fsync
//   3. Pass 3: Truncate to 0 bytes + obfuscate filename in MFT/dentry + unlink
// ============================================================================

const WIPE_CHUNK_BYTES = 64 * 1024;

export async function secureShredFile(filePath: string): Promise<void> {
  let stat: fs.Stats;
  try {
    stat = await fs.promises.lstat(filePath);
  } catch {
    return;
  }

  if (stat.isSymbolicLink()) {
    await fs.promises.unlink(filePath).catch(() => {});
    return;
  }

  if (!stat.isFile()) {
    return;
  }

  // Ensure writable in case Chromium marked lock/preference files read-only
  await fs.promises.chmod(filePath, 0o666).catch(() => {});

  const size = stat.size;
  if (size > 0) {
    let fh: fs.promises.FileHandle | null = null;
    try {
      fh = await fs.promises.open(filePath, 'r+');
      const zeroChunk = Buffer.alloc(Math.min(size, WIPE_CHUNK_BYTES), 0);
      const randChunk = Buffer.allocUnsafe(Math.min(size, WIPE_CHUNK_BYTES));

      // Pass 1: Zero fill
      let written = 0;
      while (written < size) {
        const toWrite = Math.min(zeroChunk.length, size - written);
        await fh.write(zeroChunk, 0, toWrite, written);
        written += toWrite;
      }
      await fh.sync();

      // Pass 2: Cryptographic random overwrite
      written = 0;
      while (written < size) {
        const toWrite = Math.min(randChunk.length, size - written);
        crypto.randomFillSync(randChunk, 0, toWrite);
        await fh.write(randChunk, 0, toWrite, written);
        written += toWrite;
      }
      await fh.sync();

      // Pass 3: Truncate to 0 bytes
      await fh.truncate(0);
      await fh.sync();
      randChunk.fill(0);
    } catch {
      // If locked briefly by exiting child process, fall through to rename/unlink retry
    } finally {
      if (fh) {
        await fh.close().catch(() => {});
      }
    }
  }

  // Obfuscate filename before deletion so directory journals don't leak site/extension names
  const dir = path.dirname(filePath);
  const randomName = path.join(dir, `.wipe_${crypto.randomBytes(8).toString('hex')}`);
  let targetToUnlink = filePath;
  try {
    await fs.promises.rename(filePath, randomName);
    targetToUnlink = randomName;
  } catch {
    targetToUnlink = filePath;
  }

  await fs.promises.unlink(targetToUnlink).catch(() => {});
}

export async function secureShredDirectory(dirPath: string): Promise<void> {
  let exists = false;
  try {
    const st = await fs.promises.lstat(dirPath);
    exists = st.isDirectory();
  } catch {
    return;
  }
  if (!exists) return;

  // Retry loop handles Windows child-process handle release latency (100-400ms after exit)
  for (let attempt = 0; attempt < 4; attempt++) {
    try {
      await shredDirectoryRecursiveInner(dirPath);
      return;
    } catch {
      if (attempt < 3) {
        await new Promise((r) => setTimeout(r, 180 * (attempt + 1)));
      }
    }
  }

  // Final fallback cleanup guarantee
  await fs.promises.rm(dirPath, { recursive: true, force: true }).catch(() => {});
}

async function shredDirectoryRecursiveInner(currentDir: string): Promise<void> {
  const entries = await fs.promises.readdir(currentDir, { withFileTypes: true });

  for (const entry of entries) {
    const fullPath = path.join(currentDir, entry.name);
    if (entry.isDirectory()) {
      await shredDirectoryRecursiveInner(fullPath);
    } else {
      await secureShredFile(fullPath);
    }
  }

  const parent = path.dirname(currentDir);
  const obfuscatedDir = path.join(parent, `.wdir_${crypto.randomBytes(6).toString('hex')}`);
  let removeTarget = currentDir;
  try {
    await fs.promises.rename(currentDir, obfuscatedDir);
    removeTarget = obfuscatedDir;
  } catch {
    removeTarget = currentDir;
  }

  await fs.promises.rmdir(removeTarget);
}

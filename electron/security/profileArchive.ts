import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import {
  aeadOpenRaw,
  aeadSealRaw,
  deriveSubkeyAndNonce,
  SecretKeyBuffer,
} from './cryptoVault.ts';

// ============================================================================
// BrowseNest .bnvault Streaming Binary Profile Container ("BNV2" + "BNV1" compat)
//
// Security & Data-Safety Guarantees (Addresses P1 Audit Findings):
//   1. True Streaming Framing (Zero File-Size Cap):
//      Streams arbitrarily large IndexedDB / OPFS / SQLite files (e.g. >32 MiB,
//      hundreds of MiBs) in 64 KiB slices without loading the profile into RAM.
//   2. Zero Silent Error Swallowing:
//      Any directory enumeration or file read failure (after brief Windows file
//      handle retry) immediately aborts sealing so an incomplete archive NEVER
//      replaces a valid existing `.bnvault`.
//   3. Strict Cache-Only Exclusion:
//      Excludes ONLY explicitly identified ephemeral caches & OS lock sockets
//      for both Chromium and Firefox; all site storage, Service Worker data,
//      IndexedDB, Cookies, and extensions are preserved.
//   4. Post-Write Cryptographic Verification + Rollback Backup:
//      Writes `.tmp` -> fsync -> full streaming AEAD + SHA-256 verification ->
//      preserves `.bak` during swap -> deletes `.bak` only after swap succeeds.
// ============================================================================

const BNV2_MAGIC = Buffer.from('BNV2', 'ascii');
const BNV1_MAGIC = Buffer.from('BNV1', 'ascii');
const BNV2_VERSION = 2;
const STREAM_CHUNK_SIZE = 64 * 1024; // 64 KiB plain slices per AEAD chunk

const RECORD_FILE_HEADER = 0x01;
const RECORD_EOF_SENTINEL = 0xff;

/**
 * Only explicitly verified ephemeral HTTP/GPU/shader/telemetry cache directories
 * (Chromium & Firefox) are excluded. Persistent site storage (including Service
 * Worker registrations/IndexedDB/OPFS) is NEVER excluded.
 */
const EXCLUDED_CACHE_DIR_NAMES = new Set([
  // Chromium ephemeral caches
  'Cache',
  'Code Cache',
  'GPUCache',
  'ShaderCache',
  'GrShaderCache',
  'GraphiteDawnCache',
  'DawnCache',
  'DawnWebGPUCache',
  'DawnGraphiteCache',
  'Crashpad',
  'BrowserMetrics',
  // Firefox ephemeral caches
  'cache2',
  'startupCache',
  'jumpListCache',
  'shader-cache',
  'minidumps',
  'saved-telemetry-pings',
  'crashes',
  // BrowseNest ephemeral runtime mounts
  '_bn_shield_ext',
  '_bn_ephemeral_cache',
]);

/**
 * Transient OS IPC lock sockets/markers created while browser is alive.
 */
const EXCLUDED_TRANSIENT_LOCK_FILES = new Set([
  'SingletonLock',
  'SingletonCookie',
  'SingletonSocket',
  'lockfile',
  'parent.lock',
  '.parentlock',
  'BrowserMetrics-spare.pma',
]);

export interface SealFaultInjector {
  /** Optional test hook to simulate ENOSPC / disk write failure mid-seal */
  onBeforeChunkWrite?: (chunkIndex: number) => void;
}

interface DiscoveredFile {
  fullPath: string;
  relPosix: string;
  mode: number;
  size: number;
}

async function withWindowsLockRetry<T>(fn: () => Promise<T>, retries = 4): Promise<T> {
  let lastErr: unknown;
  for (let attempt = 0; attempt <= retries; attempt++) {
    try {
      return await fn();
    } catch (err) {
      lastErr = err;
      const code = (err as NodeJS.ErrnoException)?.code;
      const retryable = code === 'EBUSY' || code === 'EPERM' || code === 'EACCES';
      if (!retryable || attempt === retries) {
        throw err;
      }
      await new Promise((r) => setTimeout(r, 150 * (attempt + 1)));
    }
  }
  throw lastErr;
}

/**
 * Enumerates all persistent profile files.
 * Throws immediately if any directory or persistent file cannot be inspected
 * (never swallows errors!).
 */
async function enumeratePersistentFiles(
  rootDir: string,
  currentDir: string,
  out: DiscoveredFile[],
): Promise<void> {
  const entries = await withWindowsLockRetry(() =>
    fs.promises.readdir(currentDir, { withFileTypes: true }),
  );
  // Deterministic order for reproducible archives
  entries.sort((a, b) => a.name.localeCompare(b.name));

  for (const entry of entries) {
    if (EXCLUDED_TRANSIENT_LOCK_FILES.has(entry.name) || entry.name.endsWith('.pma')) {
      continue;
    }

    const fullPath = path.join(currentDir, entry.name);
    const relPosix = path.relative(rootDir, fullPath).split(path.sep).join('/');

    if (entry.isSymbolicLink()) {
      continue;
    }

    if (entry.isDirectory()) {
      if (EXCLUDED_CACHE_DIR_NAMES.has(entry.name)) {
        continue;
      }
      // Firefox storage/default/*/cache is Cache API (keep persistent!), only skip top/profile caches
      await enumeratePersistentFiles(rootDir, fullPath, out);
    } else if (entry.isFile()) {
      // Skip Firefox root UNIX symlink/lock named `lock` (0-byte transient lock)
      if (relPosix === 'lock') continue;

      const stat = await withWindowsLockRetry(() => fs.promises.stat(fullPath));
      out.push({
        fullPath,
        relPosix,
        mode: stat.mode & 0o777,
        size: stat.size,
      });
    }
  }
}

/**
 * Incremental AEAD Chunk Writer: buffers raw binary stream bytes up to 64 KiB,
 * compresses & encrypts each chunk independently with HKDF-AES-256-GCM, and writes
 * directly to the target FileHandle with constant memory overhead.
 */
class EncryptedChunkWriter {
  private buffer = Buffer.allocUnsafe(STREAM_CHUNK_SIZE);
  private bufferedLen = 0;
  private chunkIndex = 0;
  private filePos = 25; // Immediately after 25-byte BNV2 header

  private readonly fh: fs.promises.FileHandle;
  private readonly profileFek: SecretKeyBuffer;
  private readonly archiveSalt: Buffer;
  private readonly profileId: string;
  private readonly faultInjector?: SealFaultInjector;

  constructor(opts: {
    fh: fs.promises.FileHandle;
    profileFek: SecretKeyBuffer;
    archiveSalt: Buffer;
    profileId: string;
    faultInjector?: SealFaultInjector;
  }) {
    this.fh = opts.fh;
    this.profileFek = opts.profileFek;
    this.archiveSalt = opts.archiveSalt;
    this.profileId = opts.profileId;
    this.faultInjector = opts.faultInjector;
  }

  async writeHeader(): Promise<void> {
    const header = Buffer.allocUnsafe(25);
    BNV2_MAGIC.copy(header, 0);
    header.writeUInt8(BNV2_VERSION, 4);
    this.archiveSalt.copy(header, 5);
    header.writeUInt32BE(STREAM_CHUNK_SIZE, 21);
    await writeAllToHandle(this.fh, header, 0);
  }

  async push(data: Buffer): Promise<void> {
    let offset = 0;
    while (offset < data.length) {
      const space = STREAM_CHUNK_SIZE - this.bufferedLen;
      const toCopy = Math.min(space, data.length - offset);
      data.copy(this.buffer, this.bufferedLen, offset, offset + toCopy);
      this.bufferedLen += toCopy;
      offset += toCopy;

      if (this.bufferedLen === STREAM_CHUNK_SIZE) {
        await this.flushChunk(false);
      }
    }
  }

  async finish(): Promise<void> {
    await this.flushChunk(true);
    this.buffer.fill(0);
  }

  private async flushChunk(isFinal: boolean): Promise<void> {
    if (this.faultInjector?.onBeforeChunkWrite) {
      this.faultInjector.onBeforeChunkWrite(this.chunkIndex);
    }

    const rawSlice = this.buffer.subarray(0, this.bufferedLen);
    // Compress each 64 KiB slice independently so unsealing & verification are also streaming!
    const compressedSlice =
      rawSlice.length > 0
        ? zlib.brotliCompressSync(rawSlice, {
            params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 3 },
          })
        : Buffer.alloc(0);

    const { subkey, nonce } = deriveSubkeyAndNonce(
      this.profileFek.bytes,
      this.archiveSalt,
      `bnv2:${this.profileId}:chunk:${this.chunkIndex}`,
    );

    try {
      const finalFlag = isFinal ? 1 : 0;
      const aad = Buffer.allocUnsafe(4 + 16 + 4 + 1 + 4);
      BNV2_MAGIC.copy(aad, 0);
      this.archiveSalt.copy(aad, 4);
      aad.writeUInt32BE(this.chunkIndex, 20);
      aad.writeUInt8(finalFlag, 24);
      aad.writeUInt32BE(rawSlice.length, 25);

      const { ciphertext, tag } = aeadSealRaw(subkey, nonce, compressedSlice, aad);

      const chunkHead = Buffer.allocUnsafe(25);
      chunkHead.writeUInt32BE(rawSlice.length, 0);
      chunkHead.writeUInt32BE(ciphertext.length, 4);
      chunkHead.writeUInt8(finalFlag, 8);
      tag.copy(chunkHead, 9);

      await writeAllToHandle(this.fh, chunkHead, this.filePos);
      this.filePos += chunkHead.length;
      if (ciphertext.length > 0) {
        await writeAllToHandle(this.fh, ciphertext, this.filePos);
        this.filePos += ciphertext.length;
      }
    } finally {
      compressedSlice.fill(0);
      rawSlice.fill(0);
      subkey.fill(0);
      nonce.fill(0);
    }

    this.bufferedLen = 0;
    this.chunkIndex += 1;
  }
}

async function writeAllToHandle(
  fh: fs.promises.FileHandle,
  buf: Buffer,
  position: number,
): Promise<void> {
  let written = 0;
  while (written < buf.length) {
    const res = await fh.write(buf, written, buf.length - written, position + written);
    if (res.bytesWritten <= 0) {
      throw new Error('Zero bytes written to vault archive (disk full or I/O failure)');
    }
    written += res.bytesWritten;
  }
}

async function readExactFromHandle(
  fh: fs.promises.FileHandle,
  length: number,
  position: number,
): Promise<Buffer> {
  const out = Buffer.allocUnsafe(length);
  let total = 0;
  while (total < length) {
    const { bytesRead } = await fh.read(out, total, length - total, position + total);
    if (bytesRead === 0) {
      throw new Error('Unexpected EOF while reading encrypted vault container');
    }
    total += bytesRead;
  }
  return out;
}

/**
 * Seals a Chromium or Firefox user-data directory into a verified `.bnvault` container.
 * - Supports arbitrarily large site files (>32 MiB, hundreds of MiBs) via streaming
 * - Never swallows read or write errors
 * - Verifies the newly written `.tmp` file end-to-end BEFORE replacing `.bnvault`
 * - Preserves `.bak` copy during replacement for crash/disk-error safety
 */
export async function sealProfileDirectoryToVault(
  userDataDir: string,
  vaultFilePath: string,
  profileFek: SecretKeyBuffer,
  profileId: string,
  faultInjector?: SealFaultInjector,
): Promise<number> {
  if (!fs.existsSync(userDataDir)) {
    throw new Error(`待封存运行目录不存在: ${userDataDir}`);
  }

  const files: DiscoveredFile[] = [];
  await enumeratePersistentFiles(userDataDir, userDataDir, files);

  await fs.promises.mkdir(path.dirname(vaultFilePath), { recursive: true, mode: 0o700 });
  const archiveSalt = crypto.randomBytes(16);
  const tmpPath = `${vaultFilePath}.${crypto.randomBytes(6).toString('hex')}.tmp`;

  let fh: fs.promises.FileHandle | null = null;
  try {
    fh = await fs.promises.open(tmpPath, 'w', 0o600);
    const writer = new EncryptedChunkWriter({
      fh,
      profileFek,
      archiveSalt,
      profileId,
      faultInjector,
    });
    await writer.writeHeader();

    const streamDigest = crypto.createHash('sha256');
    const readBuf = Buffer.allocUnsafe(STREAM_CHUNK_SIZE);

    for (const f of files) {
      const srcHandle = await withWindowsLockRetry(() => fs.promises.open(f.fullPath, 'r'));
      try {
        // Re-stat open descriptor so size matches exact readable length
        const openStat = await srcHandle.stat();
        const exactSize = openStat.size;
        const pathBytes = Buffer.from(f.relPosix, 'utf8');
        if (pathBytes.length > 65535) {
          throw new Error(`File relative path exceeds limit: ${f.relPosix}`);
        }

        // Record Header: Type(1B) || PathLen(2B) || Path || Mode(4B) || Size(8B BigUInt64BE)
        const recHead = Buffer.allocUnsafe(1 + 2 + pathBytes.length + 4 + 8);
        recHead.writeUInt8(RECORD_FILE_HEADER, 0);
        recHead.writeUInt16BE(pathBytes.length, 1);
        pathBytes.copy(recHead, 3);
        recHead.writeUInt32BE(f.mode || 0o600, 3 + pathBytes.length);
        recHead.writeBigUInt64BE(BigInt(exactSize), 3 + pathBytes.length + 4);

        streamDigest.update(recHead);
        await writer.push(recHead);

        let remaining = exactSize;
        let readPos = 0;
        while (remaining > 0) {
          const want = Math.min(readBuf.length, remaining);
          const { bytesRead } = await srcHandle.read(readBuf, 0, want, readPos);
          if (bytesRead <= 0) {
            throw new Error(
              `读取持久文件时意外中断（文件可能被并发截断或锁定）: ${f.relPosix}`,
            );
          }
          const slice = readBuf.subarray(0, bytesRead);
          streamDigest.update(slice);
          await writer.push(slice);
          readPos += bytesRead;
          remaining -= bytesRead;
        }
      } finally {
        await srcHandle.close();
      }
    }

    readBuf.fill(0);

    // End-of-Archive Sentinel: Type(0xFF, 1B) || FileCount(4B) || SHA256(32B)
    const digestBytes = streamDigest.digest();
    const eofRec = Buffer.allocUnsafe(1 + 4 + 32);
    eofRec.writeUInt8(RECORD_EOF_SENTINEL, 0);
    eofRec.writeUInt32BE(files.length, 1);
    digestBytes.copy(eofRec, 5);

    await writer.push(eofRec);
    await writer.finish();
    await fh.sync();
    await fh.close();
    fh = null;

    // Mandatory Post-Write Cryptographic & Framing Verification BEFORE replacing old archive!
    const verified = await verifyVaultArchiveIntegrity(tmpPath, profileFek, profileId);
    if (verified.fileCount !== files.length) {
      throw new Error(
        `封存后完整性核验文件数不一致 (${verified.fileCount} !== ${files.length})`,
      );
    }

    // Safe Swap with `.bak` preservation
    const bakPath = `${vaultFilePath}.bak`;
    const hadExisting = fs.existsSync(vaultFilePath);
    if (hadExisting) {
      await fs.promises.copyFile(vaultFilePath, bakPath);
    }
    try {
      await fs.promises.rename(tmpPath, vaultFilePath);
    } catch (swapErr) {
      // Restore from .bak if swap failed
      if (hadExisting && !fs.existsSync(vaultFilePath) && fs.existsSync(bakPath)) {
        await fs.promises.rename(bakPath, vaultFilePath).catch(() => {});
      }
      throw swapErr;
    }
    if (hadExisting && fs.existsSync(bakPath)) {
      await fs.promises.unlink(bakPath).catch(() => {});
    }

    const finalStat = await fs.promises.stat(vaultFilePath);
    return finalStat.size;
  } catch (err) {
    if (fh) {
      await fh.close().catch(() => {});
    }
    await fs.promises.unlink(tmpPath).catch(() => {});
    throw err;
  }
}

/**
 * Streams through an encrypted `.bnvault` container on disk without writing files,
 * authenticating every AEAD chunk tag, record framing, and end-of-stream SHA-256 digest.
 */
export async function verifyVaultArchiveIntegrity(
  vaultFilePath: string,
  profileFek: SecretKeyBuffer,
  profileId: string,
): Promise<{ fileCount: number; totalPlainBytes: number }> {
  let fileCount = 0;
  let totalPlainBytes = 0;
  await streamUnsealBnv2(vaultFilePath, profileFek, profileId, {
    onFileHeader: async (_relPath, _mode, size) => {
      fileCount += 1;
      totalPlainBytes += size;
    },
    onFileData: async () => {},
    onFileEnd: async () => {},
  });
  return { fileCount, totalPlainBytes };
}

/**
 * Unseals a `.bnvault` (BNV2 streaming or legacy BNV1) container into `targetUserDataDir`.
 */
export async function unsealVaultToProfileDirectory(
  vaultFilePath: string,
  targetUserDataDir: string,
  profileFek: SecretKeyBuffer,
  profileId: string,
): Promise<void> {
  await fs.promises.mkdir(targetUserDataDir, { recursive: true, mode: 0o700 });

  let effectiveVaultPath = vaultFilePath;
  if (!fs.existsSync(effectiveVaultPath)) {
    const bakCandidate = `${vaultFilePath}.bak`;
    if (fs.existsSync(bakCandidate)) {
      effectiveVaultPath = bakCandidate;
    } else {
      return; // Brand-new profile with no prior archive
    }
  }

  const headFh = await fs.promises.open(effectiveVaultPath, 'r');
  let magic: Buffer;
  try {
    magic = await readExactFromHandle(headFh, 4, 0);
  } finally {
    await headFh.close();
  }

  if (magic.equals(BNV1_MAGIC)) {
    await unsealLegacyBnv1(effectiveVaultPath, targetUserDataDir, profileFek, profileId);
    return;
  }

  if (!magic.equals(BNV2_MAGIC)) {
    throw new Error('无效或已损坏的 .bnvault 加密头标识');
  }

  const resolvedRoot = path.resolve(targetUserDataDir);
  let activeOutHandle: fs.promises.FileHandle | null = null;
  let activeWritePos = 0;

  try {
    await streamUnsealBnv2(effectiveVaultPath, profileFek, profileId, {
      onFileHeader: async (relPosix, mode) => {
        const safeDest = path.resolve(resolvedRoot, ...relPosix.split('/'));
        if (!safeDest.startsWith(resolvedRoot + path.sep)) {
          throw new Error(`安全拦截：检测到越界路径归档项 ${relPosix}`);
        }
        await fs.promises.mkdir(path.dirname(safeDest), { recursive: true, mode: 0o700 });
        activeOutHandle = await fs.promises.open(safeDest, 'w', mode || 0o600);
        activeWritePos = 0;
      },
      onFileData: async (slice) => {
        if (!activeOutHandle) {
          throw new Error('Internal stream state error: missing open file handle');
        }
        await writeAllToHandle(activeOutHandle, slice, activeWritePos);
        activeWritePos += slice.length;
      },
      onFileEnd: async () => {
        if (activeOutHandle) {
          await activeOutHandle.close();
          activeOutHandle = null;
        }
      },
    });
  } finally {
    if (activeOutHandle) {
      await (activeOutHandle as fs.promises.FileHandle).close().catch(() => {});
    }
  }
}

interface Bnv2StreamConsumer {
  onFileHeader(relPosix: string, mode: number, byteSize: number): Promise<void>;
  onFileData(chunk: Buffer): Promise<void>;
  onFileEnd(): Promise<void>;
}

/**
 * Streaming AEAD chunk decryptor + binary record state-machine parser for BNV2.
 */
async function streamUnsealBnv2(
  vaultFilePath: string,
  profileFek: SecretKeyBuffer,
  profileId: string,
  consumer: Bnv2StreamConsumer,
): Promise<void> {
  const fh = await fs.promises.open(vaultFilePath, 'r');
  try {
    const fileStat = await fh.stat();
    const totalDiskSize = fileStat.size;
    if (totalDiskSize < 25) {
      throw new Error('Truncated .bnvault container header');
    }

    const header = await readExactFromHandle(fh, 25, 0);
    if (!header.subarray(0, 4).equals(BNV2_MAGIC) || header.readUInt8(4) !== BNV2_VERSION) {
      throw new Error('Unsupported .bnvault version');
    }
    const archiveSalt = header.subarray(5, 21);

    let diskPos = 25;
    let chunkIndex = 0;
    let sawFinalChunk = false;

    // Parser state across chunk boundaries
    let parseBuf: Buffer = Buffer.alloc(0);
    type ParseStage = 'record_type' | 'file_meta' | 'file_body' | 'eof_tail' | 'done';
    let stage: ParseStage = 'record_type';
    let currentFileRemaining = 0;
    let parsedFiles = 0;
    const verifyHash = crypto.createHash('sha256');

    while (diskPos < totalDiskSize) {
      if (sawFinalChunk) {
        throw new Error('检测到未认证的尾部附加数据 (.bnvault 完整性异常)');
      }
      if (diskPos + 25 > totalDiskSize) {
        throw new Error('Truncated .bnvault chunk header');
      }

      const chunkHead = await readExactFromHandle(fh, 25, diskPos);
      diskPos += 25;
      const plainLen = chunkHead.readUInt32BE(0);
      const cipherLen = chunkHead.readUInt32BE(4);
      const isFinal = chunkHead.readUInt8(8);
      const tag = chunkHead.subarray(9, 25);

      if (diskPos + cipherLen > totalDiskSize) {
        throw new Error('Truncated .bnvault chunk ciphertext');
      }
      const cipherChunk =
        cipherLen > 0 ? await readExactFromHandle(fh, cipherLen, diskPos) : Buffer.alloc(0);
      diskPos += cipherLen;

      const { subkey, nonce } = deriveSubkeyAndNonce(
        profileFek.bytes,
        archiveSalt,
        `bnv2:${profileId}:chunk:${chunkIndex}`,
      );

      let plainChunk: Buffer;
      try {
        const aad = Buffer.allocUnsafe(4 + 16 + 4 + 1 + 4);
        BNV2_MAGIC.copy(aad, 0);
        archiveSalt.copy(aad, 4);
        aad.writeUInt32BE(chunkIndex, 20);
        aad.writeUInt8(isFinal, 24);
        aad.writeUInt32BE(plainLen, 25);

        const compressedPlain = aeadOpenRaw(subkey, nonce, cipherChunk, tag, aad);
        plainChunk =
          compressedPlain.length > 0
            ? zlib.brotliDecompressSync(compressedPlain)
            : Buffer.alloc(0);
        compressedPlain.fill(0);
        if (plainChunk.length !== plainLen) {
          throw new Error('Decompressed chunk length mismatch');
        }
      } finally {
        subkey.fill(0);
        nonce.fill(0);
      }

      if (isFinal === 1) {
        sawFinalChunk = true;
      }
      chunkIndex += 1;

      parseBuf = parseBuf.length === 0 ? plainChunk : Buffer.concat([parseBuf, plainChunk]);

      // Consume framed records incrementally
      let progress = true;
      while (progress && parseBuf.length > 0) {
        progress = false;
        if (stage === 'record_type') {
          const recType = parseBuf.readUInt8(0);
          if (recType === RECORD_FILE_HEADER) {
            stage = 'file_meta';
            progress = true;
          } else if (recType === RECORD_EOF_SENTINEL) {
            stage = 'eof_tail';
            progress = true;
          } else {
            throw new Error(`Invalid BNV2 record marker: 0x${recType.toString(16)}`);
          }
        } else if (stage === 'file_meta') {
          if (parseBuf.length < 3) break;
          const pathLen = parseBuf.readUInt16BE(1);
          const totalHeadLen = 1 + 2 + pathLen + 4 + 8;
          if (parseBuf.length < totalHeadLen) break;

          const headSlice = parseBuf.subarray(0, totalHeadLen);
          verifyHash.update(headSlice);

          const relPosix = headSlice.subarray(3, 3 + pathLen).toString('utf8');
          const mode = headSlice.readUInt32BE(3 + pathLen);
          const fileSizeBig = headSlice.readBigUInt64BE(3 + pathLen + 4);
          const fileSize = Number(fileSizeBig);

          parseBuf = parseBuf.subarray(totalHeadLen);
          await consumer.onFileHeader(relPosix, mode, fileSize);
          currentFileRemaining = fileSize;
          if (currentFileRemaining === 0) {
            await consumer.onFileEnd();
            parsedFiles += 1;
            stage = 'record_type';
          } else {
            stage = 'file_body';
          }
          progress = true;
        } else if (stage === 'file_body') {
          const take = Math.min(parseBuf.length, currentFileRemaining);
          const bodySlice = parseBuf.subarray(0, take);
          verifyHash.update(bodySlice);
          await consumer.onFileData(bodySlice);
          parseBuf = parseBuf.subarray(take);
          currentFileRemaining -= take;
          if (currentFileRemaining === 0) {
            await consumer.onFileEnd();
            parsedFiles += 1;
            stage = 'record_type';
          }
          progress = true;
        } else if (stage === 'eof_tail') {
          if (parseBuf.length < 1 + 4 + 32) break;
          const expectedCount = parseBuf.readUInt32BE(1);
          const expectedDigest = parseBuf.subarray(5, 37);
          const actualDigest = verifyHash.digest();

          if (expectedCount !== parsedFiles) {
            throw new Error(
              `Archive file count mismatch (${parsedFiles} !== ${expectedCount})`,
            );
          }
          if (!crypto.timingSafeEqual(expectedDigest, actualDigest)) {
            throw new Error('Archive stream SHA-256 integrity digest mismatch');
          }
          parseBuf = parseBuf.subarray(37);
          if (parseBuf.length > 0) {
            throw new Error('Unexpected trailing bytes after EOF sentinel');
          }
          stage = 'done';
        }
      }
    }

    if (!sawFinalChunk || stage !== 'done') {
      throw new Error('Truncated .bnvault stream: missing authenticated EOF sentinel');
    }
  } finally {
    await fh.close();
  }
}

/**
 * Backward-compatible reader for BNV1 archives created prior to v0.2.
 */
async function unsealLegacyBnv1(
  vaultFilePath: string,
  targetUserDataDir: string,
  profileFek: SecretKeyBuffer,
  profileId: string,
): Promise<void> {
  const raw = await fs.promises.readFile(vaultFilePath);
  if (raw.length < 25) throw new Error('Truncated BNV1 archive');
  const archiveSalt = raw.subarray(5, 21);
  let cursor = 25;
  let chunkIndex = 0;
  let sawFinal = false;
  const chunks: Buffer[] = [];

  while (cursor < raw.length) {
    if (sawFinal || cursor + 25 > raw.length) throw new Error('Malformed BNV1 stream');
    const plainLen = raw.readUInt32BE(cursor);
    const cipherLen = raw.readUInt32BE(cursor + 4);
    const isFinal = raw.readUInt8(cursor + 8);
    const tag = raw.subarray(cursor + 9, cursor + 25);
    cursor += 25;
    const cipherChunk = raw.subarray(cursor, cursor + cipherLen);
    cursor += cipherLen;

    const { subkey, nonce } = deriveSubkeyAndNonce(
      profileFek.bytes,
      archiveSalt,
      `bnv1:${profileId}:chunk:${chunkIndex}`,
    );
    try {
      const aad = Buffer.allocUnsafe(29);
      BNV1_MAGIC.copy(aad, 0);
      archiveSalt.copy(aad, 4);
      aad.writeUInt32BE(chunkIndex, 20);
      aad.writeUInt8(isFinal, 24);
      aad.writeUInt32BE(plainLen, 25);
      chunks.push(aeadOpenRaw(subkey, nonce, cipherChunk, tag, aad));
    } finally {
      subkey.fill(0);
      nonce.fill(0);
    }
    if (isFinal === 1) sawFinal = true;
    chunkIndex += 1;
  }

  if (!sawFinal) throw new Error('Missing final BNV1 chunk');
  const decompressed = zlib.brotliDecompressSync(Buffer.concat(chunks));
  const manifest = JSON.parse(decompressed.toString('utf8')) as {
    files: Array<{ relPath: string; mode: number; dataBase64: string }>;
  };
  decompressed.fill(0);

  const resolvedRoot = path.resolve(targetUserDataDir);
  for (const entry of manifest.files) {
    const safeDest = path.resolve(resolvedRoot, ...entry.relPath.split('/'));
    if (!safeDest.startsWith(resolvedRoot + path.sep)) {
      throw new Error(`Blocked path traversal: ${entry.relPath}`);
    }
    await fs.promises.mkdir(path.dirname(safeDest), { recursive: true, mode: 0o700 });
    await fs.promises.writeFile(safeDest, Buffer.from(entry.dataBase64, 'base64'), {
      mode: entry.mode || 0o600,
    });
  }
}

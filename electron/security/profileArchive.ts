import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { deriveSubkeyAndNonce, SecretKeyBuffer } from './cryptoVault.ts';

// ============================================================================
// BrowseNest .bnvault Encrypted Profile Container (Streaming Chunked AEAD)
//
// Format ("BNV1"):
//   Header (25 bytes):
//     Magic: "BNV1" (4B)
//     Version: 0x01 (1B)
//     ArchiveSalt: 16B CSPRNG
//     ChunkPlainMax: UInt32BE (65536 bytes)
//   Followed by N authenticated chunks:
//     PlainLen: UInt32BE (4B)
//     CipherLen: UInt32BE (4B)
//     IsFinal: UInt8 (1B: 0x00 or 0x01)
//     Poly1305Tag: 16B
//     Ciphertext: CipherLen bytes (Brotli-compressed chunk encrypted via ChaCha20-Poly1305)
//
// Each chunk's key/nonce is derived from (ProfileFEK + ArchiveSalt + ChunkIndex)
// and AAD binds (Magic || ArchiveSalt || ChunkIndex || IsFinal || PlainLen)
// -> Defeats chunk reordering, splice, and truncation attacks!
// ============================================================================

const BNV_MAGIC = Buffer.from('BNV1', 'ascii');
const BNV_VERSION = 1;
const CHUNK_PLAIN_SIZE = 64 * 1024;

/**
 * Ephemeral Chromium bloat directories excluded from .bnvault sealing.
 * Keeps encrypted archives lean (typically 1-12 MB instead of 400 MB) and strips
 * local GPU/shader/telemetry caches automatically on every close.
 */
const EXCLUDED_DIR_NAMES = new Set([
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
  'Crowd Deny',
  'SafetyTips',
  'Subresource Filter',
  'OptimizationHints',
  'OptimizationGuidePredictionModels',
  'ComponentUpdater',
  'CertificateRevocation',
  'SSLErrorAssistant',
  'MEIPreload',
  'ZxcvbnData',
  'Service Worker', // Script cache; IndexedDB/Cookies remain preserved
  '_bn_shield_ext', // Re-injected fresh on every launch
  '_bn_ephemeral_cache',
]);

const EXCLUDED_FILE_NAMES = new Set([
  'SingletonLock',
  'SingletonCookie',
  'SingletonSocket',
  'lockfile',
  'LOCK',
  'BrowserMetrics-spare.pma',
]);

interface PackedFileEntry {
  relPath: string; // POSIX normalized relative path
  mode: number;
  dataBase64: string;
}

interface ArchiveManifest {
  format: 'browsenest-profile-v1';
  sealedAt: number;
  files: PackedFileEntry[];
}

async function collectProfileFiles(
  rootDir: string,
  currentDir: string,
  out: PackedFileEntry[],
): Promise<void> {
  let entries: fs.Dirent[];
  try {
    entries = await fs.promises.readdir(currentDir, { withFileTypes: true });
  } catch {
    return;
  }

  for (const entry of entries) {
    if (EXCLUDED_FILE_NAMES.has(entry.name) || entry.name.endsWith('.pma')) {
      continue;
    }
    const fullPath = path.join(currentDir, entry.name);
    const relPosix = path.relative(rootDir, fullPath).split(path.sep).join('/');

    if (entry.isDirectory()) {
      if (EXCLUDED_DIR_NAMES.has(entry.name)) {
        continue;
      }
      await collectProfileFiles(rootDir, fullPath, out);
    } else if (entry.isFile()) {
      try {
        const [stat, content] = await Promise.all([
          fs.promises.stat(fullPath),
          fs.promises.readFile(fullPath),
        ]);
        // Skip unexpectedly huge media blobs > 32 MB inside profile state
        if (stat.size <= 32 * 1024 * 1024) {
          out.push({
            relPath: relPosix,
            mode: stat.mode & 0o777,
            dataBase64: content.toString('base64'),
          });
        }
      } catch {
        // Ignore transient lock files
      }
    }
  }
}

/**
 * Seals a Chromium user-data directory into an atomic, authenticated `.bnvault` file.
 * Returns the final `.bnvault` byte size.
 */
export async function sealProfileDirectoryToVault(
  userDataDir: string,
  vaultFilePath: string,
  profileFek: SecretKeyBuffer,
  profileId: string,
): Promise<number> {
  const files: PackedFileEntry[] = [];
  await collectProfileFiles(userDataDir, userDataDir, files);

  const manifest: ArchiveManifest = {
    format: 'browsenest-profile-v1',
    sealedAt: Date.now(),
    files,
  };

  const serialized = Buffer.from(JSON.stringify(manifest), 'utf8');
  const compressed = zlib.brotliCompressSync(serialized, {
    params: {
      [zlib.constants.BROTLI_PARAM_QUALITY]: 4, // Fast + high ratio on SQLite/JSON
    },
  });
  serialized.fill(0);

  const archiveSalt = crypto.randomBytes(16);
  const tmpPath = `${vaultFilePath}.${crypto.randomBytes(6).toString('hex')}.tmp`;
  await fs.promises.mkdir(path.dirname(vaultFilePath), { recursive: true });

  const fh = await fs.promises.open(tmpPath, 'w', 0o600);
  try {
    const header = Buffer.allocUnsafe(25);
    BNV_MAGIC.copy(header, 0);
    header.writeUInt8(BNV_VERSION, 4);
    archiveSalt.copy(header, 5);
    header.writeUInt32BE(CHUNK_PLAIN_SIZE, 21);
    await fh.write(header, 0, header.length, 0);

    let offset = 0;
    let chunkIndex = 0;
    let filePos = header.length;
    const totalLen = compressed.length;

    do {
      const sliceEnd = Math.min(offset + CHUNK_PLAIN_SIZE, totalLen);
      const plainChunk = compressed.subarray(offset, sliceEnd);
      const isFinal = sliceEnd >= totalLen ? 1 : 0;

      const { subkey, nonce } = deriveSubkeyAndNonce(
        profileFek.bytes,
        archiveSalt,
        `bnv1:${profileId}:chunk:${chunkIndex}`,
      );

      try {
        const cipher = crypto.createCipheriv('chacha20-poly1305', subkey, nonce, {
          authTagLength: 16,
        });
        const aad = Buffer.allocUnsafe(4 + 16 + 4 + 1 + 4);
        BNV_MAGIC.copy(aad, 0);
        archiveSalt.copy(aad, 4);
        aad.writeUInt32BE(chunkIndex, 20);
        aad.writeUInt8(isFinal, 24);
        aad.writeUInt32BE(plainChunk.length, 25);

        cipher.setAAD(aad, { plaintextLength: plainChunk.length });
        const cipherChunk = Buffer.concat([cipher.update(plainChunk), cipher.final()]);
        const tag = cipher.getAuthTag();

        const chunkHeader = Buffer.allocUnsafe(9 + 16);
        chunkHeader.writeUInt32BE(plainChunk.length, 0);
        chunkHeader.writeUInt32BE(cipherChunk.length, 4);
        chunkHeader.writeUInt8(isFinal, 8);
        tag.copy(chunkHeader, 9);

        await fh.write(chunkHeader, 0, chunkHeader.length, filePos);
        filePos += chunkHeader.length;
        if (cipherChunk.length > 0) {
          await fh.write(cipherChunk, 0, cipherChunk.length, filePos);
          filePos += cipherChunk.length;
        }
      } finally {
        subkey.fill(0);
        nonce.fill(0);
      }

      offset = sliceEnd;
      chunkIndex += 1;
    } while (offset < totalLen);

    await fh.sync();
  } finally {
    compressed.fill(0);
    await fh.close();
  }

  // Atomic swap so power loss never corrupts the previous .bnvault
  await fs.promises.rename(tmpPath, vaultFilePath);
  const finalStat = await fs.promises.stat(vaultFilePath);
  return finalStat.size;
}

/**
 * Unseals and authenticates a `.bnvault` container into an isolated runtime directory.
 * Verifies every chunk tag & final-chunk marker to detect truncation or tampering.
 */
export async function unsealVaultToProfileDirectory(
  vaultFilePath: string,
  targetUserDataDir: string,
  profileFek: SecretKeyBuffer,
  profileId: string,
): Promise<void> {
  await fs.promises.mkdir(targetUserDataDir, { recursive: true, mode: 0o700 });

  if (!fs.existsSync(vaultFilePath)) {
    // Fresh profile with no prior .bnvault yet
    return;
  }

  const raw = await fs.promises.readFile(vaultFilePath);
  if (raw.length < 25) {
    throw new Error('Encrypted profile vault is truncated');
  }

  if (!raw.subarray(0, 4).equals(BNV_MAGIC) || raw.readUInt8(4) !== BNV_VERSION) {
    throw new Error('Unsupported or corrupted .bnvault header');
  }

  const archiveSalt = raw.subarray(5, 21);
  let cursor = 25;
  let chunkIndex = 0;
  let sawFinalChunk = false;
  const plainChunks: Buffer[] = [];

  while (cursor < raw.length) {
    if (sawFinalChunk) {
      throw new Error('Trailing unauthenticated data appended after final chunk');
    }
    if (cursor + 25 > raw.length) {
      throw new Error('Truncated .bnvault chunk header');
    }

    const plainLen = raw.readUInt32BE(cursor);
    const cipherLen = raw.readUInt32BE(cursor + 4);
    const isFinal = raw.readUInt8(cursor + 8);
    const tag = raw.subarray(cursor + 9, cursor + 25);
    cursor += 25;

    if (cursor + cipherLen > raw.length) {
      throw new Error('Truncated .bnvault ciphertext payload');
    }
    const cipherChunk = raw.subarray(cursor, cursor + cipherLen);
    cursor += cipherLen;

    const { subkey, nonce } = deriveSubkeyAndNonce(
      profileFek.bytes,
      archiveSalt,
      `bnv1:${profileId}:chunk:${chunkIndex}`,
    );

    try {
      const decipher = crypto.createDecipheriv('chacha20-poly1305', subkey, nonce, {
        authTagLength: 16,
      });
      const aad = Buffer.allocUnsafe(4 + 16 + 4 + 1 + 4);
      BNV_MAGIC.copy(aad, 0);
      archiveSalt.copy(aad, 4);
      aad.writeUInt32BE(chunkIndex, 20);
      aad.writeUInt8(isFinal, 24);
      aad.writeUInt32BE(plainLen, 25);

      decipher.setAAD(aad, { plaintextLength: plainLen });
      decipher.setAuthTag(tag);

      const decrypted = Buffer.concat([decipher.update(cipherChunk), decipher.final()]);
      if (decrypted.length !== plainLen) {
        throw new Error('Chunk length mismatch during .bnvault authentication');
      }
      plainChunks.push(decrypted);
    } finally {
      subkey.fill(0);
      nonce.fill(0);
    }

    if (isFinal === 1) {
      sawFinalChunk = true;
    }
    chunkIndex += 1;
  }

  if (!sawFinalChunk) {
    throw new Error('Truncated .bnvault stream: missing final authenticated chunk');
  }

  const compressed = Buffer.concat(plainChunks);
  for (const c of plainChunks) c.fill(0);

  const decompressed = zlib.brotliDecompressSync(compressed);
  compressed.fill(0);

  try {
    const manifest = JSON.parse(decompressed.toString('utf8')) as ArchiveManifest;
    if (manifest.format !== 'browsenest-profile-v1' || !Array.isArray(manifest.files)) {
      throw new Error('Invalid decrypted profile manifest');
    }

    const resolvedRoot = path.resolve(targetUserDataDir);
    for (const entry of manifest.files) {
      // Strict Path-Traversal Guard (prevents Zip-Slip style escapes)
      const safeDest = path.resolve(resolvedRoot, ...entry.relPath.split('/'));
      if (!safeDest.startsWith(resolvedRoot + path.sep)) {
        throw new Error(`Blocked path traversal in archive entry: ${entry.relPath}`);
      }
      await fs.promises.mkdir(path.dirname(safeDest), { recursive: true });
      const fileBuf = Buffer.from(entry.dataBase64, 'base64');
      await fs.promises.writeFile(safeDest, fileBuf, { mode: entry.mode || 0o600 });
      fileBuf.fill(0);
    }
  } finally {
    decompressed.fill(0);
  }
}

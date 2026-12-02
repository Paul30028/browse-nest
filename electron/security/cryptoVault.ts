import crypto from 'node:crypto';
import { argon2id } from '@noble/hashes/argon2';
import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha2';

// ============================================================================
// BrowseNest Zero-Knowledge Cryptographic Primitives
// - KDF: Argon2id (OWASP standard m = 19 MiB, t = 2, p = 1 -> 256-bit KEK)
// - Envelope AEAD: HKDF-SHA256 One-Time Subkey Isolation + AES-256-GCM
//   (Hardware AES-NI accelerated & 100% native in Electron BoringSSL + OpenSSL)
// - Metadata Protection: 4096-byte Block Padding (defeats cold-disk size leaks)
// - Memory Hygiene: Explicit Buffer.fill(0) zeroization on lock/dispose
// ============================================================================

export interface Argon2Params {
  m: number; // KiB (65536 = 64 MiB)
  t: number; // iterations
  p: number; // parallelism
}

// OWASP Password Storage Cheat Sheet recommended Argon2id parameters (19 MiB, t=2, p=1)
export const DEFAULT_ARGON2_PARAMS: Argon2Params = {
  m: 19456,
  t: 2,
  p: 1,
};

const ENVELOPE_MAGIC = Buffer.from('BNE1', 'ascii'); // 4 bytes
const SALT_LEN = 16;
const TAG_LEN = 16;
const PADDING_BLOCK_SIZE = 4096;

/**
 * Holds raw 256-bit key material in a Buffer that can be deterministically zeroed.
 */
export class SecretKeyBuffer {
  private buf: Buffer | null;

  constructor(raw: Uint8Array | Buffer) {
    this.buf = Buffer.allocUnsafe(raw.byteLength);
    Buffer.from(raw.buffer, raw.byteOffset, raw.byteLength).copy(this.buf);
  }

  static generate256(): SecretKeyBuffer {
    const rnd = crypto.randomBytes(32);
    const key = new SecretKeyBuffer(rnd);
    rnd.fill(0);
    return key;
  }

  static fromHex(hex: string): SecretKeyBuffer {
    if (!/^[0-9a-f]{64}$/i.test(hex)) {
      throw new Error('Invalid 256-bit key hex string');
    }
    const raw = Buffer.from(hex, 'hex');
    const key = new SecretKeyBuffer(raw);
    raw.fill(0);
    return key;
  }

  get bytes(): Buffer {
    if (!this.buf) {
      throw new Error('Cryptographic key has been zeroized (Vault is locked)');
    }
    return this.buf;
  }

  toHex(): string {
    return this.bytes.toString('hex');
  }

  zeroize(): void {
    if (this.buf) {
      this.buf.fill(0);
      this.buf = null;
    }
  }

  get isDestroyed(): boolean {
    return this.buf === null;
  }
}

/**
 * Derives a 256-bit Key Encryption Key (KEK) from a user Master Password via Argon2id.
 */
export function deriveKekFromPassword(
  password: string,
  saltHex: string,
  params: Argon2Params = DEFAULT_ARGON2_PARAMS,
): SecretKeyBuffer {
  const passwordBytes = Buffer.from(password.normalize('NFKC'), 'utf8');
  const saltBytes = Buffer.from(saltHex, 'hex');
  try {
    const derived = argon2id(passwordBytes, saltBytes, {
      m: params.m,
      t: params.t,
      p: params.p,
      dkLen: 32,
    });
    const kek = new SecretKeyBuffer(derived);
    derived.fill(0);
    return kek;
  } finally {
    passwordBytes.fill(0);
    saltBytes.fill(0);
  }
}

/**
 * Derives a unique one-time (subkey 32B + nonce 12B) pair from a master key
 * and a fresh 128-bit random salt via HKDF-SHA256.
 * Because every encryption derives a fresh single-use 256-bit key (N=1),
 * AES-256-GCM nonce-reuse risk is mathematically eliminated while running
 * with full hardware AES-NI acceleration in Chromium BoringSSL and OpenSSL.
 */
export function deriveSubkeyAndNonce(
  masterKey: Buffer,
  recordSalt: Buffer,
  contextInfo: string,
): { subkey: Buffer; nonce: Buffer } {
  const infoBytes = Buffer.from(contextInfo, 'utf8');
  const material = hkdf(sha256, masterKey, recordSalt, infoBytes, 44);
  const subkey = Buffer.allocUnsafe(32);
  const nonce = Buffer.allocUnsafe(12);
  Buffer.from(material.buffer, material.byteOffset, 32).copy(subkey, 0);
  Buffer.from(material.buffer, material.byteOffset + 32, 12).copy(nonce, 0);
  material.fill(0);
  return { subkey, nonce };
}

/**
 * Low-level BoringSSL/OpenSSL compatible AES-256-GCM seal with explicit AAD.
 */
export function aeadSealRaw(
  subkey: Buffer,
  nonce: Buffer,
  plaintext: Buffer,
  aad: Buffer,
): { ciphertext: Buffer; tag: Buffer } {
  const cipher = crypto.createCipheriv('aes-256-gcm', subkey, nonce, {
    authTagLength: TAG_LEN,
  });
  cipher.setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return { ciphertext, tag };
}

/**
 * Low-level BoringSSL/OpenSSL compatible AES-256-GCM open with explicit AAD.
 */
export function aeadOpenRaw(
  subkey: Buffer,
  nonce: Buffer,
  ciphertext: Buffer,
  tag: Buffer,
  aad: Buffer,
): Buffer {
  const decipher = crypto.createDecipheriv('aes-256-gcm', subkey, nonce, {
    authTagLength: TAG_LEN,
  });
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

/**
 * Encrypts an arbitrary Buffer using HKDF-AES-256-GCM with AAD context binding.
 * Wire format: Magic("BNE1", 4B) || RecordSalt(16B) || GCMTag(16B) || Ciphertext
 */
export function sealEnvelope(
  key: SecretKeyBuffer,
  plaintext: Buffer,
  aadContext: string,
): Buffer {
  const recordSalt = crypto.randomBytes(SALT_LEN);
  const { subkey, nonce } = deriveSubkeyAndNonce(
    key.bytes,
    recordSalt,
    `browsenest:envelope:${aadContext}`,
  );

  try {
    const aad = Buffer.concat([ENVELOPE_MAGIC, recordSalt, Buffer.from(aadContext, 'utf8')]);
    const { ciphertext, tag } = aeadSealRaw(subkey, nonce, plaintext, aad);
    return Buffer.concat([ENVELOPE_MAGIC, recordSalt, tag, ciphertext]);
  } finally {
    subkey.fill(0);
    nonce.fill(0);
  }
}

/**
 * Decrypts and authenticates an HKDF-AES-256-GCM envelope.
 * Throws immediately on wrong key, tampered header, or modified AAD context.
 */
export function openEnvelope(
  key: SecretKeyBuffer,
  payload: Buffer,
  aadContext: string,
): Buffer {
  if (payload.length < ENVELOPE_MAGIC.length + SALT_LEN + TAG_LEN) {
    throw new Error('Malformed or truncated encrypted envelope');
  }
  const magic = payload.subarray(0, 4);
  if (!magic.equals(ENVELOPE_MAGIC)) {
    throw new Error('Invalid envelope magic header');
  }

  const recordSalt = payload.subarray(4, 4 + SALT_LEN);
  const tag = payload.subarray(4 + SALT_LEN, 4 + SALT_LEN + TAG_LEN);
  const ciphertext = payload.subarray(4 + SALT_LEN + TAG_LEN);

  const { subkey, nonce } = deriveSubkeyAndNonce(
    key.bytes,
    recordSalt,
    `browsenest:envelope:${aadContext}`,
  );

  try {
    const aad = Buffer.concat([ENVELOPE_MAGIC, recordSalt, Buffer.from(aadContext, 'utf8')]);
    return aeadOpenRaw(subkey, nonce, ciphertext, tag, aad);
  } finally {
    subkey.fill(0);
    nonce.fill(0);
  }
}

/**
 * Pads serialized payload to uniform 4096-byte multiples so cold-disk analysis
 * cannot infer how many profiles or proxies exist inside the vault.
 * Framed format: RealLength(UInt32BE, 4B) || Data || RandomPadding
 */
export function padToBlockBoundary(data: Buffer, blockSize = PADDING_BLOCK_SIZE): Buffer {
  const minTotal = 4 + data.length;
  const alignedLength = Math.ceil(minTotal / blockSize) * blockSize;
  const padded = Buffer.allocUnsafe(alignedLength);
  padded.writeUInt32BE(data.length, 0);
  data.copy(padded, 4);
  if (alignedLength > minTotal) {
    crypto.randomFillSync(padded, minTotal, alignedLength - minTotal);
  }
  return padded;
}

export function unpadFromBlockBoundary(padded: Buffer): Buffer {
  if (padded.length < 4) {
    throw new Error('Corrupted padded block');
  }
  const realLength = padded.readUInt32BE(0);
  if (realLength > padded.length - 4) {
    throw new Error('Invalid padded payload length');
  }
  return Buffer.from(padded.subarray(4, 4 + realLength));
}

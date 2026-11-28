/**
 * Argon2id — Modern memory-hard password hashing per RFC 9106
 * Uses @noble/hashes argon2id implementation
 */
import { argon2idAsync as nobleArgon2id } from '@noble/hashes/argon2.js';

function toHex(buf: Uint8Array): string {
  return Array.from(buf).map(b => b.toString(16).padStart(2, '0')).join('');
}

const encoder = new TextEncoder();

export function encodeArgon2Salt(salt: string): Uint8Array {
  const bytes = encoder.encode(salt);
  if (bytes.length < 8) throw new RangeError('Enter a salt of at least 8 UTF-8 bytes.');
  return bytes;
}

export interface Argon2Result {
  hex: string;
  timeMs: number;
  t: number;
  m: number;
  p: number;
  dkLen: number;
}

/**
 * Derive key using Argon2id.
 * Parameters per RFC 9106: t = time cost, m = memory cost (KiB), p = parallelism.
 */
export async function deriveArgon2id(
  password: string,
  salt: string,
  t: number,
  m: number,
  p: number,
  dkLen: number,
): Promise<Argon2Result> {
  const saltBytes = encodeArgon2Salt(salt);
  const t0 = performance.now();
  const dk = await nobleArgon2id(encoder.encode(password), saltBytes, { t, m, p, dkLen });
  const timeMs = performance.now() - t0;
  return { hex: toHex(dk), timeMs, t, m, p, dkLen };
}

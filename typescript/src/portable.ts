/**
 * The same verifier in pure JavaScript, for React Native and runtimes without Node's crypto.
 * Needs @noble/post-quantum, @noble/curves and @noble/hashes. The noble post-quantum library
 * says it has not been independently audited.
 */
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { Verifier as CoreVerifier, type CryptoBackend, type Options } from "./core.js";

export * from "./core.js";

const toInteger = (bytes: Uint8Array) => bytes.reduce((n, byte) => (n << 8n) | BigInt(byte), 0n);

/** DER prefix of a SHA-256 DigestInfo (RFC 8017, 9.2). */
const DIGEST_INFO = [0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
  0x05, 0x00, 0x04, 0x20];

/** RSASSA-PKCS1-v1_5 verification: builds the one valid encoding and compares all of it. */
function rs256(n: Uint8Array, e: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  if (signature.length !== n.length) return false;
  const modulus = toInteger(n);
  let exponent = toInteger(e);
  let base = toInteger(signature);
  if (base >= modulus || exponent < 3n || exponent > 0xffffffffn) return false;
  let result = 1n;
  for (; exponent > 0n; exponent >>= 1n) {
    if (exponent & 1n) result = (result * base) % modulus;
    base = (base * base) % modulus;
  }
  const tail = [...DIGEST_INFO, ...sha256(message)];
  const padding = n.length - tail.length - 3;
  const expected = [0x00, 0x01, ...new Array<number>(padding).fill(0xff), 0x00, ...tail];
  return result === expected.reduce((x, byte) => (x << 8n) | BigInt(byte), 0n);
}

const portable: CryptoBackend = {
  rs256,
  mlDsa65: (pub, message, signature) => ml_dsa65.verify(signature, message, pub),
  // zip215: false gives the strict RFC 8032 rules the other implementations use
  ed25519: (pub, message, signature) => ed25519.verify(signature, message, pub, { zip215: false }),
};

export class Verifier extends CoreVerifier {
  constructor(options: Options) {
    super(options, portable);
  }
}

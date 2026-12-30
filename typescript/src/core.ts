export const RS256 = "RS256";
export const ML_DSA_65 = "ML-DSA-65";
export const WHYDAH_HYBRID = "WHYDAH-ML-DSA-65-Ed25519";
/** The name Whydah-OAuth2Service 4.0.0 emits. Deprecated. */
export const WHYDAH_HYBRID_4_0_0 = "ML-DSA-65-Ed25519";

export type Algorithm =
  | typeof RS256
  | typeof ML_DSA_65
  | typeof WHYDAH_HYBRID
  | typeof WHYDAH_HYBRID_4_0_0;

const SUPPORTED: readonly string[] = [RS256, ML_DSA_65, WHYDAH_HYBRID, WHYDAH_HYBRID_4_0_0];
const MLDSA_PUB = 1952, ED_PUB = 32, MLDSA_SIG = 3309, ED_SIG = 64;
const SKEW = 60;
const KEY_TTL = 3_600_000, MIN_REFETCH = 60_000;
const BASE64URL = /^[A-Za-z0-9_-]+$/;

/** The token was rejected. The message never contains the token. */
export class InvalidTokenError extends Error {
  override name = "InvalidTokenError";
}

export type Claims = Record<string, unknown>;

export interface Options {
  issuer: string;
  clientId: string;
  /** Required. List only the algorithms this application should trust. */
  accept: Algorithm[];
  /** Returns the JWKS document as JSON. Default: fetched from the issuer over https. */
  jwks?: () => string | Promise<string>;
  /** Seconds since the epoch. */
  clock?: () => number;
}

export type Jwk = Record<string, unknown>;

/** The three signature checks. Each returns false (or throws) for a bad signature. */
export interface CryptoBackend {
  rs256(modulus: Uint8Array, exponent: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean;
  mlDsa65(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean;
  ed25519(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean;
}

const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

// Written out because React Native has neither Buffer nor, on older engines, TextDecoder.
function decode(part: unknown): Uint8Array {
  if (typeof part !== "string" || !BASE64URL.test(part) || part.length % 4 === 1) {
    throw new InvalidTokenError("not base64url");
  }
  const out = new Uint8Array(Math.floor((part.length * 3) / 4));
  let bits = 0, held = 0, at = 0;
  for (const c of part) {
    held = ((held << 6) | B64.indexOf(c)) & 0xffffff;
    bits += 6;
    if (bits >= 8) out[at++] = (held >> (bits -= 8)) & 0xff;
  }
  return out;
}

function utf8(data: Uint8Array): string {
  let escaped = "";
  for (const byte of data) escaped += "%" + byte.toString(16).padStart(2, "0");
  return decodeURIComponent(escaped); // throws on invalid UTF-8
}

function object(data: Uint8Array): Record<string, unknown> {
  let value: unknown;
  try {
    value = JSON.parse(utf8(data));
  } catch {
    throw new InvalidTokenError("not JSON");
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new InvalidTokenError("not a JSON object");
  }
  return value as Record<string, unknown>;
}

function httpJwks(url: string): () => Promise<string> {
  if (!/^(https:\/\/|http:\/\/(localhost|127\.0\.0\.1)[:/])/.test(url)) {
    throw new Error("the JWKS must be fetched over https");
  }
  return async () => {
    const abort = new AbortController();
    const timer = setTimeout(() => abort.abort(), 10_000);
    try {
      const response = await fetch(url, { signal: abort.signal, redirect: "error" });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      return await response.text();
    } finally {
      clearTimeout(timer);
    }
  };
}

function signatureValid(crypto: CryptoBackend, alg: Algorithm, jwk: Jwk, message: Uint8Array, signature: Uint8Array): boolean {
  if (alg === RS256) {
    const modulus = decode(jwk.n);
    const lead = modulus.findIndex((byte) => byte !== 0);
    if (lead < 0 || (modulus.length - lead) * 8 < 2048) throw new InvalidTokenError("RSA key too small");
    return crypto.rs256(modulus.subarray(lead), decode(jwk.e), message, signature);
  }
  const hybrid = alg !== ML_DSA_65;
  const pub = decode(jwk.pub);
  if (pub.length !== MLDSA_PUB + (hybrid ? ED_PUB : 0) || signature.length !== MLDSA_SIG + (hybrid ? ED_SIG : 0)) {
    throw new InvalidTokenError("wrong key or signature length");
  }
  const mldsaOk = crypto.mlDsa65(pub.subarray(0, MLDSA_PUB), message, signature.subarray(0, MLDSA_SIG));
  if (!hybrid) return mldsaOk;
  // both are always computed; the token needs both
  const edOk = crypto.ed25519(pub.subarray(MLDSA_PUB), message, signature.subarray(MLDSA_SIG));
  return mldsaOk && edOk;
}

export class Verifier {
  readonly #issuer: string;
  readonly #clientId: string;
  readonly #accept: ReadonlySet<string>;
  readonly #fetch: () => string | Promise<string>;
  readonly #clock: () => number;
  #keys = new Map<string, Jwk>();
  #fetchedAt: number | undefined;
  #loading: Promise<void> | undefined;
  readonly #crypto: CryptoBackend;

  constructor({ issuer, clientId, accept, jwks, clock }: Options, crypto: CryptoBackend) {
    this.#crypto = crypto;
    if (!issuer || !clientId || !accept?.length) throw new Error("issuer, clientId and accept are required");
    const unsupported = accept.filter((a) => !SUPPORTED.includes(a));
    if (unsupported.length) throw new Error(`unsupported algorithms: ${unsupported.join(", ")}`);
    this.#accept = new Set(accept);
    if (this.#accept.has(RS256) && this.#accept.size > 1) {
      console.warn(
        "RS256 is accepted next to a post-quantum algorithm: a forger only needs to break RS256. " +
          "Remove it when the migration is done.",
      );
    }
    this.#issuer = issuer.replace(/\/+$/, "");
    this.#clientId = clientId;
    this.#fetch = jwks ?? httpJwks(`${this.#issuer}/.well-known/jwks.json`);
    this.#clock = clock ?? (() => Date.now() / 1000);
  }

  /** Resolves to the claims, or rejects with InvalidTokenError. */
  async verify(token: string, nonce?: string | null): Promise<Claims> {
    const parts = typeof token === "string" ? token.split(".") : [];
    if (parts.length !== 3) throw new InvalidTokenError("not a compact JWS");
    const [h, p, s] = parts as [string, string, string];
    const header = object(decode(h));
    const { alg, kid } = header;
    if (typeof alg !== "string" || !this.#accept.has(alg)) throw new InvalidTokenError("algorithm not accepted");
    if ("crit" in header) throw new InvalidTokenError("critical headers are not supported");
    if (typeof kid !== "string") throw new InvalidTokenError("no kid");
    const signature = decode(s);
    const jwk = await this.#key(kid);
    if (jwk.alg !== alg && !(alg === RS256 && jwk.alg === undefined)) {
      throw new InvalidTokenError("key is for another algorithm");
    }
    if (jwk.kty !== (alg === RS256 ? "RSA" : "AKP")) throw new InvalidTokenError("wrong key type");
    let ok = false;
    try {
      // header and claims are checked base64url, so every character is ASCII
      decode(p);
      const message = Uint8Array.from(`${h}.${p}`, (c) => c.charCodeAt(0));
      ok = signatureValid(this.#crypto, alg as Algorithm, jwk, message, signature);
    } catch (error) {
      if (error instanceof InvalidTokenError) throw error;
    }
    if (!ok) throw new InvalidTokenError("signature invalid");
    const claims = object(decode(p));
    this.#checkClaims(claims, nonce);
    return claims;
  }

  #checkClaims(claims: Claims, nonce?: string | null): void {
    const now = this.#clock();
    const { iss, aud, azp, exp, nbf } = claims;
    if (typeof iss !== "string" || iss.replace(/\/+$/, "") !== this.#issuer) throw new InvalidTokenError("wrong issuer");
    const audiences = Array.isArray(aud) ? aud : [aud];
    if (!audiences.includes(this.#clientId)) throw new InvalidTokenError("wrong audience");
    if ((audiences.length > 1 || "azp" in claims) && azp !== this.#clientId) {
      throw new InvalidTokenError("wrong authorized party");
    }
    if (typeof exp !== "number" || exp + SKEW <= now) throw new InvalidTokenError("expired or no exp");
    if (typeof nbf === "number" && nbf - SKEW > now) throw new InvalidTokenError("not yet valid");
    if (nonce != null && claims.nonce !== nonce) throw new InvalidTokenError("wrong nonce");
  }

  async #key(kid: string): Promise<Jwk> {
    const age = this.#fetchedAt === undefined ? Infinity : performance.now() - this.#fetchedAt;
    if (this.#loading || age >= KEY_TTL || (!this.#keys.has(kid) && age >= MIN_REFETCH)) {
      // concurrent callers share one fetch
      this.#loading ??= this.#load(age >= KEY_TTL).finally(() => (this.#loading = undefined));
      await this.#loading;
    }
    const key = this.#keys.get(kid);
    if (!key) throw new InvalidTokenError("unknown kid");
    return key;
  }

  async #load(stale: boolean): Promise<void> {
    try {
      const { keys } = JSON.parse(await this.#fetch()) as { keys: Jwk[] };
      // replaced as a whole, so a withdrawn key stops working
      this.#keys = new Map(keys.filter((k) => typeof k?.kid === "string").map((k) => [k.kid as string, k]));
      this.#fetchedAt = performance.now();
    } catch (error) {
      if (stale) this.#keys = new Map();
      this.#fetchedAt = stale ? undefined : performance.now();
      throw new InvalidTokenError(`cannot read the JWKS (${(error as Error).name})`);
    }
  }
}

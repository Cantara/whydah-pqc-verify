/**
 * Verify Whydah ID tokens on Node 24.7+, with no runtime dependencies.
 * For React Native and older runtimes, import "@cantara/whydah-pqc-verify/portable".
 * See spec/whydah-hybrid-v1.md. Verification only.
 */
import { createPublicKey, verify, type JsonWebKey } from "node:crypto";
import { Verifier as CoreVerifier, ML_DSA_65, type CryptoBackend, type Options } from "./core.js";

export * from "./core.js";

const b64 = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64url");
const key = (jwk: object) => createPublicKey({ key: jwk as JsonWebKey, format: "jwk" });

const node: CryptoBackend = {
  rs256: (n, e, message, signature) => verify("sha256", message, key({ kty: "RSA", n: b64(n), e: b64(e) }), signature),
  mlDsa65: (pub, message, signature) =>
    verify(null, message, key({ kty: "AKP", alg: ML_DSA_65, pub: b64(pub) }), signature),
  ed25519: (pub, message, signature) =>
    verify(null, message, key({ kty: "OKP", crv: "Ed25519", x: b64(pub) }), signature),
};

export class Verifier extends CoreVerifier {
  constructor(options: Options) {
    super(options, node);
  }
}

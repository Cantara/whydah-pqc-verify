// The shared vectors: every language implementation must agree on them.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import * as node from "../dist/index.js";
import * as portable from "../dist/portable.js";

const read = (name) => readFileSync(new URL(`../../vectors/${name}`, import.meta.url), "utf8");
const suite = JSON.parse(read("cases.json"));
const jwks = read("jwks.json");

for (const [backend, { InvalidTokenError, Verifier }] of Object.entries({ node, portable })) {
  for (const c of suite.cases) {
    test(`${backend}: ${c.name}`, async () => {
      const verifier = new Verifier({
        issuer: suite.issuer, clientId: suite.clientId, accept: c.accept,
        jwks: () => jwks, clock: () => suite.now,
      });
      const result = verifier.verify(c.token, c.nonce);
      if (c.valid) assert.equal((await result).sub, "alice");
      else await assert.rejects(result, InvalidTokenError);
    });
  }
}

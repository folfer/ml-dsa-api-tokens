/**
 * Token size + sign/verify throughput for ES256, EdDSA and ML-DSA, and an empirical check of
 * Node's default HTTP header limit. Prints Markdown. Usage: pnpm bench [ms-per-measurement]
 */
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { generateKeyPairSync, randomUUID, type KeyObject } from "node:crypto";
import http from "node:http";
import type { AddressInfo } from "node:net";
import os from "node:os";
import { signToken, thumbprint, verifyToken, type Alg } from "../src/jws.ts";

const MS = Number(process.argv[2] ?? 1000);

// Best of 5 short timed loops: a stall (GC, scheduler, machine sleep) can only lower a sample.
// ponytail: no statistics beyond that; expect ±5–10% run to run.
function opsPerSec(fn: () => unknown): number {
  for (let i = 0; i < 20; i++) fn();
  let best = 0;
  for (let round = 0; round < 5; round++) {
    let n = 0;
    const start = performance.now();
    let now = start;
    while ((now = performance.now()) - start < MS / 5) {
      fn();
      n++;
    }
    best = Math.max(best, n / ((now - start) / 1000));
  }
  return best;
}
const fmt = (n: number) => Math.round(n).toLocaleString("en-US");

const pairs: Record<Alg, { privateKey: KeyObject; publicKey: KeyObject }> = {
  ES256: generateKeyPairSync("ec", { namedCurve: "P-256" }),
  EdDSA: generateKeyPairSync("ed25519"),
  "ML-DSA-44": generateKeyPairSync("ml-dsa-44"),
  "ML-DSA-65": generateKeyPairSync("ml-dsa-65"),
  "ML-DSA-87": generateKeyPairSync("ml-dsa-87"),
};

// A realistic access token: issuer, subject, audience, scopes, jti, kid.
const claims = () => ({ iss: "https://auth.example.com", sub: "user_8f14e45fceea167a", aud: "api.example.com", scope: "orders:read orders:write", jti: randomUUID() });
const kidFor = (k: KeyObject) => thumbprint(k.export({ format: "jwk" }));

console.log(`## Benchmark (${new Date().toISOString().slice(0, 10)})\n`);
console.log(`- Machine: ${os.cpus()[0].model}, ${os.cpus().length} cores, ${os.platform()} ${os.release()} (${os.arch()})`);
console.log(`- Runtime: Node ${process.version}, OpenSSL ${process.versions.openssl}`);
console.log(`- Each cell: best of 5 × ${MS / 5} ms timed loops, single thread; sign/verify go through src/jws.ts (JSON + base64url included)\n`);

console.log("| alg | public key (B) | signature (B) | token length (chars) | sign ops/s | verify ops/s |");
console.log("| --- | ---: | ---: | ---: | ---: | ---: |");
const tokens = {} as Record<Alg, string>;
for (const alg of Object.keys(pairs) as Alg[]) {
  const { privateKey, publicKey } = pairs[alg];
  const kid = kidFor(publicKey);
  const token = (tokens[alg] = signToken(claims(), privateKey, { kid }));
  const sigBytes = Buffer.from(token.split(".")[2], "base64url").length;
  const jwk = publicKey.export({ format: "jwk" });
  const pubBytes = jwk.kty === "AKP" ? Buffer.from(jwk.pub as string, "base64url").length : jwk.kty === "EC" ? 65 : 32;
  const signRate = opsPerSec(() => signToken(claims(), privateKey, { kid }));
  const signedAt = Date.now();
  const verifyRate = opsPerSec(() => verifyToken(token, publicKey, { algorithms: [alg], now: signedAt }));
  console.log(`| ${alg} | ${pubBytes} | ${sigBytes} | ${token.length} | ${fmt(signRate)} | ${fmt(verifyRate)} |`);
}

// Pure-JS ML-DSA-65 (what a browser or an edge runtime without native ML-DSA would use).
{
  const seed = Buffer.from(pairs["ML-DSA-65"].privateKey.export({ format: "jwk" }).priv as string, "base64url");
  const { secretKey, publicKey } = ml_dsa65.keygen(seed);
  const [h, p, s] = tokens["ML-DSA-65"].split(".");
  const input = Buffer.from(`${h}.${p}`);
  const sig = Buffer.from(s, "base64url");
  console.log(`| ML-DSA-65 · @noble/post-quantum (pure JS, raw sign/verify) | 1952 | 3309 | ${tokens["ML-DSA-65"].length} | ${fmt(opsPerSec(() => ml_dsa65.sign(input, secretKey)))} | ${fmt(opsPerSec(() => ml_dsa65.verify(sig, input, publicKey)))} |`);
}

// Empirical: does a default Node http server accept `Authorization: Bearer <token>`? And where is the cliff?
const server = http.createServer((_req, res) => res.end("ok"));
await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
const port = (server.address() as AddressInfo).port;
const status = (headers: Record<string, string>) =>
  new Promise<number>((resolve) => {
    const req = http.request({ port, host: "127.0.0.1", headers, agent: false }, (res) => {
      res.resume();
      resolve(res.statusCode ?? 0);
    });
    req.on("error", () => resolve(0));
    req.end();
  });

let lo = 0;
let hi = 64 * 1024;
while (lo < hi) {
  const mid = Math.ceil((lo + hi) / 2);
  if ((await status({ authorization: "x".repeat(mid) })) === 200) lo = mid;
  else hi = mid - 1;
}
console.log(`\nNode ${process.version} default http server (maxHeaderSize ${http.maxHeaderSize} B for the whole header block): largest accepted Authorization value = ${lo} chars, next byte → HTTP ${await status({ authorization: "x".repeat(lo + 1) })}.`);
for (const alg of Object.keys(tokens) as Alg[]) {
  const t = tokens[alg];
  const one = await status({ authorization: `Bearer ${t}` });
  // Same token as access + id + refresh cookies in one Cookie header: a common SPA/BFF pattern.
  const three = await status({ cookie: `access=${t}; id=${t}; refresh=${t}` });
  console.log(`- ${alg}: Authorization header → ${one}; three such cookies in one Cookie header (${3 * t.length + 27} chars) → ${three}`);
}
server.close();

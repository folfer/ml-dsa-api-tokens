# ml-dsa-api-tokens
> Post-quantum API tokens: JWTs signed with **ML-DSA-65** (FIPS 204, JOSE per [RFC 9964](https://datatracker.ietf.org/doc/rfc9964/)) using only `node:crypto`, plus Express middleware and a measured look at where these 4.8 KB tokens break real limits.

[![CI](https://github.com/folfer/ml-dsa-api-tokens/actions/workflows/ci.yml/badge.svg)](https://github.com/folfer/ml-dsa-api-tokens/actions/workflows/ci.yml) ![License: MIT](https://img.shields.io/badge/license-MIT-blue) ![TypeScript](https://img.shields.io/badge/TypeScript-Node%2024-3178c6)

## What this demonstrates

- **Post-quantum signatures on Node's native crypto**: Node 24.13 (OpenSSL 3.5) signs and verifies ML-DSA-44/65/87 and imports and exports RFC 9964 `AKP` JWKs, with no extra crypto dependency.
- **A JWS implementation that is small but safe**: the algorithm allow-list is required, the algorithm comes from the key and never from the token, `none` and `crit` are rejected, `exp` is required, and `iss`/`aud` are checked when configured.
- **Interoperability**: tests check our tokens against an independent ML-DSA implementation (`@noble/post-quantum`), in both directions. They also check that the JWK `priv` seed regenerates the same key pair, which is RFC 9964's seed format.
- **Operational trade-offs, measured**: token size and sign/verify throughput against ES256 and EdDSA, plus the browser cookie and HTTP header limits that ML-DSA tokens actually hit.
- **A documented route to cloud KMS signing** (AWS KMS and Google Cloud KMS) for keeping the private key out of the application.

## Architecture

```mermaid
flowchart LR
  C[Client] -- "POST /token" --> I["Issuer (server.ts)<br/>signToken() · ML-DSA-65 private key"]
  I -- "access_token (≈4.7 KB)" --> C
  C -- "GET /me<br/>Authorization: Bearer …" --> M["requireToken() middleware<br/>verifyToken(): alg allow-list → key/alg match<br/>→ ML-DSA verify → exp / nbf / iss / aud"]
  M -- "res.locals.auth = claims" --> H[Route handler]
  V[Other services] -- "GET /.well-known/jwks.json<br/>(kty: AKP, alg: ML-DSA-65)" --> I
  K[(AWS KMS / Cloud KMS<br/>optional, not executed)] -. "Sign(header.payload)" .-> I
```

## Quick start

```bash
pnpm install
pnpm start                                    # http://localhost:3000, throwaway ML-DSA-65 key

TOKEN=$(curl -s -X POST localhost:3000/token -H 'content-type: application/json' -d '{"sub":"victor"}' | jq -r .access_token)
echo ${#TOKEN}                                # ≈ 4700 characters
curl -s localhost:3000/me -H "authorization: Bearer $TOKEN"
curl -s localhost:3000/.well-known/jwks.json  # public key as an AKP JWK

pnpm -s keygen >> .env                         # persistent key (TOKEN_PRIVATE_JWK); never commit .env
pnpm bench                                    # ≈ 15 s
pnpm test && pnpm typecheck
```

Library use:

```ts
import { generateKeyPairSync } from "node:crypto";
import { signToken, verifyToken } from "./src/jws.ts";

const { privateKey, publicKey } = generateKeyPairSync("ml-dsa-65");
const token = signToken({ sub: "user_1", aud: "api" }, privateKey, { expiresInSec: 900 });
const claims = verifyToken(token, publicKey, { algorithms: ["ML-DSA-65"], audience: "api" });
```

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `PORT` | `3000` | Demo server port |
| `TOKEN_PRIVATE_JWK` | – | ML-DSA-65 private key as an AKP JWK (`pnpm keygen`). When empty, a new key is generated at each start and earlier tokens stop verifying. Loaded from `.env` by `pnpm start`. |

## How it works

- **`src/jws.ts`** (≈100 lines) does compact JWS for `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `ES256` and `EdDSA`.
  - **Signing**: `crypto.sign(null, input, mlDsaKey)` is *pure* ML-DSA with an empty context string, which is exactly what RFC 9964 requires. ES256 uses `dsaEncoding: "ieee-p1363"`, because JWS needs raw `r‖s` and not DER.
  - **Verifying**: the header `alg` must be in the caller's `algorithms` list **and** equal the algorithm derived from the verification key. That blocks `alg: none` and the classic key/algorithm confusion attacks. `crit` is rejected because we implement no extensions. `exp` is required, with optional clock tolerance, and `nbf`, `iss` and `aud` are checked.
  - `thumbprint()` computes the RFC 7638 `kid`. For `AKP` keys it hashes `alg`, `kty` and `pub`, as RFC 9964 specifies.
- **`src/middleware.ts`** reads `Authorization: Bearer`, puts the claims in `res.locals.auth`, and answers failures with RFC 6750 `401` + `WWW-Authenticate`. A request with no token gets a bare `Bearer` challenge, and a bad token gets `error="invalid_token"`.
- **`src/server.ts`** is the Express 5 demo: `/token` (a toy issuer), `/me` (protected) and `/.well-known/jwks.json`.
- **`bench/bench.ts`** measures sizes and throughput, and probes a real default Node HTTP server to find its header limit.

A token header looks like `{"alg":"ML-DSA-65","typ":"JWT","kid":"<43-char thumbprint>"}`. The signature is always 3309 bytes, which is 4412 base64url characters.

### Standards status (checked 2026-12-17)

- **FIPS 204** (ML-DSA) is final since August 2024.
- **[RFC 9964](https://datatracker.ietf.org/doc/rfc9964/)** "ML-DSA for JOSE and COSE" was published in May 2026 as a Proposed Standard (previously `draft-ietf-cose-dilithium`). It registers `ML-DSA-44/65/87` as JWS `alg` values and the `AKP` key type (`pub` holds the public key and `priv` holds the 32-byte seed). It requires an empty context string and does not define HashML-DSA for JOSE.

## Results

Measured on **2026-12-17**, Apple M3 Pro (11 cores), macOS (Darwin 24.1.0, arm64), **Node v24.13.0 / OpenSSL 3.5.4**. Each cell is the best of 5 × 200 ms timed loops on one thread. Sign and verify go through `src/jws.ts`, so JSON and base64url work is included. Claims are realistic: `iss`, `sub`, `aud`, `scope`, `jti`, `iat`, `exp` and a `kid` header. Raw output is in [`results/bench-2026-12-17.md`](results/bench-2026-12-17.md).

| alg | public key (B) | signature (B) | token length (chars) | sign ops/s | verify ops/s |
| --- | ---: | ---: | ---: | ---: | ---: |
| ES256 | 65 | 64 | 464 | 36,093 | 15,497 |
| EdDSA | 32 | 64 | 464 | 26,628 | 9,940 |
| ML-DSA-44 | 1312 | 2420 | 3610 | 2,530 | 11,588 |
| **ML-DSA-65** | 1952 | 3309 | **4795** | **1,567** | **7,716** |
| ML-DSA-87 | 2592 | 4627 | 6553 | 1,349 | 4,998 |
| ML-DSA-65 · @noble/post-quantum (pure JS, raw sign/verify) | 1952 | 3309 | 4795 | 1,813 | 5,060 |

- **Size is the real cost.** An ML-DSA-65 token is **10.3×** the size of an ES256 token (4795 vs 464 chars), and every authenticated request carries it.
- **Verification is cheap and signing is not.** ML-DSA-65 verifies at half the speed of ES256, and ML-DSA-44 verifies *faster* than EdDSA. Signing is ~23× slower than ES256 (≈0.64 ms per token), which is fine for an issuer but not something to do on every request.
- On this machine, OpenSSL 3.5.4's ML-DSA-65 signing was **not faster than pure-JS noble**, even accounting for our JSON overhead (1,567 vs 1,813 ops/s). Native verification was 1.5× faster.

### Where ML-DSA tokens break common limits

Sizes of what actually travels on the wire, in characters, using the tokens above:

| | ES256 / EdDSA | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
| --- | ---: | ---: | ---: | ---: |
| `Authorization: Bearer <token>` header line | 486 | 3632 | 4817 | 6575 |
| One cookie `access=<token>` (name + value) | 471 | 3617 | 4802 | 6560 |
| `Cookie` header value with access + id + refresh tokens | 1419 | 10857 | 14412 | 19686 |

| Limit (default) | Size | How we know | What breaks |
| --- | --- | --- | --- |
| Browser, one cookie (name + value) | 4096 | **Measured** in Chromium 156: `probe=` + 4091 chars stored, one more char dropped. A real 4688-char ML-DSA-65 token from `/token` was **silently not stored**. ([RFC 6265 §6.1](https://www.rfc-editor.org/rfc/rfc6265#section-6.1) only sets a 4096-byte minimum.) | **ML-DSA-65 and ML-DSA-87 cannot live in a cookie.** ML-DSA-44 fits with ≈480 chars to spare. |
| nginx, one header line (`large_client_header_buffers 4 8k`) | 8 KB | [nginx docs](https://nginx.org/en/docs/http/ngx_http_core_module.html#large_client_header_buffers) → `400 Bad Request` | A bearer header fits at every level (ML-DSA-87 has ≈1.6 KB to spare). A **3-token `Cookie` header breaks at every ML-DSA level.** |
| Apache httpd `LimitRequestFieldSize` | 8190 B | [Apache docs](https://httpd.apache.org/docs/2.4/mod/core.html#limitrequestfieldsize) | Same as nginx |
| Node.js `http` (`maxHeaderSize`, whole header block) | 16 KB | **Measured**: a 16,335-char `Authorization` value is accepted and one more char returns `431` | The 3-token cookie set with **ML-DSA-87 → 431 (measured)**. ML-DSA-65 passes with ≈1.9 KB left for every other header. |
| AWS Application Load Balancer, single header | 16 K | [ALB quotas](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-limits.html) (entire request header: 64 K) | 3-token `Cookie` header with ML-DSA-87 |
| Cloudflare, all request headers | 128 KB | [Cloudflare connection limits](https://developers.cloudflare.com/fundamentals/reference/connection-limits/) | Nothing here |

Practical takeaways:
- Send ML-DSA tokens in the `Authorization` header.
- Keep browser sessions as an opaque session id, the BFF pattern, instead of putting PQ JWTs in cookies.
- If tokens must be in cookies, ML-DSA-44 is the only level that fits, and only with small claims.
- The nginx and Apache rows come from their documented defaults. We did not run those servers here, because Docker was unavailable on the test machine.

## Signing with a cloud KMS (documented, not executed)

Keeping the issuer's private key in an HSM-backed KMS is the production-grade setup. Both major clouds offer ML-DSA, and `verifyToken` works unchanged with the exported public key.

**AWS KMS** ([ML-DSA keys](https://docs.aws.amazon.com/kms/latest/developerguide/mldsa.html), [key specs](https://docs.aws.amazon.com/kms/latest/developerguide/symm-asymm-choose-key-spec.html)):
- Create the key with `aws kms create-key --key-spec ML_DSA_65 --key-usage SIGN_VERIFY`. `ML_DSA_44` and `ML_DSA_87` also exist. The signing algorithm is `ML_DSA_SHAKE_256`.
- `MessageType: RAW` signs messages up to 4 KB. Our JWS signing input (`header.payload`) is about 380 bytes, so RAW is enough. Larger inputs need `EXTERNAL_MU` (the 64-byte μ from FIPS 204 §6.2), which AWS says yields the same signatures.
- AWS states that keys and signing operations live in FIPS 140-3 Level 3 HSMs.

```ts
// Sketch, not run in this repo (needs @aws-sdk/client-kms and AWS credentials).
const input = `${b64(header)}.${b64(payload)}`;
const { Signature } = await kms.send(new SignCommand({
  KeyId: process.env.KMS_KEY_ID, Message: Buffer.from(input),
  MessageType: "RAW", SigningAlgorithm: "ML_DSA_SHAKE_256",
}));
const token = `${input}.${Buffer.from(Signature!).toString("base64url")}`;
```

**Google Cloud KMS** ([digital signatures](https://docs.cloud.google.com/kms/docs/digital-signatures), [algorithms](https://docs.cloud.google.com/kms/docs/algorithms)):
- The algorithms are `PQ_SIGN_ML_DSA_44`, `PQ_SIGN_ML_DSA_65` and `PQ_SIGN_ML_DSA_87`, plus `_EXTERNAL_MU` variants.
- ML-DSA keys sign raw data up to 64 KiB or a locally computed 64-byte μ.
- The docs list these algorithms at the `software` protection level. Check the docs for the current launch stage and HSM availability.

**Before going live with either one**, sign one token through KMS and verify it locally with `verifyToken`. The KMS pages we read do not spell out the ML-DSA context string, and RFC 9964 requires it to be empty, so a one-off interop check is cheap insurance. Also budget for one network round trip per issued token.

## Where this breaks

- **This is not a full JOSE library.** There is no JWKS fetching, `kid` lookup or key rotation in the middleware (it takes a single key), and no JWE, nested JWTs or `typ` checks. For production, use a maintained JOSE library once it supports RFC 9964, or keep this code tightly scoped.
- **Pure ML-DSA, not hybrid.** If ML-DSA were broken, these tokens would be forgeable. Composite (ML-DSA + ECDSA) signatures are still being standardized and are not implemented here.
- **The demo issuer has no authentication.** `POST /token` hands out a token for any `sub`. It exists to exercise the verifier.
- **Bandwidth and logs.** Tokens of 4–7 KB on every request add up on mobile networks and in proxies or access logs that record headers.
- **The numbers come from one machine.** OpenSSL's ML-DSA performance will change between versions, and the nginx, Apache, ALB and Cloudflare limits are documented defaults, not measurements.

## Project structure

```
src/
  jws.ts          sign/verify (ML-DSA-44/65/87, ES256, EdDSA), claims checks, JWK thumbprint
  middleware.ts   Express requireToken() with RFC 6750 errors
  server.ts       demo issuer + protected route + JWKS
  keygen.ts       prints TOKEN_PRIVATE_JWK for .env
bench/bench.ts    sizes, ops/s, Node header-limit probe
test/
  jws.test.ts         round trips, expiry, tampering, alg confusion, noble interop
  middleware.test.ts  401/200 flows, JWKS
results/          raw benchmark + cookie measurement
```

Related: [pq-tls-checker](https://github.com/folfer/pq-tls-checker) (PQ key exchange in TLS) and [hybrid-pq-kem-demo](https://github.com/folfer/hybrid-pq-kem-demo) (ML-KEM + X25519 in the browser).

## 🇧🇷 Resumo em português

**O que é:** tokens de API no formato JWT assinados com **ML-DSA-65**, a assinatura pós-quântica do FIPS 204, seguindo a [RFC 9964](https://datatracker.ietf.org/doc/rfc9964/) (`alg: "ML-DSA-65"`, chaves JWK `kty: "AKP"`). O código usa só o `node:crypto` do Node 24, que já traz ML-DSA nativo. O projeto inclui um middleware Express que valida o token com lista de algoritmos permitidos, checagem de `exp`/`nbf`/`iss`/`aud` e proteção contra *algorithm confusion*. Os testes verificam interoperabilidade com uma implementação independente (`@noble/post-quantum`).

**Como rodar:** `pnpm install && pnpm start`, gere um token com `POST /token` e acesse `GET /me` com `Authorization: Bearer`. O benchmark roda com `pnpm bench`. Num M3 Pro, o token ML-DSA-65 ficou com **4795 caracteres**, contra 464 do ES256 (10,3×). A verificação é rápida (7.716/s), mas a assinatura é ~23× mais lenta que ES256.

**Onde quebra:** medimos no Chromium que um cookie aceita no máximo 4096 caracteres (nome + valor), e um token ML-DSA-65 real foi **descartado em silêncio**. Com três tokens em cookies (access + id + refresh), o ML-DSA-87 levou **HTTP 431** no servidor HTTP padrão do Node. Pelos padrões documentados, o mesmo conjunto passa de 8 KB num único cabeçalho no nginx e no Apache. A recomendação é mandar o token no cabeçalho `Authorization` e, no navegador, usar sessão opaca (padrão BFF). O README também mostra como assinar com AWS KMS (`ML_DSA_65`) ou Google Cloud KMS (`PQ_SIGN_ML_DSA_65`). Essa parte está documentada, não executada.

## License

[MIT](LICENSE) © 2026 Victor Calazans

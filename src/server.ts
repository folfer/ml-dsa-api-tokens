import { createPrivateKey, createPublicKey, generateKeyPairSync, type KeyObject } from "node:crypto";
import { fileURLToPath } from "node:url";
import express from "express";
import { signToken, thumbprint } from "./jws.ts";
import { requireToken } from "./middleware.ts";

const ISSUER = "https://api.example.test";
const AUDIENCE = "demo-api";

export function createApp(privateKey: KeyObject) {
  const publicKey = createPublicKey(privateKey);
  const jwk = publicKey.export({ format: "jwk" });
  const kid = thumbprint(jwk);
  const app = express();

  // Public keys for verifiers: an AKP JWK per RFC 9964.
  app.get("/.well-known/jwks.json", (_req, res) => {
    res.json({ keys: [{ ...jwk, kid, use: "sig" }] });
  });

  // ponytail: demo issuer with no login; a real one authenticates the client first.
  app.post("/token", express.json(), (req, res) => {
    const sub = typeof req.body?.sub === "string" ? req.body.sub : "demo-user";
    const token = signToken({ iss: ISSUER, aud: AUDIENCE, sub, scope: "orders:read" }, privateKey, { kid, expiresInSec: 900 });
    res.json({ token_type: "Bearer", access_token: token, expires_in: 900 });
  });

  app.get("/me", requireToken(publicKey, { algorithms: ["ML-DSA-65"], issuer: ISSUER, audience: AUDIENCE, clockToleranceSec: 30 }), (_req, res) => {
    res.json({ claims: res.locals.auth });
  });

  return app;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  // TOKEN_PRIVATE_JWK (from `pnpm keygen`) keeps tokens valid across restarts; otherwise use a throwaway key.
  const privateKey = process.env.TOKEN_PRIVATE_JWK
    ? createPrivateKey({ key: JSON.parse(process.env.TOKEN_PRIVATE_JWK), format: "jwk" })
    : generateKeyPairSync("ml-dsa-65").privateKey;
  const port = Number(process.env.PORT ?? 3000);
  createApp(privateKey).listen(port, () => {
    console.log(`http://localhost:${port}  (alg ML-DSA-65, ${process.env.TOKEN_PRIVATE_JWK ? "key from TOKEN_PRIVATE_JWK" : "ephemeral key"})`);
  });
}

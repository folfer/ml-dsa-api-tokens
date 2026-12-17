import { generateKeyPairSync } from "node:crypto";
import type { AddressInfo } from "node:net";
import { afterAll, describe, expect, it } from "vitest";
import { signToken } from "../src/jws.ts";
import { createApp } from "../src/server.ts";

const { privateKey } = generateKeyPairSync("ml-dsa-65");
const server = createApp(privateKey).listen(0, "127.0.0.1");
await new Promise((resolve) => server.once("listening", resolve));
const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
afterAll(() => server.close());

const me = (token?: string) => fetch(`${base}/me`, { headers: token ? { authorization: `Bearer ${token}` } : {} });

describe("Express middleware + demo API", () => {
  it("issues a token that unlocks /me", async () => {
    const res = await fetch(`${base}/token`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ sub: "victor" }) });
    const { access_token } = await res.json();
    const r = await me(access_token);
    expect(r.status).toBe(200);
    expect((await r.json()).claims).toMatchObject({ sub: "victor", iss: "https://api.example.test", aud: "demo-api", scope: "orders:read" });
  });

  it("returns 401 with a bare Bearer challenge when the token is missing", async () => {
    const r = await me();
    expect(r.status).toBe(401);
    expect(r.headers.get("www-authenticate")).toBe("Bearer");
  });

  it("returns 401 invalid_token for expired or foreign tokens", async () => {
    const expired = signToken({ iss: "https://api.example.test", aud: "demo-api" }, privateKey, { now: Date.now() - 3_600_000 });
    const r = await me(expired);
    expect(r.status).toBe(401);
    expect(r.headers.get("www-authenticate")).toBe('Bearer error="invalid_token", error_description="token expired"');

    const foreign = signToken({ iss: "https://api.example.test", aud: "demo-api" }, generateKeyPairSync("ml-dsa-65").privateKey);
    expect(await (await me(foreign)).json()).toMatchObject({ error: "invalid_token", error_description: "invalid signature" });
  });

  it("rejects a classical token even when it is otherwise valid", async () => {
    const es256 = signToken({ iss: "https://api.example.test", aud: "demo-api" }, generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey);
    expect(await (await me(es256)).json()).toMatchObject({ error_description: "alg not allowed: ES256" });
  });

  it("publishes the verification key as an AKP JWK", async () => {
    const { keys } = await (await fetch(`${base}/.well-known/jwks.json`)).json();
    expect(keys).toHaveLength(1);
    expect(keys[0]).toMatchObject({ kty: "AKP", alg: "ML-DSA-65", use: "sig" });
    expect(Buffer.from(keys[0].pub, "base64url")).toHaveLength(1952);
    expect(keys[0].priv).toBeUndefined();
  });
});

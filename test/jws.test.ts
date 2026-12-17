import { generateKeyPairSync } from "node:crypto";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { describe, expect, it } from "vitest";
import { signToken, thumbprint, verifyToken, type Alg } from "../src/jws.ts";

const keys = {
  "ML-DSA-44": generateKeyPairSync("ml-dsa-44"),
  "ML-DSA-65": generateKeyPairSync("ml-dsa-65"),
  "ML-DSA-87": generateKeyPairSync("ml-dsa-87"),
  ES256: generateKeyPairSync("ec", { namedCurve: "P-256" }),
  EdDSA: generateKeyPairSync("ed25519"),
} as const;
const mldsa = keys["ML-DSA-65"];
const NOW = 1_800_000_000_000; // fixed clock (ms)
const opts = { algorithms: ["ML-DSA-65"] as Alg[], now: NOW };

const decode = (segment: string) => JSON.parse(Buffer.from(segment, "base64url").toString());
const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");

describe("sign / verify", () => {
  it.each(Object.keys(keys) as Alg[])("round-trips %s", (alg) => {
    const token = signToken({ sub: "u1" }, keys[alg].privateKey, { now: NOW });
    expect(decode(token.split(".")[0])).toEqual({ alg, typ: "JWT" });
    expect(verifyToken(token, keys[alg].publicKey, { algorithms: [alg], now: NOW })).toMatchObject({ sub: "u1", iat: NOW / 1000, exp: NOW / 1000 + 900 });
  });

  it("produces 3309-byte ML-DSA-65 signatures (4412 base64url chars)", () => {
    const sig = signToken({}, mldsa.privateKey).split(".")[2];
    expect(Buffer.from(sig, "base64url")).toHaveLength(3309);
    expect(sig).toHaveLength(4412);
  });

  it("checks iss and aud when asked", () => {
    const token = signToken({ iss: "a", aud: ["x", "y"] }, mldsa.privateKey, { now: NOW });
    expect(verifyToken(token, mldsa.publicKey, { ...opts, issuer: "a", audience: "y" })).toBeTruthy();
    expect(() => verifyToken(token, mldsa.publicKey, { ...opts, issuer: "b" })).toThrow("unexpected iss");
    expect(() => verifyToken(token, mldsa.publicKey, { ...opts, audience: "z" })).toThrow("unexpected aud");
  });
});

describe("time claims", () => {
  const token = signToken({}, mldsa.privateKey, { now: NOW, expiresInSec: 60 });

  it("rejects expired tokens, honouring clock tolerance", () => {
    expect(() => verifyToken(token, mldsa.publicKey, { ...opts, now: NOW + 60_000 })).toThrow("token expired");
    expect(verifyToken(token, mldsa.publicKey, { ...opts, now: NOW + 60_000, clockToleranceSec: 5 })).toBeTruthy();
  });

  it("rejects tokens used before nbf", () => {
    const future = signToken({ nbf: NOW / 1000 + 30 }, mldsa.privateKey, { now: NOW });
    expect(() => verifyToken(future, mldsa.publicKey, opts)).toThrow("token not yet valid");
  });

  it("requires exp", () => {
    const noExp = signToken({ exp: undefined }, mldsa.privateKey, { now: NOW }); // JSON.stringify drops undefined
    expect(() => verifyToken(noExp, mldsa.publicKey, opts)).toThrow("missing exp");
  });
});

describe("tampering", () => {
  const token = signToken({ sub: "u1", scope: "orders:read" }, mldsa.privateKey, { now: NOW });
  const [h, p, s] = token.split(".");

  it("rejects a modified payload", () => {
    const evil = encode({ ...decode(p), scope: "admin" });
    expect(() => verifyToken(`${h}.${evil}.${s}`, mldsa.publicKey, opts)).toThrow("invalid signature");
  });

  it("rejects a modified signature", () => {
    const sig = Buffer.from(s, "base64url");
    sig[100] ^= 1;
    expect(() => verifyToken(`${h}.${p}.${sig.toString("base64url")}`, mldsa.publicKey, opts)).toThrow("invalid signature");
  });

  it("rejects a token signed by another ML-DSA-65 key", () => {
    const other = signToken({ sub: "u1" }, generateKeyPairSync("ml-dsa-65").privateKey, { now: NOW });
    expect(() => verifyToken(other, mldsa.publicKey, opts)).toThrow("invalid signature");
  });

  it("rejects malformed tokens", () => {
    for (const bad of ["", "a.b", "a.b.c.d", `${h}.${p}.${s}=`, `x.${p}.${s}`]) {
      expect(() => verifyToken(bad, mldsa.publicKey, opts)).toThrow(/malformed/);
    }
  });
});

describe("algorithm confusion", () => {
  const token = signToken({ sub: "u1" }, mldsa.privateKey, { now: NOW });
  const [, p, s] = token.split(".");

  it('rejects alg "none"', () => {
    expect(() => verifyToken(`${encode({ alg: "none" })}.${p}.${s}`, mldsa.publicKey, opts)).toThrow("alg not allowed: none");
  });

  it("rejects algorithms outside the allow-list", () => {
    const es = signToken({}, keys.ES256.privateKey, { now: NOW });
    expect(() => verifyToken(es, keys.ES256.publicKey, opts)).toThrow("alg not allowed: ES256");
  });

  it("rejects a header alg that does not match the key", () => {
    const relabeled = `${encode({ alg: "ML-DSA-44", typ: "JWT" })}.${p}.${s}`;
    expect(() => verifyToken(relabeled, mldsa.publicKey, { ...opts, algorithms: ["ML-DSA-44", "ML-DSA-65"] })).toThrow("does not match");
  });

  it("rejects unknown critical headers", () => {
    const crit = signToken({}, mldsa.privateKey, { now: NOW }).split(".");
    const withCrit = `${encode({ alg: "ML-DSA-65", crit: ["exp"] })}.${crit[1]}.${crit[2]}`;
    expect(() => verifyToken(withCrit, mldsa.publicKey, opts)).toThrow("unsupported crit header");
  });
});

describe("interop with an independent implementation (@noble/post-quantum)", () => {
  it("the AKP JWK seed regenerates the same key pair in noble", () => {
    const priv = mldsa.privateKey.export({ format: "jwk" });
    const noble = ml_dsa65.keygen(Buffer.from(priv.priv as string, "base64url"));
    expect(Buffer.from(noble.publicKey).toString("base64url")).toBe(priv.pub);
  });

  it("noble verifies tokens signed by node:crypto (pure ML-DSA, empty context)", () => {
    const token = signToken({ sub: "u1" }, mldsa.privateKey);
    const [h, p, s] = token.split(".");
    const pub = Buffer.from(mldsa.publicKey.export({ format: "jwk" }).pub as string, "base64url");
    expect(ml_dsa65.verify(Buffer.from(s, "base64url"), Buffer.from(`${h}.${p}`), pub)).toBe(true);
  });

  it("node:crypto verifies tokens signed by noble", () => {
    const seed = Buffer.from(mldsa.privateKey.export({ format: "jwk" }).priv as string, "base64url");
    const { secretKey } = ml_dsa65.keygen(seed);
    const input = `${encode({ alg: "ML-DSA-65", typ: "JWT" })}.${encode({ sub: "noble", exp: NOW / 1000 + 60 })}`;
    const token = `${input}.${Buffer.from(ml_dsa65.sign(Buffer.from(input), secretKey)).toString("base64url")}`;
    expect(verifyToken(token, mldsa.publicKey, opts)).toMatchObject({ sub: "noble" });
  });

  it("computes an RFC 7638 thumbprint over alg, kty and pub", () => {
    const jwk = mldsa.publicKey.export({ format: "jwk" });
    expect(thumbprint(jwk)).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(thumbprint({ ...jwk, kid: "ignored" })).toBe(thumbprint(jwk));
  });
});

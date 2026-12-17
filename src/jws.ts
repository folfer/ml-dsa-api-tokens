/**
 * Compact JWS / JWT signing with ML-DSA (RFC 9964), plus ES256 and EdDSA for comparison.
 * Uses only node:crypto: Node 24 (OpenSSL 3.5) implements ML-DSA natively, including AKP JWKs.
 */
import { createHash, sign, verify, type JsonWebKey, type KeyObject } from "node:crypto";

export type Alg = "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87" | "ES256" | "EdDSA";
export type Claims = Record<string, unknown> & { iss?: string; sub?: string; aud?: string | string[]; exp?: number; nbf?: number; iat?: number };

export class TokenError extends Error {}

/** JOSE alg → how node:crypto signs it. ML-DSA here is "pure" ML-DSA with an empty context, as RFC 9964 requires. */
const SPECS: Record<Alg, { keyType: string; digest: string | null; p1363?: true }> = {
  "ML-DSA-44": { keyType: "ml-dsa-44", digest: null },
  "ML-DSA-65": { keyType: "ml-dsa-65", digest: null },
  "ML-DSA-87": { keyType: "ml-dsa-87", digest: null },
  EdDSA: { keyType: "ed25519", digest: null },
  ES256: { keyType: "ec", digest: "sha256", p1363: true }, // JWS wants raw r||s, not DER
};

/** The only alg a key may be used with. Deriving it from the key (never from the token) blocks alg confusion. */
export function algForKey(key: KeyObject): Alg {
  const type = key.asymmetricKeyType;
  if (type === "ec" && key.asymmetricKeyDetails?.namedCurve !== "prime256v1") throw new TokenError("only P-256 EC keys are supported (ES256)");
  const alg = (Object.keys(SPECS) as Alg[]).find((a) => SPECS[a].keyType === type);
  if (!alg) throw new TokenError(`unsupported key type: ${type}`);
  return alg;
}

const b64 = (data: string | Buffer) => Buffer.from(data).toString("base64url");

export function signToken(claims: Claims, privateKey: KeyObject, opts: { kid?: string; expiresInSec?: number; now?: number } = {}): string {
  const alg = algForKey(privateKey);
  const iat = Math.floor((opts.now ?? Date.now()) / 1000);
  const header = { alg, typ: "JWT", ...(opts.kid && { kid: opts.kid }) };
  const payload = { iat, exp: iat + (opts.expiresInSec ?? 900), ...claims };
  const input = `${b64(JSON.stringify(header))}.${b64(JSON.stringify(payload))}`;
  const spec = SPECS[alg];
  const signature = sign(spec.digest, Buffer.from(input), spec.p1363 ? { key: privateKey, dsaEncoding: "ieee-p1363" } : privateKey);
  return `${input}.${b64(signature)}`;
}

export type VerifyOptions = {
  /** Allow-list of algorithms. Required on purpose: there is no safe default. */
  algorithms: Alg[];
  issuer?: string;
  audience?: string;
  clockToleranceSec?: number;
  now?: number;
};

const B64URL = /^[A-Za-z0-9_-]+$/;

export function verifyToken(token: string, publicKey: KeyObject, opts: VerifyOptions): Claims {
  const parts = token.split(".");
  if (parts.length !== 3 || !parts.every((p) => B64URL.test(p))) throw new TokenError("malformed token");
  const [h, p, s] = parts;

  const header = parseJson(h, "header");
  const alg = header.alg as Alg;
  if (!opts.algorithms.includes(alg)) throw new TokenError(`alg not allowed: ${String(header.alg)}`);
  if (alg !== algForKey(publicKey)) throw new TokenError(`alg ${alg} does not match the verification key`);
  if (header.crit !== undefined) throw new TokenError("unsupported crit header"); // RFC 7515 §4.1.11

  const spec = SPECS[alg];
  const signature = Buffer.from(s, "base64url");
  const valid = verify(spec.digest, Buffer.from(`${h}.${p}`), spec.p1363 ? { key: publicKey, dsaEncoding: "ieee-p1363" } : publicKey, signature);
  if (!valid) throw new TokenError("invalid signature");

  const claims = parseJson(p, "payload") as Claims;
  const now = Math.floor((opts.now ?? Date.now()) / 1000);
  const skew = opts.clockToleranceSec ?? 0;
  if (typeof claims.exp !== "number") throw new TokenError("missing exp");
  if (now - skew >= claims.exp) throw new TokenError("token expired");
  if (typeof claims.nbf === "number" && now + skew < claims.nbf) throw new TokenError("token not yet valid");
  if (opts.issuer !== undefined && claims.iss !== opts.issuer) throw new TokenError("unexpected iss");
  if (opts.audience !== undefined && ![claims.aud].flat().includes(opts.audience)) throw new TokenError("unexpected aud");
  return claims;
}

function parseJson(segment: string, what: string): Record<string, unknown> {
  try {
    const value = JSON.parse(Buffer.from(segment, "base64url").toString("utf8"));
    if (value && typeof value === "object" && !Array.isArray(value)) return value;
  } catch {}
  throw new TokenError(`malformed ${what}`);
}

/** RFC 7638 JWK thumbprint; for AKP keys RFC 9964 uses the members alg, kty and pub. */
export function thumbprint(jwk: JsonWebKey): string {
  const members = jwk.kty === "AKP" ? { alg: jwk.alg, kty: jwk.kty, pub: jwk.pub } : jwk.kty === "EC" ? { crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y } : { crv: jwk.crv, kty: jwk.kty, x: jwk.x };
  return createHash("sha256").update(JSON.stringify(members)).digest("base64url");
}

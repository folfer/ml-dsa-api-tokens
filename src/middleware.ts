import type { KeyObject } from "node:crypto";
import type { RequestHandler, Response } from "express";
import { verifyToken, type VerifyOptions } from "./jws.ts";

/**
 * Express middleware: requires `Authorization: Bearer <token>`, verifies it and puts the
 * claims in `res.locals.auth`. Failures follow RFC 6750 (401 + WWW-Authenticate).
 */
export function requireToken(publicKey: KeyObject, opts: VerifyOptions): RequestHandler {
  return (req, res, next) => {
    const match = /^Bearer (\S+)$/.exec(req.get("authorization") ?? "");
    if (!match) return unauthorized(res);
    try {
      res.locals.auth = verifyToken(match[1], publicKey, opts);
      next();
    } catch (err) {
      unauthorized(res, (err as Error).message);
    }
  };
}

function unauthorized(res: Response, description?: string) {
  // RFC 6750 §3.1: no error code when the request simply lacks credentials.
  const challenge = description ? `Bearer error="invalid_token", error_description="${description}"` : "Bearer";
  res.set("WWW-Authenticate", challenge).status(401).json({ error: description ? "invalid_token" : "missing_token", error_description: description });
}

import { generateKeyPairSync } from "node:crypto";

// Prints a .env line with a fresh ML-DSA-65 private key as an AKP JWK (priv = 32-byte seed, RFC 9964).
const { privateKey } = generateKeyPairSync("ml-dsa-65");
console.log(`TOKEN_PRIVATE_JWK='${JSON.stringify(privateKey.export({ format: "jwk" }))}'`);

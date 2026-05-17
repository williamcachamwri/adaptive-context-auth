import { createHash, randomBytes, webcrypto } from "node:crypto";
import { canonicalizeJson, type CanonicalValue } from "@aca/shared";
import { AppError } from "../utils/errors";

const subtle = webcrypto.subtle;

function toBase64Url(buffer: Uint8Array): string {
  return Buffer.from(buffer)
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function fromBase64Url(input: string): Uint8Array {
  const normalized = input.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - (normalized.length % 4 || 4)) % 4);
  return new Uint8Array(Buffer.from(padded, "base64"));
}

export class CryptoService {
  static generateChallenge(): string {
    return toBase64Url(randomBytes(32));
  }

  static generateNonce(): string {
    return toBase64Url(randomBytes(24));
  }

  static sha256Base64Url(input: string): string {
    return toBase64Url(createHash("sha256").update(input).digest());
  }

  static fingerprintJwk(jwk: Record<string, unknown>): string {
    return this.sha256Base64Url(canonicalizeJson(jwk as unknown as CanonicalValue));
  }

  static async verifySignature(jwk: Record<string, unknown>, payload: unknown, signatureB64Url: string): Promise<boolean> {
    const key = await subtle.importKey(
      "jwk",
      jwk as JsonWebKey,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"]
    );
    const data = new TextEncoder().encode(canonicalizeJson(payload as never));
    const signature = fromBase64Url(signatureB64Url);
    return subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, signature, data);
  }

  static assertTimestampFresh(timestampMs: number, toleranceSeconds = 60): void {
    const drift = Math.abs(Date.now() - timestampMs);
    if (drift > toleranceSeconds * 1000) {
      throw new AppError(401, "STALE_TIMESTAMP", "Timestamp is outside allowed skew window.");
    }
  }
}

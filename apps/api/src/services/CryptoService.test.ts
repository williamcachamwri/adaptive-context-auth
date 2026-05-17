import { describe, expect, it } from "vitest";
import { createKeySigner } from "../test/helpers";
import { CryptoService } from "./CryptoService";

describe("CryptoService", () => {
  it("generates a 32-byte challenge encoded as base64url", () => {
    const challenge = CryptoService.generateChallenge();
    expect(challenge.length).toBeGreaterThanOrEqual(43);
  });

  it("verifies valid signatures", async () => {
    const signer = await createKeySigner();
    const payload = { type: "LOGIN_ASSERTION", foo: "bar" };
    const signature = await signer.sign(payload);
    const valid = await CryptoService.verifySignature(signer.publicJwk as Record<string, unknown>, payload, signature);
    expect(valid).toBe(true);
  });

  it("rejects invalid signatures", async () => {
    const signer = await createKeySigner();
    const payload = { type: "LOGIN_ASSERTION", foo: "bar" };
    const valid = await CryptoService.verifySignature(
      signer.publicJwk as Record<string, unknown>,
      payload,
      "invalid_signature_payload"
    );
    expect(valid).toBe(false);
  });

  it("fails if payload is tampered", async () => {
    const signer = await createKeySigner();
    const payload = { type: "LOGIN_ASSERTION", amount: 1 };
    const signature = await signer.sign(payload);
    const valid = await CryptoService.verifySignature(
      signer.publicJwk as Record<string, unknown>,
      { ...payload, amount: 99 },
      signature
    );
    expect(valid).toBe(false);
  });
});

import request from "supertest";
import { LOGIN_ASSERTION_TYPE, PROTOCOL_VERSION, canonicalizeJson } from "@aca/shared";
import type { Express } from "express";
import { createKeySigner } from "./helpers";
import { CryptoService } from "../services/CryptoService";

function toBase64Url(input: string): string {
  return Buffer.from(input, "utf8").toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export async function registerAndLogin(app: Express, email = "alice@example.com") {
  const deviceId = `device-${crypto.randomUUID()}`;
  const signer = await createKeySigner();

  const registerRes = await request(app).post("/auth/register").send({
    email,
    display_name: "Alice",
    device_id: deviceId,
    device_name: "Chrome on test",
    public_key: signer.publicJwk,
    public_key_alg: "ECDSA_P256_SHA256",
    origin: "http://localhost:5173",
    client_context: {
      user_agent: "test-agent",
      platform: "test-platform",
      timezone: "UTC"
    }
  });

  if (registerRes.statusCode !== 201) {
    throw new Error(`Register failed: ${registerRes.statusCode}`);
  }

  const startRes = await request(app).post("/auth/login/start").send({
    email,
    origin: "http://localhost:5173",
    client_context: {
      user_agent: "test-agent",
      platform: "test-platform",
      timezone: "UTC"
    }
  });

  const assertionPayload = {
    type: LOGIN_ASSERTION_TYPE,
    version: PROTOCOL_VERSION,
    pending_login_id: startRes.body.pending_login_id,
    challenge: startRes.body.challenge,
    email,
    device_id: deviceId,
    origin: "http://localhost:5173",
    timestamp: Date.now(),
    client_context: {
      user_agent: "test-agent",
      platform: "test-platform",
      timezone: "UTC"
    }
  };

  const signature = await signer.sign(assertionPayload);

  const finishRes = await request(app).post("/auth/login/finish").send({
    pending_login_id: startRes.body.pending_login_id,
    device_id: deviceId,
    assertion_payload: assertionPayload,
    signature
  });

  return {
    email,
    signer,
    deviceId,
    startRes,
    finishRes,
    cookie: finishRes.headers["set-cookie"]?.[0]
  };
}

export async function buildProof(params: {
  signer: Awaited<ReturnType<typeof createKeySigner>>;
  sessionId: string;
  deviceId: string;
  method: string;
  path: string;
  body: Record<string, unknown>;
  nonce?: string;
  timestamp?: number;
}) {
  const payload = {
    type: "SESSION_PROOF",
    version: 1,
    session_id: params.sessionId,
    device_id: params.deviceId,
    method: params.method,
    path: params.path,
    body_hash: CryptoService.sha256Base64Url(canonicalizeJson(params.body as never)),
    timestamp: params.timestamp ?? Date.now(),
    nonce: params.nonce ?? crypto.randomUUID()
  };

  const signature = await params.signer.sign(payload);
  const encodedPayload = toBase64Url(canonicalizeJson(payload as never));
  return { payload, signature, encodedPayload };
}

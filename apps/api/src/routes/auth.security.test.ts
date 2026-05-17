import request from "supertest";
import { beforeEach, describe, expect, it } from "vitest";
import { LOGIN_ASSERTION_TYPE, PROTOCOL_VERSION } from "@aca/shared";
import { createApp } from "../app";
import { services } from "../services";
import { createKeySigner } from "../test/helpers";

const app = createApp();

async function registerIdentity(email: string, deviceId: string) {
  const signer = await createKeySigner();
  const register = await request(app).post("/auth/register").send({
    email,
    display_name: "Security Tester",
    device_id: deviceId,
    device_name: "security-device",
    public_key: signer.publicJwk,
    public_key_alg: "ECDSA_P256_SHA256",
    origin: "http://localhost:5173",
    client_context: { user_agent: "sec-agent", platform: "platform", timezone: "UTC" }
  });
  expect(register.statusCode).toBe(201);
  return { signer, recoveryCode: register.body.recoveryCodes[0] as string };
}

describe("Auth security hardening", () => {
  beforeEach(async () => {
    await services.prisma.authEvent.deleteMany();
    await services.prisma.usedNonce.deleteMany();
    await services.prisma.session.deleteMany();
    await services.prisma.loginChallenge.deleteMany();
    await services.prisma.recoveryCode.deleteMany();
    await services.prisma.device.deleteMany();
    await services.prisma.knownContext.deleteMany();
    await services.prisma.user.deleteMany();
  });

  it("does not leak account existence on login start", async () => {
    const response = await request(app).post("/auth/login/start").send({
      email: "unknown-user@example.com",
      origin: "http://localhost:5173"
    });
    expect(response.statusCode).toBe(200);
    expect(response.body.message).toBe("If the account exists, a login challenge was created.");
    expect(response.body.allowed_devices).toEqual([]);
  });

  it("returns same allowed_devices shape for existing account", async () => {
    await registerIdentity("known-user@example.com", "known-device");
    const response = await request(app).post("/auth/login/start").send({
      email: "known-user@example.com",
      origin: "http://localhost:5173"
    });
    expect(response.statusCode).toBe(200);
    expect(response.body.allowed_devices).toEqual([]);
  });

  it("rejects expired challenge", async () => {
    const email = "expired@example.com";
    const deviceId = "expired-device";
    const { signer } = await registerIdentity(email, deviceId);

    const start = await request(app).post("/auth/login/start").send({ email, origin: "http://localhost:5173" });
    const pendingId = start.body.pending_login_id as string;

    await services.prisma.loginChallenge.update({
      where: { id: pendingId },
      data: { expiresAt: new Date(Date.now() - 120_000) }
    });

    const payload = {
      type: LOGIN_ASSERTION_TYPE,
      version: PROTOCOL_VERSION,
      pending_login_id: pendingId,
      challenge: start.body.challenge,
      email,
      device_id: deviceId,
      origin: "http://localhost:5173",
      timestamp: Date.now(),
      client_context: { user_agent: "sec-agent", platform: "platform", timezone: "UTC" }
    };
    const signature = await signer.sign(payload);

    const finish = await request(app).post("/auth/login/finish").send({
      pending_login_id: pendingId,
      device_id: deviceId,
      assertion_payload: payload,
      signature
    });
    expect(finish.statusCode).toBe(400);
    expect(finish.body.error).toBe("CHALLENGE_EXPIRED");
  });

  it("rejects reused challenge after successful login", async () => {
    const email = "reuse@example.com";
    const deviceId = "reuse-device";
    const { signer } = await registerIdentity(email, deviceId);

    const start = await request(app).post("/auth/login/start").send({ email, origin: "http://localhost:5173" });
    const payload = {
      type: LOGIN_ASSERTION_TYPE,
      version: PROTOCOL_VERSION,
      pending_login_id: start.body.pending_login_id,
      challenge: start.body.challenge,
      email,
      device_id: deviceId,
      origin: "http://localhost:5173",
      timestamp: Date.now(),
      client_context: { user_agent: "sec-agent", platform: "platform", timezone: "UTC" }
    };
    const signature = await signer.sign(payload);

    const first = await request(app).post("/auth/login/finish").send({
      pending_login_id: start.body.pending_login_id,
      device_id: deviceId,
      assertion_payload: payload,
      signature
    });
    expect([200, 202]).toContain(first.statusCode);

    const second = await request(app).post("/auth/login/finish").send({
      pending_login_id: start.body.pending_login_id,
      device_id: deviceId,
      assertion_payload: payload,
      signature
    });
    expect(second.statusCode).toBe(400);
    expect(second.body.error).toBe("CHALLENGE_INVALID");
  });

  it("rejects stale assertion timestamp", async () => {
    const email = "stale@example.com";
    const deviceId = "stale-device";
    const { signer } = await registerIdentity(email, deviceId);

    const start = await request(app).post("/auth/login/start").send({ email, origin: "http://localhost:5173" });
    const payload = {
      type: LOGIN_ASSERTION_TYPE,
      version: PROTOCOL_VERSION,
      pending_login_id: start.body.pending_login_id,
      challenge: start.body.challenge,
      email,
      device_id: deviceId,
      origin: "http://localhost:5173",
      timestamp: Date.now() - 5 * 60 * 1000,
      client_context: { user_agent: "sec-agent", platform: "platform", timezone: "UTC" }
    };
    const signature = await signer.sign(payload);

    const finish = await request(app).post("/auth/login/finish").send({
      pending_login_id: start.body.pending_login_id,
      device_id: deviceId,
      assertion_payload: payload,
      signature
    });
    expect(finish.statusCode).toBe(401);
    expect(finish.body.error).toBe("STALE_TIMESTAMP");
  });

  it("enforces login/start rate limit", async () => {
    const email = `limit-start-${Date.now()}@example.com`;
    let lastCode = 200;
    for (let i = 0; i < 11; i += 1) {
      const response = await request(app).post("/auth/login/start").send({
        email,
        origin: "http://localhost:5173"
      });
      lastCode = response.statusCode;
    }
    expect(lastCode).toBe(429);
  });

  it("enforces login/finish rate limit", async () => {
    const email = `limit-finish-${Date.now()}@example.com`;
    const deviceId = "limit-finish-device";
    const { signer } = await registerIdentity(email, deviceId);
    const start = await request(app).post("/auth/login/start").send({ email, origin: "http://localhost:5173" });

    const payload = {
      type: LOGIN_ASSERTION_TYPE,
      version: PROTOCOL_VERSION,
      pending_login_id: start.body.pending_login_id,
      challenge: start.body.challenge,
      email,
      device_id: deviceId,
      origin: "http://localhost:5173",
      timestamp: Date.now(),
      client_context: { user_agent: "sec-agent", platform: "platform", timezone: "UTC" }
    };
    // Use deliberately invalid signature with enough length to pass zod and hit limiter.
    const invalidSignature = `${await signer.sign(payload)}_tampered`;

    let lastCode = 0;
    for (let i = 0; i < 21; i += 1) {
      const response = await request(app).post("/auth/login/finish").send({
        pending_login_id: start.body.pending_login_id,
        device_id: deviceId,
        assertion_payload: payload,
        signature: invalidSignature
      });
      lastCode = response.statusCode;
    }
    expect(lastCode).toBe(429);
  });

  it("prevents concurrent login finish from creating multiple sessions", async () => {
    const email = "race-login@example.com";
    const deviceId = "race-login-device";
    const { signer } = await registerIdentity(email, deviceId);

    const start = await request(app).post("/auth/login/start").send({ email, origin: "http://localhost:5173" });
    const payload = {
      type: LOGIN_ASSERTION_TYPE,
      version: PROTOCOL_VERSION,
      pending_login_id: start.body.pending_login_id,
      challenge: start.body.challenge,
      email,
      device_id: deviceId,
      origin: "http://localhost:5173",
      timestamp: Date.now(),
      client_context: { user_agent: "sec-agent", platform: "platform", timezone: "UTC" }
    };
    const signature = await signer.sign(payload);

    const [a, b] = await Promise.all([
      request(app).post("/auth/login/finish").send({
        pending_login_id: start.body.pending_login_id,
        device_id: deviceId,
        assertion_payload: payload,
        signature
      }),
      request(app).post("/auth/login/finish").send({
        pending_login_id: start.body.pending_login_id,
        device_id: deviceId,
        assertion_payload: payload,
        signature
      })
    ]);

    const successCount = [a.statusCode, b.statusCode].filter((code) => code === 200 || code === 202).length;
    expect(successCount).toBe(1);

    const sessions = await services.prisma.session.count();
    expect(sessions).toBe(1);
  });

  it("prevents concurrent recovery step-up replay", async () => {
    const email = "race-recovery@example.com";
    const deviceId = "race-recovery-device";
    const { signer, recoveryCode } = await registerIdentity(email, deviceId);

    await request(app).post("/debug/simulate-risk").send({ email, mode: "high" });
    const start = await request(app).post("/auth/login/start").send({ email, origin: "http://localhost:5173" });
    const payload = {
      type: LOGIN_ASSERTION_TYPE,
      version: PROTOCOL_VERSION,
      pending_login_id: start.body.pending_login_id,
      challenge: start.body.challenge,
      email,
      device_id: deviceId,
      origin: "http://localhost:5173",
      timestamp: Date.now(),
      client_context: { user_agent: "sec-agent", platform: "platform", timezone: "UTC" }
    };
    const signature = await signer.sign(payload);
    const finish = await request(app).post("/auth/login/finish").send({
      pending_login_id: start.body.pending_login_id,
      device_id: deviceId,
      assertion_payload: payload,
      signature
    });
    expect(finish.statusCode).toBe(202);

    const [first, second] = await Promise.all([
      request(app).post("/auth/step-up/recovery-code").send({
        pending_login_id: start.body.pending_login_id,
        recovery_code: recoveryCode
      }),
      request(app).post("/auth/step-up/recovery-code").send({
        pending_login_id: start.body.pending_login_id,
        recovery_code: recoveryCode
      })
    ]);

    const ok = [first.statusCode, second.statusCode].filter((code) => code === 200).length;
    expect(ok).toBe(1);

    const sessions = await services.prisma.session.count();
    expect(sessions).toBe(1);
  });
});

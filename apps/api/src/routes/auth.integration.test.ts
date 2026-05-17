import request from "supertest";
import { beforeEach, describe, expect, it } from "vitest";
import { LOGIN_ASSERTION_TYPE, PROTOCOL_VERSION } from "@aca/shared";
import { createApp } from "../app";
import { services } from "../services";
import { buildProof } from "../test/authFlow";
import { createKeySigner } from "../test/helpers";

const app = createApp();

describe("Auth integration", () => {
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

  it("register -> login success and tampered signature fails", async () => {
    const signer = await createKeySigner();
    const deviceId = "integration-device";

    const register = await request(app).post("/auth/register").send({
      email: "int1@example.com",
      display_name: "Integration",
      device_id: deviceId,
      device_name: "Test Device",
      public_key: signer.publicJwk,
      public_key_alg: "ECDSA_P256_SHA256",
      origin: "http://localhost:5173",
      client_context: {
        user_agent: "ua",
        platform: "platform",
        timezone: "UTC"
      }
    });
    expect(register.statusCode).toBe(201);

    const start = await request(app).post("/auth/login/start").send({
      email: "int1@example.com",
      origin: "http://localhost:5173"
    });

    const payload = {
      type: LOGIN_ASSERTION_TYPE,
      version: PROTOCOL_VERSION,
      pending_login_id: start.body.pending_login_id,
      challenge: start.body.challenge,
      email: "int1@example.com",
      device_id: deviceId,
      origin: "http://localhost:5173",
      timestamp: Date.now(),
      client_context: {
        user_agent: "ua",
        platform: "platform",
        timezone: "UTC"
      }
    };

    const badFinish = await request(app).post("/auth/login/finish").send({
      pending_login_id: start.body.pending_login_id,
      device_id: deviceId,
      assertion_payload: payload,
      signature: "tampered_signature_payload_value_123456"
    });
    expect(badFinish.statusCode).toBe(401);

    const secondStart = await request(app).post("/auth/login/start").send({
      email: "int1@example.com",
      origin: "http://localhost:5173"
    });
    const goodPayload = {
      ...payload,
      pending_login_id: secondStart.body.pending_login_id,
      challenge: secondStart.body.challenge,
      timestamp: Date.now()
    };
    const goodSig = await signer.sign(goodPayload);
    const goodFinish = await request(app).post("/auth/login/finish").send({
      pending_login_id: secondStart.body.pending_login_id,
      device_id: deviceId,
      assertion_payload: goodPayload,
      signature: goodSig
    });
    expect([200, 202]).toContain(goodFinish.statusCode);
  });

  it("high risk login requires step-up and recovery completes", async () => {
    const signer = await createKeySigner();
    const deviceId = "integration-device-2";

    const register = await request(app).post("/auth/register").send({
      email: "int2@example.com",
      display_name: "Integration2",
      device_id: deviceId,
      device_name: "Test Device",
      public_key: signer.publicJwk,
      public_key_alg: "ECDSA_P256_SHA256",
      origin: "http://localhost:5173",
      client_context: {
        user_agent: "ua",
        platform: "platform",
        timezone: "UTC"
      }
    });

    const recoveryCode = register.body.recoveryCodes[0];

    await request(app).post("/debug/simulate-risk").send({ email: "int2@example.com", mode: "high" });

    const start = await request(app).post("/auth/login/start").send({
      email: "int2@example.com",
      origin: "http://localhost:5173"
    });

    const payload = {
      type: LOGIN_ASSERTION_TYPE,
      version: PROTOCOL_VERSION,
      pending_login_id: start.body.pending_login_id,
      challenge: start.body.challenge,
      email: "int2@example.com",
      device_id: deviceId,
      origin: "http://localhost:5173",
      timestamp: Date.now(),
      client_context: {
        user_agent: "ua",
        platform: "platform",
        timezone: "UTC"
      }
    };

    const signature = await signer.sign(payload);
    const finish = await request(app).post("/auth/login/finish").send({
      pending_login_id: start.body.pending_login_id,
      device_id: deviceId,
      assertion_payload: payload,
      signature
    });

    expect(finish.statusCode).toBe(202);
    expect(finish.body.status).toBe("STEP_UP_REQUIRED");

    const stepup = await request(app).post("/auth/step-up/recovery-code").send({
      pending_login_id: start.body.pending_login_id,
      recovery_code: recoveryCode
    });

    expect(stepup.statusCode).toBe(200);

    const replayRecovery = await request(app).post("/auth/step-up/recovery-code").send({
      pending_login_id: start.body.pending_login_id,
      recovery_code: recoveryCode
    });
    expect(replayRecovery.statusCode).toBeGreaterThanOrEqual(400);
  });

  it("sensitive action fails without proof and succeeds with proof", async () => {
    const signer = await createKeySigner();
    const deviceId = "integration-device-3";

    await request(app).post("/auth/register").send({
      email: "int3@example.com",
      display_name: "Integration3",
      device_id: deviceId,
      device_name: "Test Device",
      public_key: signer.publicJwk,
      public_key_alg: "ECDSA_P256_SHA256",
      origin: "http://localhost:5173",
      client_context: { user_agent: "ua", platform: "platform", timezone: "UTC" }
    });

    const start = await request(app).post("/auth/login/start").send({
      email: "int3@example.com",
      origin: "http://localhost:5173"
    });

    const payload = {
      type: LOGIN_ASSERTION_TYPE,
      version: PROTOCOL_VERSION,
      pending_login_id: start.body.pending_login_id,
      challenge: start.body.challenge,
      email: "int3@example.com",
      device_id: deviceId,
      origin: "http://localhost:5173",
      timestamp: Date.now(),
      client_context: { user_agent: "ua", platform: "platform", timezone: "UTC" }
    };

    const signature = await signer.sign(payload);
    const finish = await request(app).post("/auth/login/finish").send({
      pending_login_id: start.body.pending_login_id,
      device_id: deviceId,
      assertion_payload: payload,
      signature
    });

    const cookie = finish.headers["set-cookie"]?.[0];
    const me = await request(app).get("/me").set("Cookie", cookie);

    const noProof = await request(app).post("/auth/logout-all").set("Cookie", cookie).send({});
    expect(noProof.statusCode).toBe(401);

    const proof = await buildProof({
      signer,
      sessionId: me.body.session.id,
      deviceId: me.body.session.deviceId,
      method: "POST",
      path: "/auth/logout-all",
      body: {}
    });

    const yesProof = await request(app)
      .post("/auth/logout-all")
      .set("Cookie", cookie)
      .set("X-Device-Id", me.body.session.deviceId)
      .set("X-Session-Proof", proof.signature)
      .set("X-Session-Proof-Payload", proof.encodedPayload)
      .send({});

    expect(yesProof.statusCode).toBe(200);
  });
});

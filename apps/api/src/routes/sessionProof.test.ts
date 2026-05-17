import request from "supertest";
import { beforeEach, describe, expect, it } from "vitest";
import { createApp } from "../app";
import { services } from "../services";
import { buildProof, registerAndLogin } from "../test/authFlow";

const app = createApp();

describe("Session proof", () => {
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

  it("accepts valid proof for sensitive action", async () => {
    const flow = await registerAndLogin(app, "proof1@example.com");
    const me = await request(app).get("/me").set("Cookie", flow.cookie);

    const proof = await buildProof({
      signer: flow.signer,
      sessionId: me.body.session.id,
      deviceId: me.body.session.deviceId,
      method: "POST",
      path: "/recovery-codes/regenerate",
      body: {}
    });

    const response = await request(app)
      .post("/recovery-codes/regenerate")
      .set("Cookie", flow.cookie)
      .set("X-Device-Id", me.body.session.deviceId)
      .set("X-Session-Proof", proof.signature)
      .set("X-Session-Proof-Payload", proof.encodedPayload)
      .send({});

    expect(response.statusCode).toBe(200);
    expect(response.body.recovery_codes).toHaveLength(10);
  });

  it("rejects body hash mismatch", async () => {
    const flow = await registerAndLogin(app, "proof2@example.com");
    const me = await request(app).get("/me").set("Cookie", flow.cookie);

    const proof = await buildProof({
      signer: flow.signer,
      sessionId: me.body.session.id,
      deviceId: me.body.session.deviceId,
      method: "POST",
      path: "/auth/logout-all",
      body: { foo: "bar" }
    });

    const response = await request(app)
      .post("/auth/logout-all")
      .set("Cookie", flow.cookie)
      .set("X-Device-Id", me.body.session.deviceId)
      .set("X-Session-Proof", proof.signature)
      .set("X-Session-Proof-Payload", proof.encodedPayload)
      .send({ wrong: true });

    expect(response.statusCode).toBe(401);
  });

  it("rejects reused nonce", async () => {
    const flow = await registerAndLogin(app, "proof3@example.com");
    const me = await request(app).get("/me").set("Cookie", flow.cookie);

    const proof = await buildProof({
      signer: flow.signer,
      sessionId: me.body.session.id,
      deviceId: me.body.session.deviceId,
      method: "POST",
      path: "/auth/logout-all",
      body: {},
      nonce: "shared-nonce"
    });

    const first = await request(app)
      .post("/auth/logout-all")
      .set("Cookie", flow.cookie)
      .set("X-Device-Id", me.body.session.deviceId)
      .set("X-Session-Proof", proof.signature)
      .set("X-Session-Proof-Payload", proof.encodedPayload)
      .send({});

    const second = await request(app)
      .post("/auth/logout-all")
      .set("Cookie", flow.cookie)
      .set("X-Device-Id", me.body.session.deviceId)
      .set("X-Session-Proof", proof.signature)
      .set("X-Session-Proof-Payload", proof.encodedPayload)
      .send({});

    expect(first.statusCode).toBe(200);
    expect(second.statusCode).toBe(401);
  });

  it("rejects stale timestamp and revoked device", async () => {
    const flow = await registerAndLogin(app, "proof4@example.com");
    const me = await request(app).get("/me").set("Cookie", flow.cookie);

    await services.prisma.device.update({ where: { id: me.body.session.deviceId }, data: { revoked: true } });

    const proof = await buildProof({
      signer: flow.signer,
      sessionId: me.body.session.id,
      deviceId: me.body.session.deviceId,
      method: "POST",
      path: "/auth/logout-all",
      body: {},
      timestamp: Date.now() - 5 * 60 * 1000
    });

    const response = await request(app)
      .post("/auth/logout-all")
      .set("Cookie", flow.cookie)
      .set("X-Device-Id", me.body.session.deviceId)
      .set("X-Session-Proof", proof.signature)
      .set("X-Session-Proof-Payload", proof.encodedPayload)
      .send({});

    expect([401, 403]).toContain(response.statusCode);
  });

  it("rejects method/path tampering", async () => {
    const flow = await registerAndLogin(app, "proof5@example.com");
    const me = await request(app).get("/me").set("Cookie", flow.cookie);

    const wrongMethodProof = await buildProof({
      signer: flow.signer,
      sessionId: me.body.session.id,
      deviceId: me.body.session.deviceId,
      method: "PATCH",
      path: "/auth/logout-all",
      body: {}
    });

    const wrongMethod = await request(app)
      .post("/auth/logout-all")
      .set("Cookie", flow.cookie)
      .set("X-Device-Id", me.body.session.deviceId)
      .set("X-Session-Proof", wrongMethodProof.signature)
      .set("X-Session-Proof-Payload", wrongMethodProof.encodedPayload)
      .send({});

    expect(wrongMethod.statusCode).toBe(401);

    const wrongPathProof = await buildProof({
      signer: flow.signer,
      sessionId: me.body.session.id,
      deviceId: me.body.session.deviceId,
      method: "POST",
      path: "/devices/anything/revoke",
      body: {}
    });

    const wrongPath = await request(app)
      .post("/auth/logout-all")
      .set("Cookie", flow.cookie)
      .set("X-Device-Id", me.body.session.deviceId)
      .set("X-Session-Proof", wrongPathProof.signature)
      .set("X-Session-Proof-Payload", wrongPathProof.encodedPayload)
      .send({});

    expect(wrongPath.statusCode).toBe(401);
  });

  it("rejects mismatched X-Device-Id header", async () => {
    const flow = await registerAndLogin(app, "proof6@example.com");
    const me = await request(app).get("/me").set("Cookie", flow.cookie);
    const proof = await buildProof({
      signer: flow.signer,
      sessionId: me.body.session.id,
      deviceId: me.body.session.deviceId,
      method: "POST",
      path: "/auth/logout-all",
      body: {}
    });

    const response = await request(app)
      .post("/auth/logout-all")
      .set("Cookie", flow.cookie)
      .set("X-Device-Id", "another-device-id")
      .set("X-Session-Proof", proof.signature)
      .set("X-Session-Proof-Payload", proof.encodedPayload)
      .send({});

    expect(response.statusCode).toBe(401);
  });

  it("rejects revoked device even with valid signature", async () => {
    const flow = await registerAndLogin(app, "proof7@example.com");
    const me = await request(app).get("/me").set("Cookie", flow.cookie);

    await services.prisma.device.update({
      where: { id: me.body.session.deviceId },
      data: { revoked: true }
    });

    const proof = await buildProof({
      signer: flow.signer,
      sessionId: me.body.session.id,
      deviceId: me.body.session.deviceId,
      method: "POST",
      path: "/auth/logout-all",
      body: {}
    });

    const response = await request(app)
      .post("/auth/logout-all")
      .set("Cookie", flow.cookie)
      .set("X-Device-Id", me.body.session.deviceId)
      .set("X-Session-Proof", proof.signature)
      .set("X-Session-Proof-Payload", proof.encodedPayload)
      .send({});

    expect(response.statusCode).toBe(403);
  });

  it("logs SESSION_PROOF_FAILED event on proof failure", async () => {
    const flow = await registerAndLogin(app, "proof8@example.com");
    const me = await request(app).get("/me").set("Cookie", flow.cookie);
    const proof = await buildProof({
      signer: flow.signer,
      sessionId: me.body.session.id,
      deviceId: me.body.session.deviceId,
      method: "POST",
      path: "/auth/logout-all",
      body: {},
      timestamp: Date.now() - 5 * 60 * 1000
    });

    const failed = await request(app)
      .post("/auth/logout-all")
      .set("Cookie", flow.cookie)
      .set("X-Device-Id", me.body.session.deviceId)
      .set("X-Session-Proof", proof.signature)
      .set("X-Session-Proof-Payload", proof.encodedPayload)
      .send({});

    expect(failed.statusCode).toBe(401);

    const audit = await services.prisma.authEvent.findMany({
      where: { userId: me.body.user.id, eventType: "SESSION_PROOF_FAILED" },
      orderBy: { createdAt: "desc" }
    });
    expect(audit.length).toBeGreaterThan(0);
  });
});

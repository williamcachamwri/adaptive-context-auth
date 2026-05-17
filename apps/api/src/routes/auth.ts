import { Router } from "express";
import { loginFinishSchema, loginStartSchema, registerSchema, stepUpRecoverySchema } from "../schemas/authSchemas";
import { env } from "../config";
import { services } from "../services";
import { getRequestIp, getUserAgent } from "../utils/http";
import { requireSession } from "../middleware/auth";
import { requireSessionProof } from "../middleware/sessionProof";

export const authRouter = Router();

authRouter.post("/register", async (req, res, next) => {
  try {
    const input = registerSchema.parse(req.body);
    const result = await services.auth.register({
      email: input.email,
      displayName: input.display_name,
      deviceId: input.device_id,
      deviceName: input.device_name,
      publicKey: input.public_key,
      publicKeyAlg: input.public_key_alg,
      origin: input.origin,
      clientContext: input.client_context,
      ip: getRequestIp(req),
      userAgent: getUserAgent(req)
    });
    res.status(201).json(result);
  } catch (error) {
    next(error);
  }
});

authRouter.post("/login/start", async (req, res, next) => {
  try {
    const input = loginStartSchema.parse(req.body);
    services.rateLimiter.hit(`login_start:${input.email.toLowerCase()}:${getRequestIp(req)}`, 10, 60_000);
    const result = await services.auth.loginStart({
      email: input.email,
      origin: input.origin,
      clientContext: input.client_context,
      ip: getRequestIp(req),
      userAgent: getUserAgent(req)
    });
    res.json({
      pending_login_id: result.pendingLoginId,
      challenge: result.challenge,
      allowed_devices: result.allowedDevices,
      server_context: {
        origin_expected: env.allowedOrigins[0],
        timestamp: Date.now(),
        nonce: result.challenge,
        risk_hints: ["origin-bound", "challenge-expires-in-2m"]
      },
      message: result.genericMessage
    });
  } catch (error) {
    next(error);
  }
});

authRouter.post("/login/finish", async (req, res, next) => {
  try {
    const input = loginFinishSchema.parse(req.body);
    services.rateLimiter.hit(`login_finish:${input.pending_login_id}:${getRequestIp(req)}`, 20, 60_000);

    const result = await services.auth.loginFinish({
      pendingLoginId: input.pending_login_id,
      deviceId: input.device_id,
      assertionPayload: input.assertion_payload,
      signature: input.signature,
      ip: getRequestIp(req),
      userAgent: getUserAgent(req)
    });

    if (result.status === "SUCCESS") {
      services.sessions.setSessionCookie(res, result.sessionId);
      res.json({ status: result.status, risk_score: result.riskScore, risk_level: result.riskLevel });
      return;
    }

    res.status(202).json({
      status: result.status,
      pending_login_id: result.pendingLoginId,
      risk_score: result.riskScore,
      risk_level: result.riskLevel,
      reasons: result.reasons
    });
  } catch (error) {
    next(error);
  }
});

authRouter.post("/step-up/recovery-code", async (req, res, next) => {
  try {
    const input = stepUpRecoverySchema.parse(req.body);
    const ip = getRequestIp(req);
    const pending = await services.prisma.loginChallenge.findUnique({
      where: { id: input.pending_login_id },
      select: { userId: true }
    });
    const principal = pending?.userId ?? `pending:${input.pending_login_id}`;
    services.rateLimiter.hit(`recovery:${principal}:${ip}`, 10, 5 * 60_000);
    const result = await services.auth.stepUpWithRecovery({
      pendingLoginId: input.pending_login_id,
      recoveryCode: input.recovery_code,
      ip,
      userAgent: getUserAgent(req)
    });
    services.sessions.setSessionCookie(res, result.sessionId);
    res.json({ status: "SUCCESS", recommendation: result.recommendation });
  } catch (error) {
    next(error);
  }
});

authRouter.post("/logout", requireSession, async (req, res, next) => {
  try {
    if (req.authSession) {
      await services.sessions.logout(req.authSession.id);
    }
    services.sessions.clearSessionCookie(res);
    res.json({ ok: true });
  } catch (error) {
    next(error);
  }
});

authRouter.post("/logout-all", requireSession, requireSessionProof, async (req, res, next) => {
  try {
    if (!req.authUser) {
      return res.status(401).json({ error: "UNAUTHENTICATED" });
    }
    await services.sessions.logoutAll(req.authUser.id);
    await services.audit.log({
      userId: req.authUser.id,
      deviceId: req.authSession?.deviceId,
      eventType: "SENSITIVE_ACTION_SUCCESS",
      result: "SUCCESS",
      ip: getRequestIp(req),
      userAgent: getUserAgent(req),
      metadata: { action: "LOGOUT_ALL" }
    });
    services.sessions.clearSessionCookie(res);
    res.json({ ok: true });
  } catch (error) {
    next(error);
  }
});

import type { NextFunction, Request, Response } from "express";
import { canonicalizeJson, PROTOCOL_VERSION, SESSION_PROOF_TYPE } from "@aca/shared";
import { AppError } from "../utils/errors";
import { services } from "../services";
import { CryptoService } from "../services/CryptoService";
import { getUserAgent } from "../utils/http";

function decodeBase64UrlToText(value: string): string {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - (normalized.length % 4 || 4)) % 4);
  return Buffer.from(padded, "base64").toString("utf8");
}

export async function requireSessionProof(req: Request, _res: Response, next: NextFunction): Promise<void> {
  try {
    if (!req.authSession || !req.authUser) {
      throw new AppError(401, "UNAUTHENTICATED", "Session required.");
    }

    const deviceId = req.header("X-Device-Id");
    const signature = req.header("X-Session-Proof");
    const payloadHeader = req.header("X-Session-Proof-Payload");

    if (!deviceId || !signature || !payloadHeader) {
      throw new AppError(401, "SESSION_PROOF_REQUIRED", "Sensitive action requires session proof.");
    }

    if (deviceId !== req.authSession.deviceId) {
      throw new AppError(401, "SESSION_PROOF_INVALID", "Session proof device mismatch.");
    }

    const payload = JSON.parse(decodeBase64UrlToText(payloadHeader)) as {
      type: string;
      version: number;
      session_id: string;
      device_id: string;
      method: string;
      path: string;
      body_hash: string;
      timestamp: number;
      nonce: string;
    };

    if (payload.type !== SESSION_PROOF_TYPE || payload.version !== PROTOCOL_VERSION) {
      throw new AppError(401, "SESSION_PROOF_INVALID", "Session proof payload type/version invalid.");
    }

    if (payload.session_id !== req.authSession.id || payload.device_id !== req.authSession.deviceId) {
      throw new AppError(401, "SESSION_PROOF_INVALID", "Session id or device mismatch.");
    }

    const expectedPath = req.originalUrl.split("?")[0] ?? req.originalUrl;
    if (payload.method !== req.method || payload.path !== expectedPath) {
      throw new AppError(401, "SESSION_PROOF_INVALID", "Method or path mismatch.");
    }

    const canonicalBody = canonicalizeJson((req.body ?? {}) as never);
    const expectedBodyHash = CryptoService.sha256Base64Url(canonicalBody);
    if (payload.body_hash !== expectedBodyHash) {
      throw new AppError(401, "SESSION_PROOF_INVALID", "Body hash mismatch.");
    }

    CryptoService.assertTimestampFresh(payload.timestamp, 60);
    await services.nonces.assertAndStoreNonce(payload.nonce, "SESSION_PROOF", 120);

    const device = await services.prisma.device.findFirst({
      where: { id: req.authSession.deviceId, userId: req.authSession.userId, revoked: false }
    });

    if (!device) {
      throw new AppError(403, "SESSION_PROOF_INVALID", "Device is revoked or unavailable.");
    }

    const verified = await CryptoService.verifySignature(
      JSON.parse(device.publicKey) as Record<string, unknown>,
      payload,
      signature
    );
    if (!verified) {
      throw new AppError(401, "SESSION_PROOF_INVALID", "Signature invalid.");
    }

    next();
  } catch (error) {
    await services.audit.log({
      userId: req.authUser?.id,
      deviceId: req.authSession?.deviceId,
      eventType: "SESSION_PROOF_FAILED",
      result: "FAILED",
      ip: req.ip,
      userAgent: getUserAgent(req),
      metadata: { path: req.originalUrl }
    });
    await services.audit.log({
      userId: req.authUser?.id,
      deviceId: req.authSession?.deviceId,
      eventType: "SENSITIVE_ACTION_FAILED",
      result: "FAILED",
      ip: req.ip,
      userAgent: getUserAgent(req),
      metadata: { path: req.originalUrl, reason: "SESSION_PROOF_FAILED" }
    });
    next(error);
  }
}

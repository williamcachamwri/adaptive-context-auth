import { Prisma } from "@prisma/client";
import type { PrismaClient } from "@prisma/client";
import { env } from "../config";
import { AppError } from "../utils/errors";
import { CryptoService } from "./CryptoService";
import { AuditService } from "./AuditService";
import { DeviceService } from "./DeviceService";
import { RecoveryService } from "./RecoveryService";
import { RiskEngine } from "./RiskEngine";
import { SessionService } from "./SessionService";

export class AuthService {
  constructor(
    private prisma: PrismaClient,
    private audit: AuditService,
    private devices: DeviceService,
    private sessions: SessionService,
    private recovery: RecoveryService,
    private riskEngine: RiskEngine
  ) {}

  private assertAllowedOrigin(origin: string): void {
    if (!env.allowedOrigins.includes(origin)) {
      throw new AppError(403, "ORIGIN_NOT_ALLOWED", "Origin is not in allowlist.");
    }
  }

  private async markChallengeFailed(challengeId: string): Promise<void> {
    await this.prisma.loginChallenge.updateMany({
      where: { id: challengeId, status: "VERIFYING" },
      data: { used: true, status: "FAILED" }
    });
  }

  async register(input: {
    email: string;
    displayName: string;
    deviceId: string;
    deviceName: string;
    publicKey: Record<string, unknown>;
    publicKeyAlg: string;
    origin: string;
    ip: string;
    userAgent: string;
    clientContext: Record<string, unknown>;
  }): Promise<{ userId: string; recoveryCodes: string[] }> {
    this.assertAllowedOrigin(input.origin);
    const email = input.email.toLowerCase();
    const user = await this.prisma.user
      .create({
        data: {
          email,
          displayName: input.displayName
        }
      })
      .catch((error: unknown) => {
        if (error instanceof Prisma.PrismaClientKnownRequestError && error.code === "P2002") {
          throw new AppError(409, "USER_EXISTS", "User already exists.");
        }
        throw error;
      });

    await this.devices.registerDevice({
      userId: user.id,
      deviceId: input.deviceId,
      name: input.deviceName,
      publicKey: input.publicKey,
      publicKeyAlg: input.publicKeyAlg,
      trusted: true,
      ip: input.ip,
      userAgent: input.userAgent
    });

    const recoveryCodes = await this.recovery.replaceCodesForUser(user.id);
    await this.devices.touchContext(user.id, input.deviceId, input.ip, input.userAgent);

    await this.audit.log({
      userId: user.id,
      deviceId: input.deviceId,
      eventType: "USER_REGISTERED",
      result: "SUCCESS",
      ip: input.ip,
      userAgent: input.userAgent,
      metadata: { origin: input.origin, clientContext: input.clientContext }
    });

    await this.audit.log({
      userId: user.id,
      deviceId: input.deviceId,
      eventType: "DEVICE_REGISTERED",
      result: "SUCCESS",
      ip: input.ip,
      userAgent: input.userAgent
    });

    return { userId: user.id, recoveryCodes };
  }

  async loginStart(input: {
    email: string;
    origin: string;
    ip: string;
    userAgent: string;
    clientContext?: Record<string, unknown>;
  }): Promise<{
    pendingLoginId: string;
    challenge: string;
    allowedDevices: Array<{ id: string; name: string; trusted: boolean }>;
    genericMessage: string;
  }> {
    this.assertAllowedOrigin(input.origin);
    const email = input.email.toLowerCase();
    const user = await this.prisma.user.findUnique({ where: { email } });
    const challenge = CryptoService.generateChallenge();

    const pending = await this.prisma.loginChallenge.create({
      data: {
        userId: user?.id,
        challenge,
        ip: input.ip,
        userAgent: input.userAgent,
        expiresAt: new Date(Date.now() + 2 * 60 * 1000),
        status: "PENDING"
      }
    });

    await this.audit.log({
      userId: user?.id,
      eventType: "LOGIN_STARTED",
      result: "INFO",
      ip: input.ip,
      userAgent: input.userAgent,
      metadata: { clientContext: input.clientContext }
    });

    return {
      pendingLoginId: pending.id,
      challenge,
      // Keep a generic shape to avoid leaking account/device existence.
      allowedDevices: [],
      genericMessage: "If the account exists, a login challenge was created."
    };
  }

  async loginFinish(input: {
    pendingLoginId: string;
    deviceId: string;
    assertionPayload: {
      type: "LOGIN_ASSERTION";
      version: 1;
      pending_login_id: string;
      challenge: string;
      email: string;
      device_id: string;
      origin: string;
      timestamp: number;
      client_context: Record<string, unknown>;
    };
    signature: string;
    ip: string;
    userAgent: string;
  }): Promise<
    | { status: "SUCCESS"; sessionId: string; riskScore: number; riskLevel: "LOW" | "MEDIUM" | "HIGH" }
    | {
        status: "STEP_UP_REQUIRED";
        pendingLoginId: string;
        riskScore: number;
        riskLevel: "MEDIUM" | "HIGH";
        reasons: string[];
      }
  > {
    const pending = await this.prisma.loginChallenge.findUnique({ where: { id: input.pendingLoginId } });
    if (!pending || pending.used || pending.status !== "PENDING") {
      throw new AppError(400, "CHALLENGE_INVALID", "Login challenge is invalid.");
    }
    if (pending.expiresAt < new Date()) {
      throw new AppError(400, "CHALLENGE_EXPIRED", "Login challenge has expired.");
    }

    if (input.assertionPayload.pending_login_id !== pending.id || input.assertionPayload.challenge !== pending.challenge) {
      throw new AppError(400, "CHALLENGE_MISMATCH", "Login challenge mismatch.");
    }
    if (input.assertionPayload.device_id !== input.deviceId) {
      throw new AppError(400, "DEVICE_MISMATCH", "Device mismatch.");
    }

    this.assertAllowedOrigin(input.assertionPayload.origin);
    CryptoService.assertTimestampFresh(input.assertionPayload.timestamp, 60);

    // Atomically lock challenge so concurrent finish calls cannot race to create multiple sessions.
    const challengeLock = await this.prisma.loginChallenge.updateMany({
      where: {
        id: pending.id,
        used: false,
        status: "PENDING",
        expiresAt: { gt: new Date() }
      },
      data: { status: "VERIFYING" }
    });
    if (challengeLock.count !== 1) {
      throw new AppError(400, "CHALLENGE_INVALID", "Login challenge is invalid.");
    }

    let finalized = false;
    try {
      if (!pending.userId) {
        await this.audit.log({ eventType: "LOGIN_FAILED", result: "FAILED", ip: input.ip, userAgent: input.userAgent });
        throw new AppError(401, "LOGIN_FAILED", "Login failed.");
      }

      const user = await this.prisma.user.findUnique({ where: { id: pending.userId } });
      if (!user || user.email !== input.assertionPayload.email.toLowerCase()) {
        await this.audit.log({
          userId: pending.userId,
          eventType: "LOGIN_FAILED",
          result: "FAILED",
          ip: input.ip,
          userAgent: input.userAgent
        });
        throw new AppError(401, "LOGIN_FAILED", "Login failed.");
      }

      const device = await this.prisma.device.findFirst({ where: { id: input.deviceId, userId: user.id } });
      if (!device || device.revoked) {
        await this.audit.log({
          userId: user.id,
          deviceId: input.deviceId,
          eventType: "LOGIN_FAILED",
          result: "FAILED",
          ip: input.ip,
          userAgent: input.userAgent
        });
        throw new AppError(401, "LOGIN_FAILED", "Login failed.");
      }

      const signatureValid = await CryptoService.verifySignature(
        JSON.parse(device.publicKey) as Record<string, unknown>,
        input.assertionPayload,
        input.signature
      );
      if (!signatureValid) {
        await this.audit.log({
          userId: user.id,
          deviceId: device.id,
          eventType: "LOGIN_FAILED",
          result: "FAILED",
          ip: input.ip,
          userAgent: input.userAgent,
          metadata: { reason: "INVALID_SIGNATURE" }
        });
        throw new AppError(401, "LOGIN_FAILED", "Login failed.");
      }

      const failedAttempts = await this.prisma.authEvent.count({
        where: {
          userId: user.id,
          eventType: "LOGIN_FAILED",
          createdAt: { gt: new Date(Date.now() - 15 * 60 * 1000) }
        }
      });

      const risk = await this.riskEngine.evaluate({
        user,
        device,
        ip: input.ip,
        userAgent: input.userAgent,
        failedAttempts
      });

      if (risk.level === "LOW") {
        const session = await this.sessions.createSession({
          userId: user.id,
          deviceId: device.id,
          keyFingerprint: device.publicKeyFingerprint,
          ip: input.ip,
          userAgent: input.userAgent
        });

        await this.prisma.loginChallenge.update({
          where: { id: pending.id },
          data: { used: true, status: "SUCCESS", riskScore: risk.score, selectedDeviceId: device.id }
        });
        finalized = true;

        await this.devices.touchContext(user.id, device.id, input.ip, input.userAgent);

        await this.audit.log({
          userId: user.id,
          deviceId: device.id,
          eventType: "LOGIN_SUCCESS",
          result: "SUCCESS",
          riskScore: risk.score,
          ip: input.ip,
          userAgent: input.userAgent,
          metadata: { reasons: risk.reasons }
        });

        return { status: "SUCCESS", sessionId: session.id, riskScore: risk.score, riskLevel: risk.level };
      }

      await this.prisma.loginChallenge.update({
        where: { id: pending.id },
        data: {
          used: false,
          status: "STEP_UP_REQUIRED",
          riskScore: risk.score,
          selectedDeviceId: device.id
        }
      });
      finalized = true;

      await this.audit.log({
        userId: user.id,
        deviceId: device.id,
        eventType: "STEP_UP_REQUIRED",
        result: "INFO",
        riskScore: risk.score,
        ip: input.ip,
        userAgent: input.userAgent,
        metadata: { reasons: risk.reasons }
      });

      return {
        status: "STEP_UP_REQUIRED",
        pendingLoginId: pending.id,
        riskScore: risk.score,
        riskLevel: risk.level,
        reasons: risk.reasons
      };
    } catch (error) {
      if (!finalized) {
        await this.markChallengeFailed(pending.id);
      }
      throw error;
    }
  }

  async stepUpWithRecovery(input: {
    pendingLoginId: string;
    recoveryCode: string;
    ip: string;
    userAgent: string;
  }): Promise<{ sessionId: string; recommendation: string }> {
    const recoveryCodeHash = CryptoService.sha256Base64Url(input.recoveryCode.trim().toUpperCase());
    const now = new Date();
    const expiresAt = new Date(Date.now() + env.SESSION_TTL_HOURS * 60 * 60 * 1000);

    try {
      const txResult = await this.prisma.$transaction(async (tx) => {
        const pending = await tx.loginChallenge.findUnique({ where: { id: input.pendingLoginId } });
        if (!pending || pending.used || pending.status !== "STEP_UP_REQUIRED") {
          throw new AppError(400, "STEP_UP_INVALID", "Step-up flow is invalid.");
        }
        if (pending.expiresAt < now) {
          throw new AppError(400, "STEP_UP_EXPIRED", "Step-up challenge has expired.");
        }
        if (!pending.userId || !pending.selectedDeviceId) {
          throw new AppError(400, "STEP_UP_INVALID", "Step-up cannot continue.");
        }

        const challengeLock = await tx.loginChallenge.updateMany({
          where: {
            id: pending.id,
            used: false,
            status: "STEP_UP_REQUIRED",
            expiresAt: { gt: now }
          },
          data: { status: "VERIFYING_STEP_UP" }
        });
        if (challengeLock.count !== 1) {
          throw new AppError(400, "STEP_UP_INVALID", "Step-up flow is invalid.");
        }

        const codeClaim = await tx.recoveryCode.updateMany({
          where: { userId: pending.userId, codeHash: recoveryCodeHash, used: false },
          data: { used: true, usedAt: now }
        });
        if (codeClaim.count !== 1) {
          throw new AppError(401, "RECOVERY_CODE_INVALID", "Recovery code is invalid.");
        }

        const device = await tx.device.findFirst({
          where: { id: pending.selectedDeviceId, userId: pending.userId, revoked: false }
        });
        if (!device) {
          throw new AppError(400, "DEVICE_INVALID", "Step-up device is not available.");
        }

        const session = await tx.session.create({
          data: {
            userId: pending.userId,
            deviceId: device.id,
            expiresAt,
            createdIp: input.ip,
            userAgentHash: CryptoService.sha256Base64Url(input.userAgent),
            keyFingerprint: device.publicKeyFingerprint
          }
        });

        await tx.user.update({ where: { id: pending.userId }, data: { lastRecoveryAt: now } });
        await tx.loginChallenge.update({ where: { id: pending.id }, data: { used: true, status: "SUCCESS" } });

        return {
          sessionId: session.id,
          userId: pending.userId,
          deviceId: device.id,
          riskScore: pending.riskScore ?? 75
        };
      });

      await this.devices.touchContext(txResult.userId, txResult.deviceId, input.ip, input.userAgent);

      await this.audit.log({
        userId: txResult.userId,
        deviceId: txResult.deviceId,
        eventType: "RECOVERY_CODE_USED",
        result: "SUCCESS",
        ip: input.ip,
        userAgent: input.userAgent
      });

      await this.audit.log({
        userId: txResult.userId,
        deviceId: txResult.deviceId,
        eventType: "LOGIN_SUCCESS",
        result: "SUCCESS",
        riskScore: txResult.riskScore,
        ip: input.ip,
        userAgent: input.userAgent,
        metadata: { via: "RECOVERY_STEP_UP" }
      });

      return {
        sessionId: txResult.sessionId,
        recommendation: "Recovery code was used. Regenerate recovery codes after regaining secure access."
      };
    } catch (error) {
      const pending = await this.prisma.loginChallenge.findUnique({ where: { id: input.pendingLoginId } });
      if (pending?.userId && pending?.selectedDeviceId && error instanceof AppError && error.code === "RECOVERY_CODE_INVALID") {
        await this.audit.log({
          userId: pending.userId,
          deviceId: pending.selectedDeviceId,
          eventType: "RECOVERY_CODE_FAILED",
          result: "FAILED",
          ip: input.ip,
          userAgent: input.userAgent
        });
      }
      throw error;
    }
  }
}

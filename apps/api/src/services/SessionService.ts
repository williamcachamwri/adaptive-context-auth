import type { Request, Response } from "express";
import type { PrismaClient, Session, User } from "@prisma/client";
import { AppError } from "../utils/errors";
import { env } from "../config";
import { CryptoService } from "./CryptoService";

const SESSION_COOKIE = "aca_session";

export class SessionService {
  constructor(private prisma: PrismaClient) {}

  async createSession(params: {
    userId: string;
    deviceId: string;
    keyFingerprint: string;
    ip: string;
    userAgent: string;
  }): Promise<Session> {
    const expiresAt = new Date(Date.now() + env.SESSION_TTL_HOURS * 60 * 60 * 1000);
    return this.prisma.session.create({
      data: {
        userId: params.userId,
        deviceId: params.deviceId,
        expiresAt,
        createdIp: params.ip,
        userAgentHash: CryptoService.sha256Base64Url(params.userAgent),
        keyFingerprint: params.keyFingerprint
      }
    });
  }

  setSessionCookie(res: Response, sessionId: string): void {
    res.cookie(SESSION_COOKIE, sessionId, {
      httpOnly: true,
      secure: env.NODE_ENV === "production",
      sameSite: "lax",
      path: "/",
      maxAge: env.SESSION_TTL_HOURS * 60 * 60 * 1000
    });
  }

  clearSessionCookie(res: Response): void {
    res.clearCookie(SESSION_COOKIE, { path: "/" });
  }

  getSessionId(req: Request): string | null {
    const value = req.cookies?.[SESSION_COOKIE];
    return typeof value === "string" ? value : null;
  }

  async requireSession(req: Request): Promise<{ session: Session; user: User }> {
    const sessionId = this.getSessionId(req);
    if (!sessionId) {
      throw new AppError(401, "UNAUTHENTICATED", "Missing session.");
    }
    const session = await this.prisma.session.findUnique({ where: { id: sessionId } });
    if (!session || session.revoked || session.expiresAt < new Date()) {
      throw new AppError(401, "SESSION_INVALID", "Session invalid or expired.");
    }
    const user = await this.prisma.user.findUnique({ where: { id: session.userId } });
    if (!user) {
      throw new AppError(401, "SESSION_INVALID", "Session invalid.");
    }
    return { session, user };
  }

  async logout(sessionId: string): Promise<void> {
    await this.prisma.session.updateMany({ where: { id: sessionId }, data: { revoked: true } });
  }

  async logoutAll(userId: string): Promise<void> {
    await this.prisma.session.updateMany({ where: { userId }, data: { revoked: true } });
  }
}

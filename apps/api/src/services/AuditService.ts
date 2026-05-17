import type { PrismaClient } from "@prisma/client";

type AuditInput = {
  userId?: string;
  deviceId?: string;
  eventType: string;
  result: "SUCCESS" | "FAILED" | "INFO";
  riskScore?: number;
  ip?: string;
  userAgent?: string;
  metadata?: Record<string, unknown>;
};

export class AuditService {
  constructor(private prisma: PrismaClient) {}

  async log(event: AuditInput): Promise<void> {
    await this.prisma.authEvent.create({
      data: {
        userId: event.userId,
        deviceId: event.deviceId,
        eventType: event.eventType,
        result: event.result,
        riskScore: event.riskScore,
        ip: event.ip,
        userAgent: event.userAgent,
        metadata: event.metadata ? JSON.stringify(event.metadata) : undefined
      }
    });
  }
}

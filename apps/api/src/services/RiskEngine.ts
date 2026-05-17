import type { Device, PrismaClient, User } from "@prisma/client";
import { CryptoService } from "./CryptoService";

export type RiskResult = {
  score: number;
  level: "LOW" | "MEDIUM" | "HIGH";
  reasons: string[];
};

export class RiskEngine {
  constructor(private prisma: PrismaClient) {}

  async evaluate(input: {
    user: User;
    device: Device | null;
    ip: string;
    userAgent: string;
    failedAttempts: number;
    newDeviceRegistration?: boolean;
  }): Promise<RiskResult> {
    const reasons: string[] = [];
    let score = 10;

    const ipHash = CryptoService.sha256Base64Url(input.ip);
    const userAgentHash = CryptoService.sha256Base64Url(input.userAgent);

    const ipSeen = await this.prisma.knownContext.findFirst({ where: { userId: input.user.id, ipHash } });
    const uaSeen = await this.prisma.knownContext.findFirst({ where: { userId: input.user.id, userAgentHash } });

    const recentRecovery = input.user.lastRecoveryAt
      ? Date.now() - input.user.lastRecoveryAt.getTime() < 24 * 60 * 60 * 1000
      : false;

    if (!input.device) {
      score = 90;
      reasons.push("Unknown device");
    } else if (input.device.revoked) {
      score = 100;
      reasons.push("Revoked device");
    } else if (input.device.trusted && ipSeen && uaSeen) {
      score = 20;
      reasons.push("Trusted device and familiar context");
    } else if (ipSeen && uaSeen) {
      score = 30;
      reasons.push("Known context");
    } else if (ipSeen || uaSeen) {
      score = 55;
      reasons.push("Partially new context");
    } else {
      score = 75;
      reasons.push("New IP and user-agent");
    }

    if (input.failedAttempts >= 3) {
      score = Math.max(score, 82);
      reasons.push("Too many failed attempts");
    }

    if (recentRecovery) {
      score = Math.max(score, 78);
      reasons.push("Recent recovery code usage");
    }

    if (input.newDeviceRegistration) {
      score = Math.max(score, 72);
      reasons.push("Recent new device registration");
    }

    if (score <= 30) {
      return { score, level: "LOW", reasons };
    }
    if (score <= 70) {
      return { score, level: "MEDIUM", reasons };
    }
    return { score, level: "HIGH", reasons };
  }
}

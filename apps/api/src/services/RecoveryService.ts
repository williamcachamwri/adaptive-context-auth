import { randomBytes } from "node:crypto";
import type { PrismaClient } from "@prisma/client";
import { AppError } from "../utils/errors";
import { CryptoService } from "./CryptoService";

const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

function randomChunk(length: number): string {
  const bytes = randomBytes(length);
  let out = "";
  for (let i = 0; i < length; i += 1) {
    out += alphabet[(bytes[i] ?? 0) % alphabet.length];
  }
  return out;
}

export class RecoveryService {
  constructor(private prisma: PrismaClient) {}

  generateCodes(count = 10): string[] {
    return Array.from({ length: count }, () => `${randomChunk(4)}-${randomChunk(4)}-${randomChunk(4)}`);
  }

  async replaceCodesForUser(userId: string): Promise<string[]> {
    const codes = this.generateCodes(10);
    await this.prisma.$transaction([
      this.prisma.recoveryCode.deleteMany({ where: { userId } }),
      ...codes.map((code) =>
        this.prisma.recoveryCode.create({
          data: {
            userId,
            codeHash: CryptoService.sha256Base64Url(code.toUpperCase())
          }
        })
      )
    ]);
    return codes;
  }

  async useCode(userId: string, recoveryCode: string): Promise<boolean> {
    const hash = CryptoService.sha256Base64Url(recoveryCode.toUpperCase());
    const claim = await this.prisma.recoveryCode.updateMany({
      where: { userId, codeHash: hash, used: false },
      data: { used: true, usedAt: new Date() }
    });
    if (claim.count !== 1) {
      return false;
    }
    await this.prisma.user.update({ where: { id: userId }, data: { lastRecoveryAt: new Date() } });
    return true;
  }

  async assertHasUnusedCodes(userId: string): Promise<void> {
    const count = await this.prisma.recoveryCode.count({ where: { userId, used: false } });
    if (count === 0) {
      throw new AppError(400, "NO_RECOVERY_CODES", "No recovery codes remain. Regenerate new codes.");
    }
  }
}

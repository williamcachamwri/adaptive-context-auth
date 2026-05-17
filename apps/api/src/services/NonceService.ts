import { Prisma } from "@prisma/client";
import type { PrismaClient } from "@prisma/client";
import { AppError } from "../utils/errors";

export class NonceService {
  constructor(private prisma: PrismaClient) {}

  async assertAndStoreNonce(nonce: string, purpose: string, ttlSeconds = 120): Promise<void> {
    try {
      await this.prisma.usedNonce.create({
        data: {
          nonce,
          purpose,
          expiresAt: new Date(Date.now() + ttlSeconds * 1000)
        }
      });
    } catch (error) {
      if (error instanceof Prisma.PrismaClientKnownRequestError && error.code === "P2002") {
        throw new AppError(409, "REPLAY_DETECTED", "Nonce has already been used.");
      }
      throw error;
    }
  }

  async cleanupExpired(): Promise<void> {
    await this.prisma.usedNonce.deleteMany({ where: { expiresAt: { lt: new Date() } } });
  }
}

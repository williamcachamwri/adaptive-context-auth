import { Prisma } from "@prisma/client";
import type { PrismaClient } from "@prisma/client";
import { AppError } from "../utils/errors";
import { CryptoService } from "./CryptoService";

export class DeviceService {
  constructor(private prisma: PrismaClient) {}

  async getActiveDeviceForUser(userId: string, deviceId: string) {
    const device = await this.prisma.device.findFirst({ where: { id: deviceId, userId } });
    if (!device) {
      throw new AppError(404, "DEVICE_NOT_FOUND", "Device not found.");
    }
    if (device.revoked) {
      throw new AppError(403, "DEVICE_REVOKED", "Device is revoked.");
    }
    return device;
  }

  async registerDevice(params: {
    userId: string;
    deviceId: string;
    name: string;
    publicKey: Record<string, unknown>;
    publicKeyAlg: string;
    trusted?: boolean;
    ip?: string;
    userAgent?: string;
  }) {
    try {
      return await this.prisma.device.create({
        data: {
          id: params.deviceId,
          userId: params.userId,
          name: params.name,
          publicKey: JSON.stringify(params.publicKey),
          publicKeyAlg: params.publicKeyAlg,
          publicKeyFingerprint: CryptoService.fingerprintJwk(params.publicKey),
          trusted: params.trusted ?? false,
          lastIp: params.ip,
          lastUserAgent: params.userAgent,
          userAgentHash: params.userAgent ? CryptoService.sha256Base64Url(params.userAgent) : undefined
        }
      });
    } catch (error) {
      if (error instanceof Prisma.PrismaClientKnownRequestError && error.code === "P2002") {
        throw new AppError(409, "DEVICE_EXISTS", "Device id already exists.");
      }
      throw error;
    }
  }

  async listByUser(userId: string) {
    return this.prisma.device.findMany({ where: { userId }, orderBy: { createdAt: "desc" } });
  }

  async updateName(userId: string, deviceId: string, name: string) {
    await this.getActiveDeviceForUser(userId, deviceId);
    return this.prisma.device.update({ where: { id: deviceId }, data: { name } });
  }

  async revoke(userId: string, deviceId: string) {
    await this.getActiveDeviceForUser(userId, deviceId);
    await this.prisma.session.updateMany({ where: { userId, deviceId }, data: { revoked: true } });
    return this.prisma.device.update({ where: { id: deviceId }, data: { revoked: true, trusted: false } });
  }

  async trust(userId: string, deviceId: string, trusted: boolean) {
    await this.getActiveDeviceForUser(userId, deviceId);
    return this.prisma.device.update({ where: { id: deviceId }, data: { trusted } });
  }

  async touchContext(userId: string, deviceId: string, ip: string, userAgent: string): Promise<void> {
    await this.prisma.device.updateMany({
      where: { id: deviceId, userId },
      data: {
        lastUsedAt: new Date(),
        lastIp: ip,
        lastUserAgent: userAgent,
        userAgentHash: CryptoService.sha256Base64Url(userAgent)
      }
    });

    const ipHash = CryptoService.sha256Base64Url(ip);
    const userAgentHash = CryptoService.sha256Base64Url(userAgent);

    const ipRow = await this.prisma.knownContext.findFirst({ where: { userId, ipHash } });
    if (ipRow) {
      await this.prisma.knownContext.update({
        where: { id: ipRow.id },
        data: { count: { increment: 1 }, lastSeenAt: new Date() }
      });
    } else {
      await this.prisma.knownContext.create({ data: { userId, ipHash, count: 1 } });
    }

    const uaRow = await this.prisma.knownContext.findFirst({ where: { userId, userAgentHash } });
    if (uaRow) {
      await this.prisma.knownContext.update({
        where: { id: uaRow.id },
        data: { count: { increment: 1 }, lastSeenAt: new Date() }
      });
    } else {
      await this.prisma.knownContext.create({ data: { userId, userAgentHash, count: 1 } });
    }
  }
}

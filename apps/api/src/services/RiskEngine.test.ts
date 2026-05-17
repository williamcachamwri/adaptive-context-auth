import { beforeEach, describe, expect, it } from "vitest";
import { services } from "./index";
import { RiskEngine } from "./RiskEngine";
import { CryptoService } from "./CryptoService";

describe("RiskEngine", () => {
  const riskEngine = new RiskEngine(services.prisma);

  beforeEach(async () => {
    await services.prisma.authEvent.deleteMany();
    await services.prisma.knownContext.deleteMany();
    await services.prisma.device.deleteMany();
    await services.prisma.user.deleteMany();
  });

  it("trusted known device returns low risk", async () => {
    const user = await services.prisma.user.create({ data: { email: "risk1@example.com", displayName: "Risk" } });
    const ip = "127.0.0.1";
    const userAgent = "agent-1";

    const device = await services.prisma.device.create({
      data: {
        id: "d1",
        userId: user.id,
        name: "device",
        publicKey: "{}",
        publicKeyAlg: "ECDSA",
        publicKeyFingerprint: "fp",
        trusted: true
      }
    });

    await services.prisma.knownContext.create({ data: { userId: user.id, ipHash: CryptoService.sha256Base64Url(ip) } });
    await services.prisma.knownContext.create({ data: { userId: user.id, userAgentHash: CryptoService.sha256Base64Url(userAgent) } });

    const risk = await riskEngine.evaluate({ user, device, ip, userAgent, failedAttempts: 0 });
    expect(risk.level).toBe("LOW");
  });

  it("known device with new ip returns medium risk", async () => {
    const user = await services.prisma.user.create({ data: { email: "risk2@example.com", displayName: "Risk2" } });
    const device = await services.prisma.device.create({
      data: {
        id: "d2",
        userId: user.id,
        name: "device",
        publicKey: "{}",
        publicKeyAlg: "ECDSA",
        publicKeyFingerprint: "fp",
        trusted: false
      }
    });

    await services.prisma.knownContext.create({ data: { userId: user.id, userAgentHash: CryptoService.sha256Base64Url("agent-2") } });

    const risk = await riskEngine.evaluate({ user, device, ip: "8.8.8.8", userAgent: "agent-2", failedAttempts: 0 });
    expect(risk.level).toBe("MEDIUM");
  });

  it("unknown device or failed attempts returns high", async () => {
    const user = await services.prisma.user.create({ data: { email: "risk3@example.com", displayName: "Risk3" } });
    const risk = await riskEngine.evaluate({ user, device: null, ip: "1.1.1.1", userAgent: "ua", failedAttempts: 4 });
    expect(risk.level).toBe("HIGH");
  });

  it("revoked device is always high risk", async () => {
    const user = await services.prisma.user.create({ data: { email: "risk4@example.com", displayName: "Risk4" } });
    const device = await services.prisma.device.create({
      data: {
        id: "d4",
        userId: user.id,
        name: "device",
        publicKey: "{}",
        publicKeyAlg: "ECDSA",
        publicKeyFingerprint: "fp",
        revoked: true
      }
    });
    const risk = await riskEngine.evaluate({ user, device, ip: "127.0.0.1", userAgent: "ua", failedAttempts: 0 });
    expect(risk.level).toBe("HIGH");
    expect(risk.score).toBe(100);
  });

  it("recent recovery usage escalates risk to high", async () => {
    const user = await services.prisma.user.create({
      data: { email: "risk5@example.com", displayName: "Risk5", lastRecoveryAt: new Date() }
    });
    const device = await services.prisma.device.create({
      data: {
        id: "d5",
        userId: user.id,
        name: "device",
        publicKey: "{}",
        publicKeyAlg: "ECDSA",
        publicKeyFingerprint: "fp",
        trusted: true
      }
    });
    await services.prisma.knownContext.create({ data: { userId: user.id, ipHash: CryptoService.sha256Base64Url("10.0.0.1") } });
    await services.prisma.knownContext.create({ data: { userId: user.id, userAgentHash: CryptoService.sha256Base64Url("agent-5") } });

    const risk = await riskEngine.evaluate({
      user,
      device,
      ip: "10.0.0.1",
      userAgent: "agent-5",
      failedAttempts: 0
    });
    expect(risk.level).toBe("HIGH");
  });

  it("new device registration signal escalates risk", async () => {
    const user = await services.prisma.user.create({ data: { email: "risk6@example.com", displayName: "Risk6" } });
    const device = await services.prisma.device.create({
      data: {
        id: "d6",
        userId: user.id,
        name: "device",
        publicKey: "{}",
        publicKeyAlg: "ECDSA",
        publicKeyFingerprint: "fp",
        trusted: true
      }
    });
    await services.prisma.knownContext.create({ data: { userId: user.id, ipHash: CryptoService.sha256Base64Url("10.0.0.2") } });
    await services.prisma.knownContext.create({ data: { userId: user.id, userAgentHash: CryptoService.sha256Base64Url("agent-6") } });

    const risk = await riskEngine.evaluate({
      user,
      device,
      ip: "10.0.0.2",
      userAgent: "agent-6",
      failedAttempts: 0,
      newDeviceRegistration: true
    });
    expect(risk.level).toBe("HIGH");
  });
});

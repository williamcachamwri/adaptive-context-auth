import { prisma } from "../prisma";
import { AuditService } from "./AuditService";
import { DeviceService } from "./DeviceService";
import { RecoveryService } from "./RecoveryService";
import { RiskEngine } from "./RiskEngine";
import { SessionService } from "./SessionService";
import { AuthService } from "./AuthService";
import { RateLimiterService } from "./RateLimiterService";
import { NonceService } from "./NonceService";

const audit = new AuditService(prisma);
const devices = new DeviceService(prisma);
const sessions = new SessionService(prisma);
const recovery = new RecoveryService(prisma);
const riskEngine = new RiskEngine(prisma);
const rateLimiter = new RateLimiterService();
const nonces = new NonceService(prisma);

export const services = {
  prisma,
  audit,
  devices,
  sessions,
  recovery,
  riskEngine,
  rateLimiter,
  nonces,
  auth: new AuthService(prisma, audit, devices, sessions, recovery, riskEngine)
};

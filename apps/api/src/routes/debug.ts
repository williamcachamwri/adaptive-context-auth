import { Router } from "express";
import { env } from "../config";
import { requireSession } from "../middleware/auth";
import { services } from "../services";

export const debugRouter = Router();

debugRouter.use((req, res, next) => {
  if (!env.DEBUG_MODE || env.NODE_ENV === "production") {
    return res.status(404).json({ error: "NOT_FOUND" });
  }
  next();
});

debugRouter.post("/simulate-risk", async (req, res, next) => {
  try {
    const { email, mode } = req.body as { email: string; mode: "medium" | "high" | "recovery" };
    const user = await services.prisma.user.findUnique({ where: { email: email.toLowerCase() } });
    if (!user) {
      return res.status(404).json({ error: "USER_NOT_FOUND" });
    }

    if (mode === "high") {
      for (let i = 0; i < 4; i += 1) {
        await services.audit.log({ userId: user.id, eventType: "LOGIN_FAILED", result: "FAILED", ip: "1.2.3.4", userAgent: "debug-agent" });
      }
    }

    if (mode === "recovery") {
      await services.prisma.user.update({ where: { id: user.id }, data: { lastRecoveryAt: new Date() } });
    }

    if (mode === "medium") {
      await services.prisma.knownContext.deleteMany({ where: { userId: user.id } });
      await services.prisma.knownContext.create({
        data: { userId: user.id, ipHash: "dummy", count: 1 }
      });
    }

    res.json({ ok: true, mode });
  } catch (error) {
    next(error);
  }
});

debugRouter.get("/session", requireSession, async (req, res) => {
  const device = await services.prisma.device.findUnique({ where: { id: req.authSession!.deviceId } });
  res.json({ session: req.authSession, user: req.authUser, device });
});

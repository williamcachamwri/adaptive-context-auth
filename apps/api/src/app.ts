import express from "express";
import cors from "cors";
import cookieParser from "cookie-parser";
import { env } from "./config";
import { authRouter } from "./routes/auth";
import { meRouter } from "./routes/me";
import { devicesRouter } from "./routes/devices";
import { recoveryRouter } from "./routes/recovery";
import { auditRouter } from "./routes/audit";
import { debugRouter } from "./routes/debug";
import { errorHandler } from "./middleware/errorHandler";
import { services } from "./services";
import { logger } from "./utils/logger";

export function createApp() {
  const app = express();

  app.use(
    cors({
      origin: env.allowedOrigins,
      credentials: true
    })
  );
  app.use(cookieParser());
  app.use(express.json({ limit: "1mb" }));

  app.get("/health", (_req, res) => {
    res.json({ ok: true });
  });

  app.use("/auth", authRouter);
  app.use("/me", meRouter);
  app.use("/devices", devicesRouter);
  app.use("/recovery-codes", recoveryRouter);
  app.use("/audit-events", auditRouter);
  app.use("/debug", debugRouter);

  app.use(errorHandler);

  setInterval(() => {
    void services.nonces.cleanupExpired().catch((error) => {
      logger.error("Failed to cleanup expired nonces", { error: String(error) });
    });
  }, 60_000).unref();

  return app;
}

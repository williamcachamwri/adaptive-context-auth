import { Router } from "express";
import { requireSession } from "../middleware/auth";
import { services } from "../services";

export const meRouter = Router();

meRouter.get("/", requireSession, async (req, res) => {
  res.json({
    user: req.authUser,
    session: req.authSession
  });
});

meRouter.get("/security-summary", requireSession, async (req, res) => {
  const latest = await services.prisma.authEvent.findFirst({
    where: {
      userId: req.authUser?.id,
      eventType: "LOGIN_SUCCESS"
    },
    orderBy: { createdAt: "desc" }
  });

  const recommendations = [
    "This is an architecture demo and not a complete production security system.",
    "Use hardware-backed WebAuthn passkeys in production.",
    "Regenerate recovery codes after every recovery usage."
  ];

  res.json({
    user: req.authUser,
    current_device_id: req.authSession?.deviceId,
    latest_login_risk_score: latest?.riskScore ?? null,
    recommendations
  });
});

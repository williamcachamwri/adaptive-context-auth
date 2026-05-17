import { Router } from "express";
import { requireSession } from "../middleware/auth";
import { requireSessionProof } from "../middleware/sessionProof";
import { services } from "../services";
import { getRequestIp, getUserAgent } from "../utils/http";

export const recoveryRouter = Router();

recoveryRouter.post("/regenerate", requireSession, requireSessionProof, async (req, res, next) => {
  try {
    const userId = req.authUser!.id;
    const codes = await services.recovery.replaceCodesForUser(userId);
    await services.audit.log({
      userId,
      deviceId: req.authSession?.deviceId,
      eventType: "SENSITIVE_ACTION_SUCCESS",
      result: "SUCCESS",
      ip: getRequestIp(req),
      userAgent: getUserAgent(req),
      metadata: { action: "RECOVERY_CODES_REGENERATE" }
    });
    res.json({ recovery_codes: codes, warning: "Shown once only. Save now." });
  } catch (error) {
    next(error);
  }
});

import { Router } from "express";
import { requireSession } from "../middleware/auth";
import { auditQuerySchema } from "../schemas/auditSchema";
import { services } from "../services";

export const auditRouter = Router();

auditRouter.get("/", requireSession, async (req, res, next) => {
  try {
    const query = auditQuerySchema.parse(req.query);
    const events = await services.prisma.authEvent.findMany({
      where: {
        userId: req.authUser!.id,
        ...(query.event_type ? { eventType: query.event_type } : {})
      },
      orderBy: { createdAt: "desc" },
      take: query.limit
    });
    res.json({ events });
  } catch (error) {
    next(error);
  }
});

import { z } from "zod";

export const auditQuerySchema = z.object({
  event_type: z.string().optional(),
  limit: z.coerce.number().int().min(1).max(200).default(50)
});

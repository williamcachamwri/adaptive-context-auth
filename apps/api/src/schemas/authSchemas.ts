import { z } from "zod";

const clientContextSchema = z.object({
  user_agent: z.string().min(1),
  platform: z.string().min(1),
  timezone: z.string().min(1),
  screen: z.string().optional()
});

export const registerSchema = z.object({
  email: z.string().email(),
  display_name: z.string().min(2).max(80),
  device_id: z.string().min(6).max(200),
  device_name: z.string().min(2).max(120),
  public_key: z.record(z.any()),
  public_key_alg: z.string().min(2).max(40),
  origin: z.string().url(),
  client_context: clientContextSchema
});

export const loginStartSchema = z.object({
  email: z.string().email(),
  origin: z.string().url(),
  client_context: clientContextSchema.optional()
});

export const loginFinishSchema = z.object({
  pending_login_id: z.string().min(1),
  device_id: z.string().min(1),
  assertion_payload: z.object({
    type: z.literal("LOGIN_ASSERTION"),
    version: z.literal(1),
    pending_login_id: z.string(),
    challenge: z.string(),
    email: z.string().email(),
    device_id: z.string(),
    origin: z.string().url(),
    timestamp: z.number(),
    client_context: clientContextSchema
  }),
  signature: z.string().min(20)
});

export const stepUpRecoverySchema = z.object({
  pending_login_id: z.string().min(1),
  recovery_code: z.string().min(4).max(64)
});

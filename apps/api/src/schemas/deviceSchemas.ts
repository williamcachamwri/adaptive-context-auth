import { z } from "zod";

export const patchDeviceSchema = z.object({
  name: z.string().min(2).max(120)
});

export const registerDeviceSchema = z.object({
  device_id: z.string().min(6),
  device_name: z.string().min(2).max(120),
  public_key: z.record(z.any()),
  public_key_alg: z.string().min(2).max(40)
});

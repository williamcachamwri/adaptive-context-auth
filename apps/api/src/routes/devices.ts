import { Router } from "express";
import { requireSession } from "../middleware/auth";
import { requireSessionProof } from "../middleware/sessionProof";
import { patchDeviceSchema, registerDeviceSchema } from "../schemas/deviceSchemas";
import { services } from "../services";
import { getRequestIp, getUserAgent } from "../utils/http";

export const devicesRouter = Router();

devicesRouter.use(requireSession);

devicesRouter.get("/", async (req, res, next) => {
  try {
    const rows = await services.devices.listByUser(req.authUser!.id);
    res.json({ devices: rows });
  } catch (error) {
    next(error);
  }
});

devicesRouter.post("/register", requireSessionProof, async (req, res, next) => {
  try {
    const input = registerDeviceSchema.parse(req.body);
    const created = await services.devices.registerDevice({
      userId: req.authUser!.id,
      deviceId: input.device_id,
      name: input.device_name,
      publicKey: input.public_key,
      publicKeyAlg: input.public_key_alg,
      trusted: false,
      ip: getRequestIp(req),
      userAgent: getUserAgent(req)
    });

    await services.audit.log({
      userId: req.authUser!.id,
      deviceId: created.id,
      eventType: "DEVICE_REGISTERED",
      result: "SUCCESS",
      ip: getRequestIp(req),
      userAgent: getUserAgent(req),
      metadata: { addedBySession: req.authSession?.id }
    });

    res.status(201).json({ device: created });
  } catch (error) {
    next(error);
  }
});

devicesRouter.patch("/:deviceId", requireSessionProof, async (req, res, next) => {
  try {
    const deviceId = req.params.deviceId;
    if (!deviceId) {
      return res.status(400).json({ error: "DEVICE_ID_REQUIRED" });
    }
    const input = patchDeviceSchema.parse(req.body);
    const updated = await services.devices.updateName(req.authUser!.id, deviceId, input.name);
    res.json({ device: updated });
  } catch (error) {
    next(error);
  }
});

devicesRouter.post("/:deviceId/revoke", requireSessionProof, async (req, res, next) => {
  try {
    const deviceId = req.params.deviceId;
    if (!deviceId) {
      return res.status(400).json({ error: "DEVICE_ID_REQUIRED" });
    }
    const updated = await services.devices.revoke(req.authUser!.id, deviceId);
    await services.audit.log({
      userId: req.authUser!.id,
      deviceId: updated.id,
      eventType: "DEVICE_REVOKED",
      result: "SUCCESS",
      ip: getRequestIp(req),
      userAgent: getUserAgent(req)
    });
    res.json({ device: updated });
  } catch (error) {
    next(error);
  }
});

devicesRouter.post("/:deviceId/trust", requireSessionProof, async (req, res, next) => {
  try {
    const deviceId = req.params.deviceId;
    if (!deviceId) {
      return res.status(400).json({ error: "DEVICE_ID_REQUIRED" });
    }
    const updated = await services.devices.trust(req.authUser!.id, deviceId, true);
    await services.audit.log({
      userId: req.authUser!.id,
      deviceId: updated.id,
      eventType: "DEVICE_TRUSTED",
      result: "SUCCESS",
      ip: getRequestIp(req),
      userAgent: getUserAgent(req)
    });
    res.json({ device: updated });
  } catch (error) {
    next(error);
  }
});

devicesRouter.post("/:deviceId/untrust", requireSessionProof, async (req, res, next) => {
  try {
    const deviceId = req.params.deviceId;
    if (!deviceId) {
      return res.status(400).json({ error: "DEVICE_ID_REQUIRED" });
    }
    const updated = await services.devices.trust(req.authUser!.id, deviceId, false);
    await services.audit.log({
      userId: req.authUser!.id,
      deviceId: updated.id,
      eventType: "DEVICE_UNTRUSTED",
      result: "SUCCESS",
      ip: getRequestIp(req),
      userAgent: getUserAgent(req)
    });
    res.json({ device: updated });
  } catch (error) {
    next(error);
  }
});

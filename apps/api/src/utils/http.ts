import type { Request } from "express";

export function getRequestIp(req: Request): string {
  const fwd = req.headers["x-forwarded-for"];
  if (typeof fwd === "string" && fwd.length > 0) {
    return fwd.split(",")[0]?.trim() ?? "unknown";
  }
  return req.ip || req.socket.remoteAddress || "unknown";
}

export function getUserAgent(req: Request): string {
  const value = req.headers["user-agent"];
  if (Array.isArray(value)) {
    return value[0] ?? "unknown";
  }
  return value ?? "unknown";
}

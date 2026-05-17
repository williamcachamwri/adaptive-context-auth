import type { NextFunction, Request, Response } from "express";
import { services } from "../services";

export async function requireSession(req: Request, _res: Response, next: NextFunction): Promise<void> {
  try {
    const { session, user } = await services.sessions.requireSession(req);
    req.authSession = session;
    req.authUser = user;
    next();
  } catch (error) {
    next(error);
  }
}

import type { NextFunction, Request, Response } from "express";
import { ZodError } from "zod";
import { AppError } from "../utils/errors";

export function errorHandler(error: unknown, _req: Request, res: Response, _next: NextFunction): void {
  if (error instanceof ZodError) {
    res.status(400).json({ error: "INVALID_INPUT", issues: error.issues });
    return;
  }
  if (error instanceof AppError) {
    res.status(error.statusCode).json({ error: error.code, message: error.message, details: error.details });
    return;
  }

  console.error(error);
  res.status(500).json({ error: "INTERNAL_ERROR", message: "Unexpected server error." });
}

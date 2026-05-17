import path from "node:path";
import { fileURLToPath } from "node:url";
import { PrismaClient } from "@prisma/client";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const apiRoot = path.resolve(__dirname, "..");

const rawDbUrl = process.env.DATABASE_URL;
if (rawDbUrl?.startsWith("file:./") || rawDbUrl?.startsWith("file:../")) {
  const relative = rawDbUrl.slice("file:".length);
  const absolute = path.resolve(apiRoot, relative);
  process.env.DATABASE_URL = `file:${absolute}`;
}

export const prisma = new PrismaClient();

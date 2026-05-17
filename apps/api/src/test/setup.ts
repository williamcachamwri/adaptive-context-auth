import { execFileSync, execSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

process.env.NODE_ENV = "test";
process.env.API_PORT = "4001";
process.env.WEB_ORIGIN = "http://localhost:5173";
process.env.API_ORIGIN = "http://localhost:4000";
process.env.ALLOWED_ORIGINS = "http://localhost:5173";
process.env.DATABASE_URL = "";
process.env.SESSION_TTL_HOURS = "12";
process.env.DEBUG_MODE = "true";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const apiRoot = path.resolve(__dirname, "../..");
const testDb = path.resolve(apiRoot, "prisma/test.db");
const schemaSql = path.resolve(apiRoot, "prisma/schema.sql");
process.env.DATABASE_URL = `file:${testDb}`;

execSync(`rm -f "${testDb}" "${testDb}-journal"`, { stdio: "ignore" });
const schemaSqlContent = fs.readFileSync(schemaSql, "utf8");
execFileSync("sqlite3", [testDb], { input: schemaSqlContent });

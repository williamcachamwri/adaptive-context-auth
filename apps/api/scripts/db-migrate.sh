#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
DB_PATH="$ROOT_DIR/prisma/dev.db"
SQL_PATH="$ROOT_DIR/prisma/schema.sql"

rm -f "$DB_PATH" "$DB_PATH-journal"
sqlite3 "$DB_PATH" < "$SQL_PATH"
prisma generate

echo "Database initialized at $DB_PATH"

import "./env.js"; // loads .env first
import { mkdirSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
export const dbPath = resolve(root, process.env.AMN_DB_FILE || "data/amn.db");
mkdirSync(dirname(dbPath), { recursive: true });

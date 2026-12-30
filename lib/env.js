/** Loads .env, if there is one. Import this before anything that reads settings. */
import dotenv from "dotenv";
import path from "path";
import { fileURLToPath } from "url";

export const projectRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
dotenv.config({ path: path.join(projectRoot, ".env"), quiet: true });

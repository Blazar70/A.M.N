import { defineConfig } from "prisma/config";
import { dbPath } from "./lib/databasePath.js";

export default defineConfig({
  schema: "./prisma/schema.prisma",
  datasource: { url: `file:${dbPath.replaceAll("\\", "/")}` },
});

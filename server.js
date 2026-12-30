/**
 * server.js — A.M.N (Advanced Monitoring for Networks) entry point
 *
 * Everything runs on this computer: the database is a local SQLite file, and
 * the server listens on 127.0.0.1, so no other device can open it. There are
 * no accounts; middleware/localOnly.js explains what protects the app instead.
 */

import { projectRoot as root } from "./lib/env.js"; // first: loads .env
import path from "path";
import express from "express";
import prisma from "./lib/prisma.js";
import { seedFirmwareBaselines } from "./lib/firmwareBaselines.js";
import { localHostOnly, sameOriginOnly } from "./middleware/localOnly.js";
import scanningRoutes from "./routes/scanning.js";
import devicesRoutes from "./routes/devices.js";
import networkRoutes from "./routes/networks.js";
import alertRoutes from "./routes/alerts.js";
import reportRoutes from "./routes/reports.js";

const app = express();
app.disable("x-powered-by");

// ── Access and security headers ─────────────────────────────────────────────
app.use(localHostOnly);

// 'self' everywhere means the pages cannot load from, or send to, another site.
app.use((_req, res, next) => {
  res.set({
    "Content-Security-Policy": [
      "default-src 'self'",
      "script-src 'self' 'unsafe-inline'", // the pages keep their scripts inline
      "style-src 'self' 'unsafe-inline'",
      "img-src 'self' data:",
      "object-src 'none'",
      "base-uri 'none'",
      "form-action 'self'",
      "frame-ancestors 'none'",
    ].join("; "),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
  });
  next();
});

// ── API ─────────────────────────────────────────────────────────────────────
await prisma.$connect();
await seedFirmwareBaselines();

app.use("/api", sameOriginOnly, express.json({ limit: "100kb" }));
app.use("/api/scanning", scanningRoutes);
app.use(devicesRoutes);
app.use(networkRoutes);
app.use(alertRoutes);
app.use(reportRoutes);
app.use("/api", (_req, res) => res.status(404).json({ error: "Not found" }));

// ── Pages ───────────────────────────────────────────────────────────────────
app.get("/", (_req, res) => res.redirect("/dashboard"));
app.get("/devices", (_req, res) => res.redirect("/network"));
app.use(express.static(path.join(root, "public"), { extensions: ["html"], index: false }));

// ── Errors ──────────────────────────────────────────────────────────────────
app.use((err, _req, res, _next) => {
  const status = err.status >= 400 && err.status < 500 ? err.status : 500;
  if (status === 500) console.error("Unhandled error:", err);
  res.status(status).json({ error: status === 500 ? "Server error" : "Bad request" });
});

export { app };

// Tests import the app without opening a port.
if (!process.env.JEST_WORKER_ID) {
  const port = Number(process.env.PORT) || 3000;
  app
    .listen(port, "127.0.0.1", () => console.log(`A.M.N is running on http://localhost:${port}`))
    .on("error", (err) => {
      console.error(err.code === "EADDRINUSE" ? `Port ${port} is already in use. Set PORT to another number.` : err);
      process.exit(1);
    });
}

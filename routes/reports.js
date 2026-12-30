/**
 * routes/reports.js — Reports API
 *
 * Endpoints:
 *   GET  /api/reports           — Return all reports, newest first
 *   POST /api/reports/generate  — Generate a new report from current DB state
 *                                 (counts devices and aggregates vuln findings)
 */

import express from "express";
import Report from "../models/Report.js";
import prisma from "../lib/prisma.js";

const router = express.Router();

/**
 * GET /api/reports
 * Returns all report records sorted by generatedAt descending.
 */
router.get("/api/reports", async (req, res) => {
  try {
    const reports = await Report.find().sort({ generatedAt: -1 });
    res.json(reports);
  } catch (err) {
    console.error("Reports fetch error:", err);
    res.status(500).json({ error: "Failed to fetch reports" });
  }
});

/**
 * POST /api/reports/generate
 * Reads current device and vulnerability data from the database and creates
 * a new report record summarising the security posture.
 *
 * The findings breakdown counts findings by severity across all devices.
 */
router.post("/api/reports/generate", async (req, res) => {
  try {
    const start = Date.now();

    // Fetch all devices to aggregate vulnerability findings
    const devices = await prisma.device.findMany();
    const devicesScanned = devices.length;

    // Flatten all vulnerability findings across all devices
    const allFindings = [];
    for (const device of devices) {
      const findings = device.vulnerabilityDetection?.findings || [];
      allFindings.push(...findings);
    }

    // Count findings by severity
    const counts = { Critical: 0, High: 0, Medium: 0, Low: 0 };
    for (const f of allFindings) {
      const sev = normalizeSeverity(f.severity || f.risk || "");
      if (counts[sev] !== undefined) counts[sev]++;
    }

    const totalFindings = allFindings.length;
    const findings = Object.entries(counts)
      .filter(([, count]) => count > 0)
      .map(([severity, count]) => ({ severity, count }));

    const durationMs = Date.now() - start;
    const duration = durationMs < 1000
      ? `${durationMs}ms`
      : `${Math.floor(durationMs / 1000)}s`;

    const report = await Report.create({
      title:         "On-Demand Security Report",
      type:          "Inventory Summary",
      status:        "Completed",
      devicesScanned,
      duration,
      totalFindings,
      findings,
    });

    res.status(201).json(report);
  } catch (err) {
    console.error("Report generation error:", err);
    res.status(500).json({ error: "Failed to generate report" });
  }
});

/** Normalize raw severity strings to Critical/High/Medium/Low. */
function normalizeSeverity(raw) {
  const s = (raw || "").toLowerCase();
  if (s === "critical" || s === "very high") return "Critical";
  if (s === "high") return "High";
  if (s === "low" || s === "info") return "Low";
  return "Medium";
}

export default router;

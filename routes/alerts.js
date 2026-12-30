/**
 * routes/alerts.js — Alerts API
 *
 * Endpoints:
 *   GET  /api/alerts        — Return all alerts, newest first
 *   PATCH /api/alerts/:id   — Update the status of a single alert
 *                             (Acknowledged | Dismissed)
 */

import express from "express";
import Alert from "../models/Alert.js";

const router = express.Router();

/**
 * GET /api/alerts
 * Returns all alert records sorted by timestamp descending.
 */
router.get("/api/alerts", async (req, res) => {
  try {
    const alerts = await Alert.find().sort({ timestamp: -1 });
    res.json(alerts);
  } catch (err) {
    console.error("Alerts fetch error:", err);
    res.status(500).json({ error: "Failed to fetch alerts" });
  }
});

/**
 * PATCH /api/alerts/:id
 * Updates the status field of a single alert.
 * Body: { status: "Acknowledged" | "Dismissed" }
 */
router.patch("/api/alerts/:id", async (req, res) => {
  try {
    const { status } = req.body;
    const allowed = ["New", "Acknowledged", "Dismissed"];
    if (!allowed.includes(status)) {
      return res.status(400).json({ error: "Invalid status value" });
    }
    const updated = await Alert.findByIdAndUpdate(req.params.id, { status });
    res.json(updated);
  } catch (err) {
    console.error("Alert update error:", err);
    res.status(500).json({ error: "Failed to update alert" });
  }
});

export default router;

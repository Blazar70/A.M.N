/**
 * routes/devices.js — Device Management API
 *
 * Provides an endpoint to retrieve all IoT devices that have been
 * discovered and stored in SQLite during network scans.
 *
 * Endpoint:
 *   GET /api/devices — Returns all devices, sorted by most recently updated
 *
 * This data is consumed by:
 * - network.html: The Network & Devices page
 * - vulnerabilities.html: Extracts vulnerability findings from device records
 */

import express from "express";
import Device from "../models/Device.js";
import prisma from "../lib/prisma.js";

const router = express.Router();

/**
 * GET /api/devices
 * Fetches all device records from SQLite, sorted by most recently
 * updated/created first. Returns a JSON array of device objects.
 */
router.get("/api/devices", async (req, res) => {
  try {
    const devices = await Device.find().sort({ updatedAt: -1, createdAt: -1 });
    res.json(devices);
  } catch (error) {
    console.error("Error fetching devices:", error);
    res.status(500).json({ error: "Failed to fetch devices." });
  }
});

/**
 * PATCH /api/devices/:id
 * Rename a device (update its label).
 */
router.patch("/api/devices/:id", async (req, res) => {
  const { label } = req.body;
  if (!label || typeof label !== "string" || !label.trim()) {
    return res.status(400).json({ error: "A non-empty label is required." });
  }
  try {
    const device = await prisma.$transaction(tx => tx.device.update({
      where: { id: req.params.id },
      data:  { label: label.trim(), labelEdited: true },
    }));
    res.json(device);
  } catch (err) {
    console.error("Device update error:", err);
    res.status(500).json({ error: "Failed to update device." });
  }
});

/**
 * PATCH /api/devices/:id/findings/:findingId
 * Update the status of a single finding within a device's
 * vulnerabilityDetection.findings JSON array.
 * Body: { status: "Open" | "Resolved" | "Ignored" }
 */
router.patch("/api/devices/:id/findings/:findingId", async (req, res) => {
  const { status } = req.body;
  const allowed = ["Open", "Resolved", "Ignored"];
  if (!allowed.includes(status)) {
    return res.status(400).json({ error: "Invalid status value" });
  }
  try {
    const error = await Device.setFindingStatus(req.params.id, req.params.findingId, status);
    if (error) return res.status(404).json({ error });
    res.json({ ok: true, status });
  } catch (err) {
    console.error("Finding update error:", err);
    res.status(500).json({ error: "Failed to update finding" });
  }
});

/**
 * DELETE /api/devices/:id
 * Remove a device record.
 */
router.delete("/api/devices/:id", async (req, res) => {
  try {
    await prisma.device.delete({ where: { id: req.params.id } });
    res.json({ ok: true });
  } catch (err) {
    console.error("Device delete error:", err);
    res.status(500).json({ error: "Failed to delete device." });
  }
});

export default router;

/**
 * routes/networks.js — Network Management API
 *
 * Provides an endpoint to retrieve all registered networks from SQLite.
 *
 * Endpoint:
 *   GET /api/networks — Returns all networks, sorted by newest first
 *
 * This data is consumed by:
 * - network.html: The Network Management page (displays network cards)
 */

import express from "express";
import Network from "../models/Network.js";

const router = express.Router();

/**
 * GET /api/networks
 * Fetches all network records from SQLite, sorted by creation date
 * (newest first).
 */
router.get("/api/networks", async (req, res) => {
  try {
    const networks = await Network.find().sort({ createdAt: -1 });
    res.json(networks);
  } catch (err) {
    console.error("Network fetch error:", err);
    res.status(500).json({ error: "Failed to fetch networks" });
  }
});

export default router;

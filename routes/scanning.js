/** Start one lab or LAN scan at a time. */
import express from "express";
import { scanLab } from "../lib/scan/lab.js";
import { scanLan } from "../lib/scan/lan.js";

const router = express.Router();

let scanning = false;
router.post("/start", async (req, res) => {
  const mode = req.body?.mode;
  if (mode !== "sim" && mode !== "real") {
    return res.status(400).json({ error: "Mode must be sim or real" });
  }
  if (scanning) return res.status(409).json({ error: "A scan is already running" });
  scanning = true;
  try {
    if (mode === "real") {
      const result = await scanLan(mode);
      if (result === null) {
        return res.status(400).json({
          error: "Could not detect LAN IPv4. Connect to Wi-Fi/Ethernet and try again."
        });
      }
      return res.json(result);
    }

    const result = await scanLab(mode);
    if (result === null) {
      return res.status(503).json({ error: "No lab devices responded. Start the local lab and try again." });
    }

    return res.json(result);
  } catch (err) {
    console.error("Scanner Error:", err);
    return res.status(500).json({ error: "Internal Scanner Error" });
  } finally {
    scanning = false;
  }
});

export default router;

/**
 * lib/firmwareBaselines.js — Firmware versions the simulated lab is checked against.
 */

import FirmwareBaseline from "../models/FirmwareBaseline.js";

const BASELINES = [
  {
    vendor: "Dahua (Simulated)",
    model: "IPC Camera (Simulated)",
    deviceType: "Camera",
    minSafeFirmware: "2.900.0",
    latestFirmware: "2.900.0",
    notes: "Lab data: the simulated camera runs 2.8.0, so it shows as outdated.",
  },
  {
    vendor: "Tuya (Simulated)",
    model: "Smart Plug (Simulated)",
    deviceType: "Smart Home Device",
    minSafeFirmware: "1.2.0",
    latestFirmware: "1.3.0",
    notes: "Lab data: the simulated plug runs 1.2.3, so it shows as up to date.",
  },
  {
    vendor: "TTLock (Simulated)",
    model: "Smart Lock (Simulated)",
    deviceType: "Smart Lock",
    minSafeFirmware: "3.3.0",
    latestFirmware: "3.3.0",
    notes: "Lab data: the simulated lock runs 3.2.1, so it shows as outdated.",
  },
];

export async function seedFirmwareBaselines() {
  for (const b of BASELINES) {
    await FirmwareBaseline.findOneAndUpdate({ vendor: b.vendor, model: b.model }, b, { upsert: true });
  }
}

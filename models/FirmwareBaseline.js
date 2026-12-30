import { db, newRecord, nextUpdate, readRow, transaction } from "../lib/db.js";

function lookup(vendor, model) {
  return readRow(db.prepare("SELECT * FROM firmware_baselines WHERE vendor = ? AND model = ?")
    .get(vendor, model));
}

function upsert(data) {
  return transaction(() => {
    const previous = lookup(data.vendor, data.model);
    const { vendor, model, deviceType = "Unknown", minSafeFirmware, latestFirmware = null,
      notes = "" } = { ...previous, ...data };
    if (previous) {
      return readRow(db.prepare(`UPDATE firmware_baselines SET deviceType = ?, minSafeFirmware = ?,
        latestFirmware = ?, notes = ?, updatedAt = ${nextUpdate} WHERE id = ? RETURNING *`)
        .get(deviceType, minSafeFirmware, latestFirmware, notes, previous.id));
    }
    const { id, now } = newRecord();
    return readRow(db.prepare(`INSERT INTO firmware_baselines
      (id, vendor, model, deviceType, minSafeFirmware, latestFirmware, notes, createdAt, updatedAt)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING *`)
      .get(id, vendor, model, deviceType, minSafeFirmware, latestFirmware, notes, now, now));
  });
}

export default { lookup, upsert };

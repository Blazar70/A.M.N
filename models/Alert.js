import { db, newRecord, nextUpdate, readRow, requireRow } from "../lib/db.js";

// The scanner handles failures for each alert independently with .catch().
async function create({ title, message, severity = "Info", type = "System",
  status = "New", device = "System", ip = "—", timestamp }) {
  const { id, now } = newRecord();
  return readRow(db.prepare(`INSERT INTO alerts
    (id, title, message, severity, type, status, device, ip, timestamp, createdAt, updatedAt)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING *`)
    .get(id, title, message, severity, type, status, device, ip,
      timestamp === undefined ? now : new Date(timestamp).toISOString(), now, now));
}

async function existsWithTitleAndIp(title, ip) {
  return Boolean(db.prepare("SELECT 1 FROM alerts WHERE title = ? AND ip = ?").get(title, ip));
}

function list() {
  return db.prepare("SELECT * FROM alerts ORDER BY julianday(timestamp) DESC").all().map(row => readRow(row));
}

function setStatus(id, status) {
  const row = db.prepare(`UPDATE alerts SET status = ?, updatedAt = ${nextUpdate}
    WHERE id = ? RETURNING *`).get(status, id);
  return readRow(requireRow(row));
}

export default { create, existsWithTitleAndIp, list, setStatus };

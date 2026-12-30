import { db, newRecord, readRow, transaction } from "../lib/db.js";

function reportRow(row) {
  return readRow(row, ["findings"]);
}

function create({ title, type = "Full Scan", status = "Completed", generatedAt,
  devicesScanned = 0, duration = "—", totalFindings = 0, findings = [] }) {
  return transaction(() => {
    const { id, now } = newRecord();
    const { number } = db.prepare("SELECT coalesce(max(reportNumber), 0) + 1 AS number FROM reports").get();
    return reportRow(db.prepare(`INSERT INTO reports
      (id, reportNumber, title, type, status, generatedAt, devicesScanned, duration,
       totalFindings, findings, createdAt, updatedAt)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING *`)
      .get(id, number, title, type, status, generatedAt === undefined ? now : new Date(generatedAt).toISOString(),
        devicesScanned, duration, totalFindings, JSON.stringify(findings), now, now));
  });
}

function list() {
  return db.prepare("SELECT * FROM reports ORDER BY julianday(generatedAt) DESC").all().map(reportRow);
}

export default { create, list };

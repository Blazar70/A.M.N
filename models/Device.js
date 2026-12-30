import { db, newRecord, nextUpdate, readRow, requireRow, transaction } from "../lib/db.js";

const JSON_FIELDS = [
  "deviceFingerprint", "softwareHealth", "authEvidence", "riskScoring",
  "vulnerabilityDetection", "assetDiscovery", "firmwareIdentification",
  "deviceTypeIdentification", "deviceProfileMatching", "networkInfo",
];
const SCAN_FIELDS = ["mac", "label", "manufacturer", "lastSeen", "status", ...JSON_FIELDS];

function deviceRow(row) {
  return readRow(row, JSON_FIELDS);
}

function getById(id) {
  return deviceRow(db.prepare("SELECT * FROM devices WHERE id = ?").get(id));
}

function saveScan(record) {
  return transaction(() => {
    const previous = deviceRow(db.prepare("SELECT * FROM devices WHERE ip = ?").get(record.ip));
    const data = { ...record };
    const changedMac = previous?.mac && previous.mac !== "Unknown" &&
      data.mac && data.mac !== "Unknown" && previous.mac !== data.mac;

    data.labelEdited = Number(!changedMac && Boolean(previous?.labelEdited));
    if (data.labelEdited) data.label = previous.label;
    if (changedMac) {
      for (const field of JSON_FIELDS) data[field] ??= null;
    }

    // Keep new evidence. Only an explicit Ignore survives rediscovery.
    const oldFindings = previous?.vulnerabilityDetection?.findings;
    const ignored = new Set();
    if (!changedMac && Array.isArray(oldFindings)) {
      for (const f of oldFindings) if (f.status === "Ignored") ignored.add(f.id);
    }
    if (Array.isArray(data.vulnerabilityDetection?.findings)) {
      data.vulnerabilityDetection = {
        ...data.vulnerabilityDetection,
        findings: data.vulnerabilityDetection.findings.map(f => ({
          ...f, status: ignored.has(f.id) ? "Ignored" : "Open",
        })),
      };
    }

    if (data.lastSeen != null) data.lastSeen = new Date(data.lastSeen).toISOString();
    for (const field of JSON_FIELDS) {
      if (data[field] != null) data[field] = JSON.stringify(data[field]);
    }

    // Only these fixed column names can enter SQL. Omitted fields keep their values.
    const fields = ["labelEdited", ...SCAN_FIELDS.filter(field => data[field] !== undefined)];
    const values = fields.map(field => data[field]);
    if (previous) {
      const assignments = fields.map(field => field + " = ?").join(", ");
      return deviceRow(db.prepare(`UPDATE devices SET ${assignments}, updatedAt = ${nextUpdate}
        WHERE id = ? RETURNING *`).get(...values, previous.id));
    }
    const { id, now } = newRecord();
    return deviceRow(db.prepare(`INSERT INTO devices (id, ip, createdAt, updatedAt, ${fields.join(", ")})
      VALUES (?, ?, ?, ?, ${fields.map(() => "?").join(", ")}) RETURNING *`)
      .get(id, data.ip, now, now, ...values));
  });
}

function setFindingStatus(id, findingId, status) {
  return transaction(() => {
    const device = getById(id);
    if (!device) return "Device not found";

    const vulnerabilityDetection = device.vulnerabilityDetection;
    const findings = vulnerabilityDetection?.findings;
    const finding = Array.isArray(findings) && findings.find(f => f.id === findingId);
    if (!finding) return "Finding not found";

    finding.status = status;
    db.prepare(`UPDATE devices SET vulnerabilityDetection = ?, updatedAt = ${nextUpdate}
      WHERE id = ?`).run(JSON.stringify(vulnerabilityDetection), id);
  });
}

function rename(id, label) {
  const row = db.prepare(`UPDATE devices SET label = ?, labelEdited = 1, updatedAt = ${nextUpdate}
    WHERE id = ? RETURNING *`).get(label, id);
  return deviceRow(requireRow(row));
}

function remove(id) {
  requireRow(db.prepare("DELETE FROM devices WHERE id = ? RETURNING id").get(id));
}

function list() {
  return db.prepare(`SELECT * FROM devices ORDER BY julianday(updatedAt) DESC,
    julianday(createdAt) DESC`).all().map(deviceRow);
}

export default { saveScan, setFindingStatus, getById, rename, remove, list };

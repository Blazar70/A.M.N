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

function saveDevice(data, previous) {
  data.labelEdited = Number(previous?.labelEdited ?? false);
  if (data.labelEdited) data.label = previous.label;
  if (previous && data.mac === "Unknown") data.mac = previous.mac;

  // Keep new evidence. Only an explicit Ignore survives rediscovery.
  const oldFindings = previous?.vulnerabilityDetection?.findings;
  const ignored = new Set();
  if (Array.isArray(oldFindings)) {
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
    return deviceRow(db.prepare(`UPDATE devices SET ip = ?, ${assignments}, updatedAt = ${nextUpdate}
      WHERE id = ? RETURNING *`).get(data.ip, ...values, previous.id));
  }
  const { id, now } = newRecord();
  return deviceRow(db.prepare(`INSERT INTO devices (id, ip, createdAt, updatedAt, ${fields.join(", ")})
    VALUES (?, ?, ?, ?, ${fields.map(() => "?").join(", ")}) RETURNING *`)
    .get(id, data.ip, now, now, ...values));
}

function change(type, device) {
  return { type, deviceId: device.id, label: device.label || device.ip, ip: device.ip };
}

function portChanges(before, device) {
  const after = device.assetDiscovery;
  if (![before?.checkedPorts, before?.openPorts, after?.checkedPorts, after?.openPorts].every(Array.isArray)) {
    return [];
  }
  const changes = [];
  for (const port of new Set(after.checkedPorts)) {
    if (!before.checkedPorts.includes(port)) continue;
    const open = after.openPorts.includes(port);
    if (open !== before.openPorts.includes(port)) {
      changes.push({ ...change(open ? "port-open" : "port-closed", device), port });
    }
  }
  return changes;
}

function saveScan(records, partial = false) {
  if (!records.length) return { devices: [], changes: [], firstScan: false, partial };
  return transaction(() => {
    const scope = records[0].ip.slice(0, records[0].ip.lastIndexOf(".") + 1);
    const remaining = new Set(db.prepare(`SELECT * FROM devices WHERE ip LIKE ?
      ORDER BY status = 'Online' DESC, julianday(lastSeen) DESC`).all(scope + "%").map(deviceRow));
    const firstScan = remaining.size === 0;
    const scanned = records.map(record => ({ mac: "Unknown", status: "Online", ...record }));
    const matches = new Map();

    // Reserve all exact matches before an ambiguous IP or a move can take one.
    function matchPass(matchesRow) {
      for (const record of scanned) {
        if (matches.has(record)) continue;
        for (const row of remaining) {
          if (!matchesRow(record, row)) continue;
          matches.set(record, row);
          remaining.delete(row);
          break;
        }
      }
    }
    matchPass((d, row) => d.ip === row.ip && d.mac !== "Unknown" && d.mac === row.mac);
    matchPass((d, row) => d.ip === row.ip && (d.mac === "Unknown" || row.mac === "Unknown"));
    matchPass((d, row) => d.mac !== "Unknown" && d.mac === row.mac && d.ip !== row.ip);

    const changes = [];
    const devices = scanned.map(record => {
      const previous = matches.get(record);
      const device = saveDevice(record, previous);
      if (!previous) {
        if (!firstScan && !partial) changes.push(change("new", device));
      } else {
        if (previous.status === "Offline") changes.push(change("back", device));
        if (previous.ip !== device.ip) changes.push({ ...change("moved", device), previousIp: previous.ip });
        changes.push(...portChanges(previous.assetDiscovery, device));
      }
      return device;
    });
    if (!partial) {
      for (const row of remaining) {
        if (row.status !== "Online") continue;
        db.prepare("UPDATE devices SET status = 'Offline' WHERE id = ?").run(row.id);
        changes.push(change("missing", row));
      }
    }
    return { devices, changes, firstScan, partial };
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

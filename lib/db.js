import { randomUUID } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { dbPath } from "./databasePath.js";

export const db = new DatabaseSync(dbPath);
db.exec("PRAGMA busy_timeout = 5000");

const deviceColumns = `(
    id TEXT NOT NULL PRIMARY KEY,
    ip TEXT NOT NULL,
    mac TEXT NOT NULL DEFAULT 'Unknown',
    label TEXT,
    labelEdited BOOLEAN NOT NULL DEFAULT false,
    manufacturer TEXT NOT NULL DEFAULT 'Generic Device',
    lastSeen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    status TEXT NOT NULL DEFAULT 'Online',
    deviceFingerprint JSONB,
    softwareHealth JSONB,
    authEvidence JSONB,
    riskScoring JSONB,
    vulnerabilityDetection JSONB,
    assetDiscovery JSONB,
    firmwareIdentification JSONB,
    deviceTypeIdentification JSONB,
    deviceProfileMatching JSONB,
    networkInfo JSONB,
    createdAt DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updatedAt DATETIME NOT NULL
  )`;

transaction(() => {
  // Check under the write lock so a second process sees the completed rebuild.
  db.exec(`CREATE TABLE IF NOT EXISTS devices ${deviceColumns}`);
  const uniqueIp = db.prepare(`SELECT 1 FROM pragma_index_list('devices') AS i
    JOIN pragma_index_info(i.name) AS c WHERE i."unique" AND c.name = 'ip'`).get();
  if (uniqueIp) {
    // Copy by name even if the old file stores its columns in a different order.
    const columns = db.prepare("PRAGMA table_info(devices)").all()
      .map(column => `"${column.name.replaceAll('"', '""')}"`).join(", ");
    db.exec(`
      CREATE TABLE devices_new ${deviceColumns};
      INSERT INTO devices_new (${columns}) SELECT * FROM devices;
      DROP TABLE devices;
      ALTER TABLE devices_new RENAME TO devices;
    `);
  }
});

db.exec(`
  CREATE TABLE IF NOT EXISTS firmware_baselines (
    id TEXT NOT NULL PRIMARY KEY,
    vendor TEXT NOT NULL,
    model TEXT NOT NULL,
    deviceType TEXT NOT NULL DEFAULT 'Unknown',
    minSafeFirmware TEXT NOT NULL,
    latestFirmware TEXT,
    notes TEXT NOT NULL DEFAULT '',
    createdAt DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updatedAt DATETIME NOT NULL,
    UNIQUE(vendor, model)
  );

  CREATE TABLE IF NOT EXISTS alerts (
    id TEXT NOT NULL PRIMARY KEY,
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'Info',
    type TEXT NOT NULL DEFAULT 'System',
    status TEXT NOT NULL DEFAULT 'New',
    device TEXT NOT NULL DEFAULT 'System',
    ip TEXT NOT NULL DEFAULT '—',
    timestamp DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    createdAt DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updatedAt DATETIME NOT NULL
  );

  CREATE TABLE IF NOT EXISTS reports (
    id TEXT NOT NULL PRIMARY KEY,
    reportNumber INTEGER NOT NULL UNIQUE,
    title TEXT NOT NULL,
    type TEXT NOT NULL DEFAULT 'Full Scan',
    status TEXT NOT NULL DEFAULT 'Completed',
    generatedAt DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    devicesScanned INTEGER NOT NULL DEFAULT 0,
    duration TEXT NOT NULL DEFAULT '—',
    totalFindings INTEGER NOT NULL DEFAULT 0,
    findings JSONB NOT NULL DEFAULT '[]',
    createdAt DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updatedAt DATETIME NOT NULL
  );
`);

export function newRecord() {
  return { id: randomUUID(), now: new Date().toISOString() };
}

// Advance even when two writes happen within the same millisecond.
export const nextUpdate = `max(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'),
  coalesce(strftime('%Y-%m-%dT%H:%M:%fZ', updatedAt, '+0.001 seconds'), ''))`;

export function readRow(row, jsonFields = []) {
  if (!row) return null;
  for (const field of jsonFields) {
    if (row[field] != null) row[field] = JSON.parse(row[field]);
  }
  if ("labelEdited" in row) row.labelEdited = Boolean(row.labelEdited);
  for (const field of ["createdAt", "updatedAt", "lastSeen", "timestamp", "generatedAt"]) {
    const value = row[field];
    if (value != null) {
      // SQLite's CURRENT_TIMESTAMP is UTC without a zone suffix.
      row[field] = new Date(value[10] === " " ? value + "Z" : value).toISOString();
    }
  }
  return row;
}

export function requireRow(row) {
  if (!row) throw new Error("Record not found");
  return row;
}

// The callback must finish synchronously while this connection holds the write lock.
export function transaction(work) {
  db.exec("BEGIN IMMEDIATE");
  try {
    const result = work();
    db.exec("COMMIT");
    return result;
  } catch (error) {
    db.exec("ROLLBACK");
    throw error;
  }
}

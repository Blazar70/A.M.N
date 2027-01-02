import { spawn } from "node:child_process";
import { once } from "node:events";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";

function legacyDatabase(file) {
  const db = new DatabaseSync(file);
  db.exec(`
    CREATE TABLE devices (
      id TEXT NOT NULL PRIMARY KEY, ip TEXT NOT NULL UNIQUE,
      mac TEXT NOT NULL DEFAULT 'Unknown', label TEXT, labelEdited BOOLEAN NOT NULL DEFAULT false,
      manufacturer TEXT NOT NULL DEFAULT 'Generic Device', lastSeen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
      status TEXT NOT NULL DEFAULT 'Online', deviceFingerprint JSONB, softwareHealth JSONB,
      authEvidence JSONB, riskScoring JSONB, vulnerabilityDetection JSONB, assetDiscovery JSONB,
      firmwareIdentification JSONB, deviceTypeIdentification JSONB, deviceProfileMatching JSONB,
      networkInfo JSONB, createdAt DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, updatedAt DATETIME NOT NULL
    );
    INSERT INTO devices VALUES ('first','192.0.2.1','02:00:00:00:00:01','Edited name',1,'Maker',
      '2025-05-01','Offline','{"model":"A"}','{}',NULL,'{"points":2}',
      '{"findings":[{"id":"A","status":"Ignored"}]}','{"openPorts":[80]}',
      '{"version":1}','{"type":"Camera"}','{"profile":3}','{"port":80}','2025-04-01','2025-06-01');
    INSERT INTO devices (id, ip, updatedAt) VALUES ('second','192.0.2.2',CURRENT_TIMESTAMP);
  `);
  return db;
}

async function start(file) {
  const child = spawn(process.execPath, ["--input-type=module", "-e", "import './lib/db.js'"], {
    env: { ...process.env, AMN_DB_FILE: file }, stdio: "ignore",
  });
  const [code] = await once(child, "exit");
  return code;
}

const rows = db => db.prepare("SELECT * FROM devices ORDER BY id").all();
const version = db => db.prepare("PRAGMA schema_version").get();

test("concurrent starts convert the old table once, preserving all values and allowing shared IPs", async () => {
  const file = join(process.env.AMN_TEST_DIR, "old.db");
  const db = legacyDatabase(file);
  try {
    const before = rows(db);
    expect(await Promise.all([start(file), start(file)])).toEqual([0, 0]);
    expect(rows(db)).toEqual(before);
    db.exec("INSERT INTO devices (id, ip, updatedAt) VALUES ('third','192.0.2.1',CURRENT_TIMESTAMP)");
    const converted = rows(db);
    const schema = version(db);
    expect(await start(file)).toBe(0);
    expect(version(db)).toEqual(schema);
    expect(rows(db)).toEqual(converted);
  } finally {
    db.close();
  }
});

test("a rebuild error rolls back even the drop of the old table", async () => {
  const file = join(process.env.AMN_TEST_DIR, "rollback.db");
  const db = legacyDatabase(file);
  try {
    // This view becomes invalid between DROP and RENAME, so SQLite refuses the rename.
    db.exec("CREATE VIEW inventory AS SELECT ip FROM devices");
    const before = rows(db);
    const schema = version(db);
    expect(await start(file)).toBe(1);
    expect(version(db)).toEqual(schema);
    expect(rows(db)).toEqual(before);
    expect(() => db.exec("INSERT INTO devices (id, ip, updatedAt) VALUES ('third','192.0.2.1',CURRENT_TIMESTAMP)"))
      .toThrow(/UNIQUE/);
  } finally {
    db.close();
  }
});

import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const folder = mkdtempSync(join(tmpdir(), "amn-reports-"));
const previous = process.env.AMN_DB_FILE;
process.env.AMN_DB_FILE = join(folder, "test.db");
const { default: prisma, dbPath } = await import("../../lib/prisma.js");
const { default: Report } = await import("../../models/Report.js");

afterAll(async () => {
  await prisma.$disconnect();
  if (previous === undefined) delete process.env.AMN_DB_FILE;
  else process.env.AMN_DB_FILE = previous;
  rmSync(folder, { recursive: true, force: true });
});

test("report numbers use max + 1 even after gaps and concurrent requests", async () => {
  expect(dbPath).toBe(process.env.AMN_DB_FILE);
  // Keep this unit test independent of the Prisma CLI schema engine.
  await prisma.$executeRaw`CREATE TABLE reports (
    id TEXT PRIMARY KEY, reportNumber INTEGER NOT NULL UNIQUE, title TEXT NOT NULL,
    type TEXT DEFAULT 'Full Scan', status TEXT DEFAULT 'Completed',
    generatedAt DATETIME DEFAULT CURRENT_TIMESTAMP, devicesScanned INTEGER DEFAULT 0,
    duration TEXT DEFAULT '—', totalFindings INTEGER DEFAULT 0, findings JSONB DEFAULT '[]',
    createdAt DATETIME DEFAULT CURRENT_TIMESTAMP, updatedAt DATETIME NOT NULL
  )`;
  const first = await Report.create({ title: "First" });
  expect(first.reportNumber).toBe(1);
  expect(first.findings).toEqual([]);
  await Report.create({ title: "Second" });
  await prisma.report.delete({ where: { id: first.id } });
  const findings = [{ severity: "High", count: 2 }];
  const reports = await Promise.all(["Third", "Fourth", "Fifth"].map(title =>
    Report.create({ title, findings })
  ));
  expect(reports.map(r => r.reportNumber).sort()).toEqual([3, 4, 5]);
  expect(reports[0].findings).toEqual(findings);
});

import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const folder = mkdtempSync(join(tmpdir(), "amn-reports-"));
const previous = process.env.AMN_DB_FILE;
process.env.AMN_DB_FILE = join(folder, "test.db");
const { dbPath } = await import("../../lib/databasePath.js");
const { db } = await import("../../lib/db.js");
const { default: Report } = await import("../../models/Report.js");

afterAll(() => {
  db.close();
  if (previous === undefined) delete process.env.AMN_DB_FILE;
  else process.env.AMN_DB_FILE = previous;
  rmSync(folder, { recursive: true, force: true });
});

test("report numbers use max + 1 even after gaps and concurrent requests", async () => {
  expect(dbPath).toBe(process.env.AMN_DB_FILE);
  const first = await Report.create({ title: "First" });
  expect(first.reportNumber).toBe(1);
  expect(first.findings).toEqual([]);
  await Report.create({ title: "Second" });
  db.prepare("DELETE FROM reports WHERE id = ?").run(first.id);
  const findings = [{ severity: "High", count: 2 }];
  const reports = await Promise.all(["Third", "Fourth", "Fifth"].map(title =>
    Report.create({ title, findings })
  ));
  expect(reports.map(r => r.reportNumber).sort()).toEqual([3, 4, 5]);
  expect(reports[0].findings).toEqual(findings);
});

test("a report survives closing and reopening the database file", () => {
  const report = Report.create({ title: "Saved", findings: [{ severity: "Low", count: 1 }] });
  db.close();
  db.open();
  expect(Report.list()).toContainEqual(report);
});

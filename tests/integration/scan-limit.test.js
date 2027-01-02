import { jest } from "@jest/globals";
import { join } from "node:path";

process.env.AMN_DB_FILE = join(process.env.AMN_TEST_DIR, "scan-limit.db");
const { db } = await import("../../lib/db.js");
const { default: Device } = await import("../../models/Device.js");
const discovery = await import("../../lib/scan/discovery.js");
const probe = await import("../../lib/scan/probe.js");
const ips = Array.from({ length: 31 }, (_, i) => `192.168.1.${i + 1}`);
const replies = ips.map(ip => ({ ip, locations: [] }));
const scanPorts = jest.fn(async () => []);

jest.unstable_mockModule("../../lib/scan/discovery.js", () => ({
  ...discovery,
  getLanIPv4: () => "192.168.1.100",
  pingSweep: async () => [ips[0]],
  arpScan: async () => ({}),
  ssdpSearch: async () => replies,
}));
jest.unstable_mockModule("../../lib/scan/mdns.js", () => ({ mdnsSearch: async () => new Map() }));
jest.unstable_mockModule("../../lib/scan/probe.js", () => ({ ...probe, scanPorts }));
const { scanLan } = await import("../../lib/scan/lan.js");
afterAll(() => db.close());

test("count unique replies before the SSDP cap and save nothing if a worker fails", async () => {
  scanPorts.mockRejectedValueOnce(new Error("failed worker"));
  await expect(scanLan("real")).rejects.toThrow("failed worker");
  expect(Device.list()).toEqual([]);

  const capped = await scanLan("real");
  expect(capped).toMatchObject({ partial: true, firstScan: true, changes: [] });
  expect(capped.devices).toHaveLength(30);
  replies.pop();
  expect(await scanLan("real")).toMatchObject({ partial: false, firstScan: false, changes: [] });
});

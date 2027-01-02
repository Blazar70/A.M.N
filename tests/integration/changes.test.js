import { join } from "node:path";

process.env.AMN_DB_FILE = join(process.env.AMN_TEST_DIR, "changes.db");
const { db } = await import("../../lib/db.js");
const { default: Device } = await import("../../models/Device.js");
const { default: Alert } = await import("../../models/Alert.js");
const { default: Report } = await import("../../models/Report.js");
const { finishScan } = await import("../../lib/scan/results.js");

beforeEach(() => db.exec("DELETE FROM devices; DELETE FROM alerts; DELETE FROM reports"));
afterAll(() => db.close());

const camera = {
  ip: "192.168.1.1", mac: "02:00:00:00:00:01", label: "Camera",
  assetDiscovery: { checkedPorts: [80, 443, 22], openPorts: [80, 22] },
  vulnerabilityDetection: { findings: [{ id: "A" }] },
};
const plug = { ip: "192.168.1.2", mac: "02:00:00:00:00:02", label: "Plug" };
const moved = { ...camera, ip: "192.168.1.3" };
const unknown = { ip: camera.ip, mac: "Unknown" };
const changedPorts = { ...camera, assetDiscovery: { checkedPorts: [80, 443, 23], openPorts: [443, 23] } };

test("a first scan and an identical rescan are quiet, independently in each /24", () => {
  const lab = { ...camera, ip: "192.0.2.1" };
  const first = Device.saveScan([lab]);
  expect(first).toMatchObject({ firstScan: true, partial: false, changes: [] });
  const real = Device.saveScan([camera]);
  expect(real).toMatchObject({ firstScan: true, changes: [] });
  expect(Device.getById(first.devices[0].id)).toEqual(first.devices[0]);
  expect(Device.saveScan([lab])).toMatchObject({ firstScan: false, changes: [] });
  expect(Device.getById(real.devices[0].id)).toEqual(real.devices[0]);
  expect(Device.saveScan([{ ...camera, ip: "192.168.10.1" }]).firstScan).toBe(true);
  expect(Device.saveScan([camera]).changes).toEqual([]);
  expect(Device.list().every(d => d.status === "Online")).toBe(true);
});

test("swapping addresses keeps each ID, edited name and ignored finding with its MAC", () => {
  const { devices: [a, b] } = Device.saveScan([camera, plug]);
  Device.rename(a.id, "Front door");
  Device.setFindingStatus(a.id, "A", "Ignored");
  const { devices, changes } = Device.saveScan([{ ...camera, ip: plug.ip }, { ...plug, ip: camera.ip }]);
  expect(devices[0]).toMatchObject({
    id: a.id, label: "Front door", labelEdited: true,
    vulnerabilityDetection: { findings: [{ id: "A", status: "Ignored" }] },
  });
  expect(devices[1]).toMatchObject({ id: b.id, label: "Plug" });
  expect(changes).toEqual([
    { type: "moved", deviceId: a.id, label: "Front door", ip: plug.ip, previousIp: camera.ip },
    { type: "moved", deviceId: b.id, label: "Plug", ip: camera.ip, previousIp: plug.ip },
  ]);
});

test("one MAC can answer twice and the exact match takes priority over a move", () => {
  const [a] = Device.saveScan([camera]).devices;
  const { devices: [b, same], changes } = Device.saveScan([moved, camera]);
  expect(same.id).toBe(a.id);
  expect(b.id).not.toBe(a.id);
  expect(changes).toEqual([{ type: "new", deviceId: b.id, label: camera.label, ip: moved.ip }]);
  expect(Device.saveScan([camera, moved]).devices.map(d => d.id)).toEqual([a.id, b.id]);
});

test("same-IP unknowns match before moves, preserve known MACs and can learn them", () => {
  const [a] = Device.saveScan([unknown]).devices;
  expect(Device.saveScan([camera]).devices[0]).toMatchObject({ id: a.id, mac: camera.mac });
  const { devices, changes } = Device.saveScan([moved, unknown]);
  expect(devices[1]).toMatchObject({ id: a.id, mac: camera.mac });
  expect(changes.map(c => c.type)).toEqual(["new"]);
});

test("unknown MAC prefers an online row, then the most recently seen offline row", () => {
  const [a] = Device.saveScan([{ ...camera, lastSeen: "2026-02-01" }]).devices;
  const [b] = Device.saveScan([{ ...plug, ip: camera.ip, lastSeen: "2026-01-01" }]).devices;
  expect(Device.saveScan([unknown]).devices[0].id).toBe(b.id);
  Device.saveScan([{ ...plug, ip: moved.ip, mac: "Unknown" }]);
  expect(Device.saveScan([unknown]).devices[0].id).toBe(a.id);
});

test("a missed device goes offline once without any other edits, then comes back", () => {
  const [a] = Device.saveScan([camera, plug]).devices;
  const { changes, devices } = Device.saveScan([plug]);
  const identity = { deviceId: a.id, label: camera.label, ip: camera.ip };
  expect(changes).toEqual([{ type: "missing", ...identity }]);
  expect(devices).toHaveLength(1);
  expect(Device.getById(a.id)).toEqual({ ...a, status: "Offline" });
  expect(Device.saveScan([plug]).changes).toEqual([]);
  expect(Device.saveScan([camera, plug]).changes).toEqual([{ type: "back", ...identity }]);
  expect(Device.getById(a.id).status).toBe("Online");
});

test("a capped scan saves discoveries but only compares matched devices and common ports", () => {
  const [a, b] = Device.saveScan([camera, plug]).devices;
  const extra = { ip: moved.ip, mac: "Unknown" };
  const result = Device.saveScan([changedPorts, extra], true);
  expect(result.partial).toBe(true);
  const identity = { deviceId: a.id, label: a.label, ip: a.ip };
  expect(result.changes).toEqual([
    { type: "port-closed", port: 80, ...identity },
    { type: "port-open", port: 443, ...identity },
  ]);
  expect(Device.getById(b.id)).toEqual(b);
  expect(Device.list()).toHaveLength(3);
});

test.each([{ openPorts: [] }, { checkedPorts: [80] }, null])("no port changes with incomplete evidence %j", assetDiscovery => {
  Device.saveScan([camera]);
  expect(Device.saveScan([{ ...camera, assetDiscovery }]).changes).toEqual([]);
  expect(Device.saveScan([camera]).changes).toEqual([]);
});

test("empty and failed scans leave all records intact, even if the first write succeeded", async () => {
  await finishScan([camera], "real");
  const snapshot = () => [Device.list(), Alert.list(), Report.list()];
  const before = snapshot();
  expect((await finishScan([], "real")).changes).toEqual([]);
  expect(snapshot()).toEqual(before);
  await expect(finishScan([moved, { ...plug, lastSeen: "invalid" }], "real")).rejects.toThrow();
  expect(snapshot()).toEqual(before);
});

test("first discoveries are informational, only later new devices and newly open ports warn", async () => {
  await finishScan([camera, plug], "real");
  expect(Alert.list()).toHaveLength(2);
  for (const alert of Alert.list()) expect(alert).toMatchObject({ title: "Device Discovered", severity: "Info" });
  await finishScan([changedPorts], "real");
  const replacement = { ...plug, mac: "02:00:00:00:00:03", label: "Phone" };
  await finishScan([changedPorts, replacement], "real");
  await finishScan([{ ...camera, ip: moved.ip, assetDiscovery: { ...camera.assetDiscovery, openPorts: [] } }, plug], "real");
  const alerts = Alert.list();
  expect(alerts).toHaveLength(4);
  expect(alerts).toContainEqual(expect.objectContaining({
    title: "New Open Port", severity: "Warning", type: "Security", message: expect.stringMatching(/Camera.*443/),
  }));
  expect(alerts).toContainEqual(expect.objectContaining({
    title: "New Device on Your Network", severity: "Warning", type: "Network",
    message: expect.stringMatching(/Phone.*192\.168\.1\.2.*know.*phone.*private address.*new/i),
  }));
});

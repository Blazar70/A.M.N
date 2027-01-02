import request from "supertest";
import { app } from "../../server.js";
import { db } from "../../lib/db.js";
import Device from "../../models/Device.js";

const SELF = "localhost:3000";
const call = (method, url, headers = {}) => request(app)[method](url).set({ Host: SELF, ...headers });

const saveOne = record => Device.saveScan([record]).devices[0];

afterAll(() => db.close());

const API = [
  ["get", "/api/devices"],
  ["patch", "/api/devices/x"],
  ["patch", "/api/devices/x/findings/y"],
  ["delete", "/api/devices/x"],
  ["get", "/api/alerts"],
  ["patch", "/api/alerts/x"],
  ["get", "/api/reports"],
  ["post", "/api/reports/generate"],
  ["post", "/api/scanning/start"],
];

describe("requests from another website are refused", () => {
  test.each(API)("%s %s", async (method, url) => {
    await call(method, url, { Origin: "https://evil.example" }).expect(403);
    await call(method, url, { "Sec-Fetch-Site": "cross-site" }).expect(403);
  });

  test.each([
    ["another local app", { Origin: "http://localhost:8080" }],
    ["another local app, no Origin", { "Sec-Fetch-Site": "same-site" }],
    ["a sandboxed frame", { Origin: "null" }],
    ["a different capitalisation of the path", { Origin: "https://evil.example" }, "/API/Devices"],
  ])("%s", async (_name, headers, url = "/api/devices") => {
    await call("get", url, headers).expect(403);
  });
});

describe("DNS rebinding", () => {
  test.each(["evil.example", "evil.example:3000", "localhost.evil.example", "127.0.0.1.evil.example", "192.168.1.5:3000", "localhost@evil.example"])(
    "Host %s → 403 for pages and API",
    async (host) => {
      await call("get", "/dashboard", { Host: host }).expect(403);
      await call("get", "/api/devices", { Host: host, Origin: `http://${host}` }).expect(403);
    }
  );
});

describe("the app's own pages", () => {
  test.each(["localhost:3000", "127.0.0.1:3000", "LOCALHOST:3000"])("work from %s", async (host) => {
    await call("get", "/api/devices", { Host: host, Origin: `http://${host.toLowerCase()}`, "Sec-Fetch-Site": "same-origin" }).expect(200);
  });

  test.each(["/dashboard", "/network", "/scanning", "/vulnerabilities", "/alerts", "/reports", "/settings"])("%s opens", async (url) => {
    const res = await call("get", url).expect(200);
    expect(res.headers["content-security-policy"]).toContain("default-src 'self'");
  });

  test("/ goes to the dashboard", async () => {
    await call("get", "/").expect(302).expect("Location", "/dashboard");
  });

  test.each(["/data/amn.db", "/server.js", "/.env", "/%2e%2e/package.json"])("%s is not served", async (url) => {
    const res = await call("get", url);
    expect([403, 404]).toContain(res.status);
  });
});

describe("API", () => {
  test("a scan needs a valid mode", async () => {
    await call("post", "/api/scanning/start").send({ mode: "everything" }).expect(400);
    await call("post", "/api/scanning/start").expect(400);
  });

  test("devices: rename, resolve a finding, delete", async () => {
    const { id } = saveOne({
      ip: "192.0.2.10", vulnerabilityDetection: { findings: [{ id: "F1", severity: "HIGH" }] },
    });
    await call("patch", `/api/devices/${id}`).send({ label: " Camera " }).expect(200);
    await call("patch", `/api/devices/${id}`).send({ label: " " }).expect(400);
    await call("patch", `/api/devices/${id}/findings/F1`).send({ status: "Resolved" }).expect(200);
    await call("patch", `/api/devices/${id}/findings/F1`).send({ status: "Nonsense" }).expect(400);
    await call("patch", `/api/devices/${id}/findings/F2`).send({ status: "Open" }).expect(404);

    const { body } = await call("get", "/api/devices").expect(200);
    expect(body).toHaveLength(1);
    expect(body[0].label).toBe("Camera");
    expect(body[0].vulnerabilityDetection.findings[0].status).toBe("Resolved");

    await call("delete", `/api/devices/${id}`).expect(200);
    expect((await call("get", "/api/devices")).body).toEqual([]);
  });

  test("a missing device cannot be renamed or deleted", async () => {
    const url = "/api/devices/missing";
    await call("patch", url).send({ label: "Camera" }).expect(500, { error: "Failed to update device." });
    await call("delete", url).expect(500, { error: "Failed to delete device." });
    await call("patch", url + "/findings/F1").send({ status: "Open" }).expect(404, { error: "Device not found" });
  });

  test("a partial scan keeps omitted fields and drops unknown ones", () => {
    const ip = "192.0.2.11";
    const first = saveOne({ ip, label: "Camera", networkInfo: { port: 80 } });
    const updated = saveOne({ ip, status: "Offline", extra: "ignored" });
    expect(updated).toMatchObject({
      id: first.id, label: "Camera", labelEdited: false, networkInfo: { port: 80 },
      status: "Offline", createdAt: first.createdAt,
    });
    expect(updated).not.toHaveProperty("extra");
    expect(updated.updatedAt > first.updatedAt).toBe(true);
  });

  test("rescans keep edits by finding ID on the original device when a different MAC takes the IP", async () => {
    const scan = {
      ip: "192.0.2.20", mac: "02:00:00:00:00:01", label: "Plug",
      vulnerabilityDetection: { findings: [{ id: "A" }, { id: "B" }] },
    };
    const { id } = saveOne(scan);
    const url = `/api/devices/${id}`;
    await call("patch", url).send({ label: "Desk lamp" }).expect(200);
    await call("patch", `${url}/findings/A`).send({ status: "Ignored" }).expect(200);
    await call("patch", `${url}/findings/B`).send({ status: "Resolved" }).expect(200);

    scan.vulnerabilityDetection.findings = [{ id: "B" }, { id: "A", severity: "HIGH" }];
    const saved = saveOne(scan);
    expect(saved).toMatchObject({ label: "Desk lamp", labelEdited: true });
    expect(saved.vulnerabilityDetection.findings).toEqual([
      { id: "B", status: "Open" }, { id: "A", severity: "HIGH", status: "Ignored" },
    ]);

    const replacement = saveOne({ ...scan, mac: "02:00:00:00:00:02" });
    expect(replacement.id).not.toBe(id);
    expect(Device.getById(id)).toEqual({ ...saved, status: "Offline" });
    expect(replacement).toMatchObject({ label: "Plug", labelEdited: false });
    expect(replacement.vulnerabilityDetection.findings.map(f => f.status)).toEqual(["Open", "Open"]);
  });

  test("concurrent finding edits and a rescan keep both changes in SQLite", async () => {
    const scan = {
      ip: "192.0.2.44", mac: "Unknown",
      vulnerabilityDetection: { findings: [{ id: "A" }, { id: "B" }] },
    };
    const { id } = saveOne(scan);
    const ignore = finding => call("patch", `/api/devices/${id}/findings/${finding}`)
      .send({ status: "Ignored" }).expect(200);
    await Promise.all([ignore("A"), ignore("B"), saveOne(scan)]);
    const saved = Device.getById(id);
    expect(saved.vulnerabilityDetection.findings.map(f => f.status)).toEqual(["Ignored", "Ignored"]);

    // Start all three transactions together, without HTTP request scheduling.
    await Promise.all([
      Device.setFindingStatus(id, "A", "Open"),
      Device.setFindingStatus(id, "B", "Open"),
      saveOne(scan),
    ]);
    const reopened = Device.getById(id);
    expect(reopened.vulnerabilityDetection.findings.map(f => f.status)).toEqual(["Open", "Open"]);
  });

  test("removed device and network endpoints return 404", async () => {
    for (const [method, url] of [
      ["get", "/api/networks"],
      ["get", "/api/scanning/devices"],
      ["get", "/api/scanning/networks"],
      ["post", "/api/scanning/add-network"],
      ["delete", "/api/scanning/networks/x"],
    ]) {
      await call(method, url).expect(404);
    }
  });

  test("reports are saved and numbered", async () => {
    const a = await call("post", "/api/reports/generate").expect(201);
    const b = await call("post", "/api/reports/generate").expect(201);
    expect(b.body.reportNumber).toBe(a.body.reportNumber + 1);
  });

  test("broken JSON → 400 without internal details", async () => {
    const res = await call("post", "/api/scanning/start", { "Content-Type": "application/json" }).send("{oops").expect(400);
    expect(res.body).toEqual({ error: "Bad request" });
  });
});

import { calculateWeightedPoints, computeTrafficLight, mapScoreToColor } from "../../lib/scan/risk.js";
import { inferTypeAndProfile } from "../../lib/scan/identify.js";

// ── calculateWeightedPoints ──────────────────────────────────────────────────

test("camera + default password + current firmware → 10 pts", () => {
  const pts = calculateWeightedPoints({
    deviceType: "Camera",
    usesDefaultPassword: true,
    softwareHealth: { status: "current" },
  });
  expect(pts).toBe(10);
});

test("smart lock + outdated firmware, no default creds → 6 pts", () => {
  const pts = calculateWeightedPoints({
    deviceType: "Smart Lock",
    usesDefaultPassword: false,
    softwareHealth: { status: "outdated" },
  });
  expect(pts).toBe(6);
});

test("smart lock + unknown firmware, no default creds → 6 pts", () => {
  const pts = calculateWeightedPoints({
    deviceType: "Smart Lock",
    usesDefaultPassword: false,
    softwareHealth: { status: "unknown" },
  });
  expect(pts).toBe(6);
});

test("smart plug, no issues → 0 pts", () => {
  const pts = calculateWeightedPoints({
    deviceType: "Smart Plug",
    usesDefaultPassword: false,
    softwareHealth: { status: "current" },
  });
  expect(pts).toBe(0);
});

test("unknown device type + default password → 7 pts", () => {
  const pts = calculateWeightedPoints({
    deviceType: "Router",
    usesDefaultPassword: true,
    softwareHealth: { status: "current" },
  });
  expect(pts).toBe(7);
});

// ── mapScoreToColor ──────────────────────────────────────────────────────────

test("score 10 → red / danger", () => {
  expect(mapScoreToColor(10)).toEqual({ level: "danger", color: "red" });
});

test("score 7 → red / danger (boundary)", () => {
  expect(mapScoreToColor(7)).toEqual({ level: "danger", color: "red" });
});

test("score 6 → yellow / warning", () => {
  expect(mapScoreToColor(6)).toEqual({ level: "warning", color: "yellow" });
});

test("score 4 → yellow / warning (boundary)", () => {
  expect(mapScoreToColor(4)).toEqual({ level: "warning", color: "yellow" });
});

test("score 3 → green / all_clear", () => {
  expect(mapScoreToColor(3)).toEqual({ level: "all_clear", color: "green" });
});

test("score 0 → green / all_clear", () => {
  expect(mapScoreToColor(0)).toEqual({ level: "all_clear", color: "green" });
});

describe("computeTrafficLight", () => {
  test.each([
    ["all details unknown", 3, [], {}, "unknown", "gray"],
    ["all details unknown with a HIGH finding", 3, [{ severity: "HIGH" }], {}, "warning", "yellow"],
    ["all details unknown with danger points", 7, [], {}, "danger", "red"],
    ["only the vendor known", 3, [], { vendor: "Acme" }, "all_clear", "green"],
    ["only the type known", 3, [], { deviceType: "Router" }, "all_clear", "green"],
    ["only the firmware known to be current", 0, [], { softwareHealth: { status: "ok" } }, "all_clear", "green"],
    ["outdated firmware on an unknown type", 3, [], { softwareHealth: { status: "outdated" } }, "warning", "yellow"],
    ["outdated firmware with a CRITICAL finding", 3, [{ severity: "CRITICAL" }], { softwareHealth: { status: "outdated" } }, "danger", "red"],
  ])("%s", (_name, points, findings, device, level, color) => {
    expect(computeTrafficLight(points, findings, {
      deviceType: "Unknown",
      vendor: "Unknown",
      softwareHealth: { status: "unknown" },
      ...device,
    })).toEqual({ level, color });
  });
});

// ── inferTypeAndProfile ──────────────────────────────────────────────────────

test("port 8554 (RTSP) infers Camera", () => {
  const result = inferTypeAndProfile({ openPorts: [8554], banners: {}, ssdpInfo: null, httpContent: "" });
  expect(result.deviceType).toBe("Camera");
});

test("port 1883 (MQTT) infers Smart Home Device", () => {
  const result = inferTypeAndProfile({ openPorts: [1883], banners: {}, ssdpInfo: null, httpContent: "" });
  expect(result.deviceType).toBe("Smart Home Device");
});

import { findMaker, isPrivateMac } from "../../lib/scan/makers.js";
import { fingerprintDevice } from "../../lib/scan/identify.js";

test.each([
  ["00:00:0c:12:34:56", "Cisco Systems, Inc"],
  // Both shorter six-digit entries below belong to IEEE Registration Authority.
  ["00-55-DA-1A-BC-DE", "KoolPOS Inc."],
  ["00:1B:C5:00:0A:BC", "Converging Systems Inc."],
])("longest registered prefix wins for %s", (mac, maker) => {
  expect(findMaker(mac)).toBe(maker);
});

test.each([
  ["02:00:0C:12:34:56", true],
  ["FF:FF:FF:FF:FF:FF", false],
  ["Unknown", false],
  [null, false],
])("no maker for %s", (mac, privateMac) => {
  expect(findMaker(mac)).toBeNull();
  expect(isPrivateMac(mac)).toBe(privateMac);
});

test("fingerprints prefer SSDP, then MAC and mDNS, then guesses", () => {
  const hints = {
    openPorts: [8554], match: { deviceType: "Camera" },
    httpInfo: { ok: true, bodySample: "Dahua" },
  };
  expect(fingerprintDevice(hints)).toMatchObject({
    vendor: "Dahua (Heuristic)", model: "IP Camera (RTSP-capable)",
  });
  const local = { ...hints, maker: "Chip maker", mdnsModel: "Model A" };
  const fp = fingerprintDevice(local);
  expect(fp).toMatchObject({ vendor: "Chip maker", model: "Model A" });
  expect(fp.evidence).toContain("MAC address maker=Chip maker");
  const ssdp = { present: true, manufacturer: "Device maker", modelName: "Model B" };
  expect(fingerprintDevice({ ...local, ssdp })).toMatchObject({ vendor: "Device maker", model: "Model B" });
});

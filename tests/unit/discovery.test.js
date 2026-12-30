import { parseArpTable } from "../../lib/scan/discovery.js";
import { SIM_DEVICES } from "../../lib/scan/lab.js";

test("all simulated IPs stay in TEST-NET-1", () => {
  expect(SIM_DEVICES.map(d => d.ip)).toEqual([
    "192.0.2.1", "192.0.2.10", "192.0.2.20", "192.0.2.44",
  ]);
});

test("ARP normalizes Windows, Linux and macOS addresses and skips incomplete entries", () => {
  expect(parseArpTable([
    "  192.168.1.1     aa-bb-cc-dd-ee-ff   dynamic",
    "? (192.168.1.2) at aa:bb:cc:dd:ee:ff [ether] on eth0",
    "host (192.168.1.3) at a:b:0:1:2:f on en0 ifscope [ethernet]",
    "? (192.168.1.4) at <incomplete> on eth0",
  ].join("\r\n"))).toEqual({
    "192.168.1.1": "AA:BB:CC:DD:EE:FF",
    "192.168.1.2": "AA:BB:CC:DD:EE:FF",
    "192.168.1.3": "0A:0B:00:01:02:0F",
  });
});

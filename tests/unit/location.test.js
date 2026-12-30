import { isSafeLocation } from "../../routes/scanning.js";

const sender = "192.168.1.5";

test.each([
  ["http://192.168.1.5:8080/device.xml", true],
  ["https://192.168.1.5/", true],
  ["http://192.168.1.50/", false],
  ["ftp://192.168.1.5/", false],
  ["http://192.168.1.5@evil.com/", false],
  ["http://user:pass@192.168.1.5/", false],
  ["http://192.168.1.5.example.com/", false],
  ["not a URL", false],
])("SSDP location %s is allowed: %s", (url, allowed) => {
  expect(isSafeLocation(url, sender)).toBe(allowed);
});

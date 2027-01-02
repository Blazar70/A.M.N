import { jest } from "@jest/globals";
import { once } from "node:events";
import { readFileSync } from "node:fs";
import https from "node:https";
import net from "node:net";
import { deviceUrl, fetchDevice, scanPorts } from "../../lib/scan/probe.js";

const host = "127.0.0.1";
async function listen(server) {
  server.listen(0, host);
  await once(server, "listening");
  return server.address().port;
}

test("scanPorts reports the listening port and skips the refused port", async () => {
  const server = net.createServer();
  const closed = net.createServer();
  const openPort = await listen(server);
  try {
    const closedPort = await listen(closed);
    await new Promise(resolve => closed.close(resolve));
    expect(await scanPorts(host, [closedPort, openPort])).toEqual([openPort]);
  } finally {
    server.close();
  }
});

test.each([
  [["timeout", "connect"], [80]],
  [["timeout", "timeout"], []],
  [["error"], []],
])("scanPorts retries only the first timeout (%j)", async (events, expected) => {
  const connect = jest.spyOn(net.Socket.prototype, "connect").mockImplementation(function () {
    this.emit(events[connect.mock.calls.length - 1]);
  });
  try {
    expect(await scanPorts(host, [80])).toEqual(expected);
    expect(connect).toHaveBeenCalledTimes(events.length);
  } finally {
    connect.mockRestore();
  }
});

test("only ports 443 and 8443 use HTTPS", () => {
  expect(deviceUrl(host, 443)).toBe("https://127.0.0.1:443/");
  expect(deviceUrl(host, 8443, "/about")).toBe("https://127.0.0.1:8443/about");
  expect(deviceUrl(host, 8081, "/login")).toBe("http://127.0.0.1:8081/login");
});

describe("self-signed device HTTPS", () => {
  let server, base, followed = false;
  beforeAll(async () => {
    server = https.createServer({
      cert: readFileSync(new URL("../fixtures/device-cert.pem", import.meta.url)),
      key: readFileSync(new URL("../fixtures/device-key.pem", import.meta.url)),
    }, (req, res) => {
      if (req.url === "/target") followed = true;
      if (req.url === "/redirect") return res.writeHead(302, { Location: "/target" }).end("redirect");
      if (req.url === "/stall") return res.write("partial");
      if (req.url === "/no-headers") return;
      res.setHeader("Set-Cookie", ["a=1", "b=2"]);
      res.setHeader("X-Encoding", req.headers["accept-encoding"]);
      res.write("x".repeat(4000)); // Reaching the limit must finish without waiting for EOF.
    });
    base = `https://${host}:${await listen(server)}`;
  });
  afterAll(() => {
    server.closeAllConnections();
    server.close();
  });

  test("caps the body and returns readable headers including array values", async () => {
    const { status, body, headers } = await fetchDevice(base, 2000, 800);
    expect(status).toBe(200);
    expect(body).toBe("x".repeat(800));
    expect(headers.get("x-encoding")).toBe("identity");
    const cookies = [];
    headers.forEach((value, key) => { if (key === "set-cookie") cookies.push(value); });
    expect(cookies).toEqual(["a=1", "b=2"]);
    expect((await fetchDevice(base, 2000)).body).toBe("");
  });

  test("does not follow redirects or read their bodies", async () => {
    expect(await fetchDevice(base + "/redirect", 2000, 800)).toMatchObject({ status: 302, body: "" });
    expect(followed).toBe(false);
  });

  test.each(["/stall", "/no-headers"])("deadline covers %s", async path => {
    const started = performance.now();
    await expect(fetchDevice(base + path, 200, 800)).rejects.toThrow();
    expect(performance.now() - started).toBeGreaterThanOrEqual(180);
  });
});

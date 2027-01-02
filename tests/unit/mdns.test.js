import { jest } from "@jest/globals";
import { EventEmitter } from "node:events";
import dgram from "node:dgram";
import { mdnsSearch, parseMdnsPacket } from "../../lib/scan/mdns.js";

function field(text) {
  return Buffer.concat([Buffer.from([Buffer.byteLength(text)]), Buffer.from(text)]);
}

function record(owner, type, data) {
  const header = Buffer.alloc(10);
  header.writeUInt16BE(type);
  header.writeUInt16BE(1, 2);
  header.writeUInt16BE(data.length, 8);
  return Buffer.concat([owner, header, data]);
}

function response(...records) {
  const header = Buffer.alloc(12);
  header[2] = 0x84;
  header.writeUInt16BE(records.length, 6);
  return Buffer.concat([header, ...records]);
}

const service = Buffer.from("\x05_raop\x04_tcp\x05local\0");
const instance = Buffer.concat([field("ABC123@Kitchen"), Buffer.from([0xc0, 12])]);
const ptr = record(service, 12, instance);
const owner = Buffer.from([0xc0, 12 + service.length + 10]);
const txt = record(owner, 16, Buffer.concat([field("fn=  My\nSpeaker\0 "), field("md= S\x7f1 ")]));
const packet = response(ptr, txt);

test("compressed PTR and TXT names, cleaned friendly name and model", () => {
  expect(parseMdnsPacket(packet)).toMatchObject({ name: "MySpeaker", model: "S1" });
  expect(parseMdnsPacket(response(ptr))).toMatchObject({ name: "Kitchen", model: null });
});

test("SRV host fallback and bounded TXT fields", () => {
  const srv = record(service, 33, Buffer.concat([Buffer.alloc(6), Buffer.from("\x04Desk\x05local\0")]));
  const model = record(service, 16, field("ty=" + "M".repeat(110)));
  expect(parseMdnsPacket(response(srv, model))).toMatchObject({ name: "Desk", model: "M".repeat(100) });
});

test("rejects loops, truncated packets, excessive counts and garbage", () => {
  expect(parseMdnsPacket(response(record(Buffer.from([0xc0, 12]), 16, field("fn=Loop"))))).toBeNull();
  for (let end = 0; end < packet.length; end++) expect(parseMdnsPacket(packet.subarray(0, end))).toBeNull();
  const excessive = Buffer.from(packet);
  excessive.writeUInt16BE(65535, 8);
  expect(parseMdnsPacket(excessive)).toBeNull();
  expect(parseMdnsPacket(Buffer.from("392cab7b0a99b91278fa23fd1f3a62", "hex"))).toBeNull();
});

test("search repeats once and uses only local sender addresses, ignoring embedded addresses", async () => {
  jest.useFakeTimers();
  const socket = Object.assign(new EventEmitter(), {
    bind: jest.fn((_port, _ip, ready) => ready()),
    setMulticastInterface: jest.fn(), send: jest.fn(), close: jest.fn(),
  });
  jest.spyOn(dgram, "createSocket").mockReturnValue(socket);
  try {
    const result = mdnsSearch("192.168.1.2");
    expect(socket.bind).toHaveBeenCalledWith(0, "192.168.1.2", expect.any(Function));
    expect(socket.setMulticastInterface).toHaveBeenCalledWith("192.168.1.2");
    socket.emit("message", packet, { address: "192.168.10.3" });
    socket.emit("message", packet, { address: "192.168.1.3" });
    socket.emit("message", response(ptr, record(owner, 1, Buffer.from([192, 168, 1, 7]))), { address: "192.168.1.3" });
    jest.advanceTimersByTime(3500);
    expect(socket.send).toHaveBeenCalledTimes(2);
    expect(socket.send).toHaveBeenCalledWith(expect.any(Buffer), 5353, "224.0.0.251");
    expect(await result).toEqual(new Map([["192.168.1.3", { name: "MySpeaker", model: "S1" }]]));
  } finally {
    jest.restoreAllMocks();
    jest.useRealTimers();
  }
});

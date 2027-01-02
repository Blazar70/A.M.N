import dgram from "node:dgram";

const services = [
  "_googlecast", "_airplay", "_raop", "_ipp", "_printer", "_hap", "_companion-link",
  "_androidtvremote2", "_spotify-connect", "_workstation", "_device-info", "_http", "_smb",
];
const header = Buffer.alloc(12);
header.writeUInt16BE(services.length, 4);
const questions = services.map(service => Buffer.concat([
  Buffer.from([service.length]), Buffer.from(service), Buffer.from("\x04_tcp\x05local\0"),
  Buffer.from([0, 12, 0, 1]), // PTR, Internet class
]));
const query = Buffer.concat([header, ...questions]);

function clean(text) {
  return Array.from(text.replace(/\p{Cc}/gu, "").trim()).slice(0, 100).join("");
}

// A compressed name can point outside its record, but its encoded bytes cannot.
function readName(packet, start, end = packet.length) {
  const labels = [];
  let pos = start, next, jumps = 0, size = 1;
  while (pos < end) {
    const length = packet[pos++];
    if (length === 0) return { labels, next: next ?? pos };
    if ((length & 0xc0) === 0xc0) {
      if (pos >= end || ++jumps > 16) break;
      next ??= pos + 1;
      pos = ((length & 0x3f) << 8) | packet[pos];
      end = packet.length;
      continue;
    }
    size += length + 1;
    if (length > 63 || size > 255 || pos + length > end) break;
    labels.push(packet.toString("utf8", pos, pos + length));
    pos += length;
  }
  throw new Error("Invalid DNS name");
}

function instanceName(labels) {
  if (labels.length !== 4 || labels.slice(2).join(".").toLowerCase() !== "_tcp.local") return "";
  const [name, service] = labels;
  return clean(service.toLowerCase() === "_raop" ? name.replace(/^[a-f\d]+@/i, "") : name);
}

export function parseMdnsPacket(packet) {
  if (!Buffer.isBuffer(packet) || packet.length < 12 || !(packet[2] & 0x80)) return null;
  const questions = packet.readUInt16BE(4);
  const records = packet.readUInt16BE(6) + packet.readUInt16BE(8) + packet.readUInt16BE(10);
  if (questions + records > 128) return null;

  let pos = 12, instance, host;
  const txt = Object.create(null);
  try {
    for (let i = 0; i < questions; i++) {
      pos = readName(packet, pos).next + 4;
      if (pos > packet.length) return null;
    }
    for (let i = 0; i < records; i++) {
      const owner = readName(packet, pos);
      pos = owner.next;
      if (pos + 10 > packet.length) return null;
      const type = packet.readUInt16BE(pos);
      const end = pos + 10 + packet.readUInt16BE(pos + 8);
      if (end > packet.length) return null;
      pos += 10;
      if (type === 12 || type === 33) { // PTR or SRV (priority, weight and port precede the host)
        const target = readName(packet, pos + (type === 33 ? 6 : 0), end);
        if (target.next !== end) return null;
        if (type === 12) instance ||= instanceName(target.labels);
        else {
          instance ||= instanceName(owner.labels);
          host ||= clean(target.labels.join(".").replace(/\.local$/i, ""));
        }
      } else if (type === 16) { // TXT
        instance ||= instanceName(owner.labels);
        while (pos < end) {
          const length = packet[pos++];
          if (pos + length > end) return null;
          const field = packet.toString("utf8", pos, pos + length);
          pos += length;
          const match = field.match(/^(fn|md|model|am|ty)=([\s\S]*)$/i);
          if (match) txt[match[1].toLowerCase()] ||= clean(match[2]);
        }
      }
      pos = end;
    }
  } catch {
    return null;
  }
  const name = txt.fn || instance || host || null;
  const model = txt.md || txt.model || txt.am || txt.ty || null;
  if (!name && !model) return null;
  // A later packet might have a better name for the same sender.
  return { name, model, nameRank: txt.fn ? 3 : instance ? 2 : host ? 1 : 0 };
}

export function mdnsSearch(lanIP, timeoutMs = 3500) {
  return new Promise(resolve => {
    const found = new Map();
    let socket, retry;
    const timer = setTimeout(finish, timeoutMs);
    function finish() {
      clearTimeout(timer);
      clearTimeout(retry);
      try { socket?.close(); } catch { /* already closed */ }
      for (const device of found.values()) delete device.nameRank;
      resolve(found);
    }
    function send() {
      try { socket.send(query, 5353, "224.0.0.251"); } catch { finish(); }
    }
    try {
      const subnet = lanIP.slice(0, lanIP.lastIndexOf(".") + 1);
      socket = dgram.createSocket({ type: "udp4", reuseAddr: true });
      socket.on("error", finish);
      socket.on("message", (packet, { address }) => {
        if (!address.startsWith(subnet)) return;
        const answer = parseMdnsPacket(packet);
        if (!answer) return;
        const previous = found.get(address);
        if (previous && previous.nameRank >= answer.nameRank) {
          previous.model ||= answer.model;
        } else {
          answer.model ||= previous?.model || null;
          found.set(address, answer);
        }
      });
      socket.bind(0, lanIP, () => {
        try { socket.setMulticastInterface(lanIP); } catch { return finish(); }
        retry = setTimeout(send, 1000);
        send();
      });
    } catch {
      finish();
    }
  });
}

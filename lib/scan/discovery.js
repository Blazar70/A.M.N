/** LAN discovery using ping, ARP and SSDP/UPnP. */
import net from "net";
import os from "os";
import { exec } from "child_process";
import ping from "ping";
import dgram from "dgram";
import { isSafeLocation, fetchDevice } from "./probe.js";

/* ============================================================================
   Real LAN Discovery Helpers
   ============================================================================
   These functions are used in REAL mode to discover devices on the actual
   local network. They work together as follows:
     1. getLanIPv4()  — finds the host machine's LAN IP address.
     2. baseFromIP()  — extracts the /24 subnet base (e.g., "192.168.1").
     3. pingSweep()   — pings all 254 IPs in the subnet to find alive hosts.
     4. arpScan()     — parses the OS ARP table to get MAC addresses.
   ========================================================================== */

/**
 * getLanIPv4 — Finds the machine's primary LAN IPv4 address.
 *
 * Iterates over all network interfaces and returns the first non-internal
 * IPv4 address in a private range (192.168.x.x, 10.x.x.x, 172.16-31.x.x).
 *
 * @returns {string|null} The LAN IPv4 address, or null if none found.
 */
export function getLanIPv4(nets = os.networkInterfaces()) {
  for (const name of Object.keys(nets)) {
    for (const net of nets[name] || []) {
      if (net.family === "IPv4" && !net.internal) {
        const ip = net.address;
        // Only return addresses in RFC 1918 private ranges
        if (
          ip.startsWith("192.168.") ||
          ip.startsWith("10.") ||
          (ip.startsWith("172.") && (() => {
            const s = Number(ip.split(".")[1]);
            return s >= 16 && s <= 31;
          })())
        ) {
          return ip;
        }
      }
    }
  }
  return null;
}

/**
 * baseFromIP — Extracts the first three octets of an IPv4 address.
 *
 * @param {string} ip - Full IPv4 address (e.g., "192.168.1.42").
 * @returns {string} Subnet base (e.g., "192.168.1").
 */
export function baseFromIP(ip) {
  return ip.split(".").slice(0, 3).join(".");
}

/**
 * pingSweep — Pings all 254 host addresses in a /24 subnet.
 *
 * Uses the `ping` npm module to send ICMP echo requests. Runs up to 100
 * concurrent workers to speed up the sweep while avoiding excessive
 * network load.
 *
 * @param {string} baseIP - Subnet base (e.g., "192.168.1").
 * @returns {Promise<string[]>} Array of IP addresses that responded.
 */
export async function pingSweep(baseIP) {
  const alive = [];
  // Generate all 254 host IPs in the subnet (.1 through .254)
  const targets = Array.from({ length: 254 }, (_, i) => `${baseIP}.${i + 1}`);

  // Concurrency limiter: run up to 100 pings in parallel
  const limit = 100;
  let idx = 0;

  async function worker() {
    while (idx < targets.length) {
      const ip = targets[idx++];
      try {
        const res = await ping.promise.probe(ip, { timeout: 1 });
        if (res.alive) alive.push(ip);
      } catch { }
    }
  }

  // Launch parallel workers and wait for all to finish
  await Promise.all(Array.from({ length: limit }, () => worker()));
  return alive;
}

// Windows prints "ip mac", Linux and macOS print "(ip) at mac".
export function parseArpTable(stdout) {
  const map = {};
  for (const line of stdout.split(/\r?\n/)) {
    const match = line.match(/^\s*([\d.]+)\s+((?:[\da-f]{2}-){5}[\da-f]{2})(?:\s|$)/i)
      || line.match(/\(([\d.]+)\)\s+at\s+((?:[\da-f]{1,2}:){5}[\da-f]{1,2})(?:\s|$)/i);
    if (!match || !net.isIPv4(match[1])) continue;
    map[match[1]] = match[2].split(/[:-]/).map(byte => byte.padStart(2, "0")).join(":").toUpperCase();
  }
  return map;
}

export function arpScan() {
  return new Promise((resolve) => {
    exec("arp -a", { windowsHide: true }, (err, stdout) => {
      resolve(err ? {} : parseArpTable(stdout));
    });
  });
}

// parseArpTable normalizes MAC addresses before this filter runs.
export function filterArpTable(map, baseIP) {
  return Object.fromEntries(Object.entries(map).filter(([ip, mac]) =>
    net.isIPv4(ip) && baseFromIP(ip) === baseIP && !ip.endsWith(".0") && !ip.endsWith(".255") &&
    mac !== "00:00:00:00:00:00" && (parseInt(mac.slice(0, 2), 16) & 1) === 0
  ));
}

/* ============================================================================
   Real SSDP/UPnP Discovery
   ============================================================================
   Performs actual SSDP (Simple Service Discovery Protocol) M-SEARCH via
   UDP multicast to discover UPnP devices on the LAN. This is the standard
   protocol used by IoT devices, smart TVs, media servers, etc. to announce
   their presence on the network.
   ========================================================================== */

/**
 * ssdpSearch — Sends an SSDP M-SEARCH multicast and collects responses.
 *
 * Opens a UDP socket and sends an M-SEARCH discovery message to the SSDP
 * multicast address (239.255.255.250:1900). Devices on the LAN that support
 * UPnP will respond with their LOCATION URL, SERVER header, USN (unique
 * service name), and ST (search target).
 *
 * Results are grouped by IP address.
 *
 * @param {string} lanIP - This computer's address on the scanned network.
 * @param {number} timeoutMs - How long to listen for responses (default 3500ms).
 * @returns {Promise<Array>} Array of { ip, location, server, usn, st } objects.
 */
export function ssdpSearch(lanIP, timeoutMs = 3500) {
  return new Promise((resolve) => {
    const socket = dgram.createSocket({ type: "udp4", reuseAddr: true });
    const found  = new Map(); // Keyed by IP to deduplicate multiple responses

    // Build the M-SEARCH request per the UPnP Device Architecture spec
    const msearch = [
      "M-SEARCH * HTTP/1.1",
      "HOST: 239.255.255.250:1900",
      'MAN: "ssdp:discover"',
      "MX: 3",                       // Max wait time for devices to respond
      "ST: ssdp:all",                 // Search for all device types
      "",
      "",
    ].join("\r\n");

    // Handle incoming SSDP response messages
    socket.on("message", (msg, rinfo) => {
      const text     = msg.toString();
      // Extract key fields from the SSDP response headers
      const location = text.match(/LOCATION:\s*(\S+)/i)?.[1] || null;
      const server   = text.match(/SERVER:\s*(.+)/i)?.[1]?.trim() || null;
      const usn      = text.match(/USN:\s*(\S+)/i)?.[1] || null;
      const st       = text.match(/\bST:\s*(\S+)/i)?.[1] || null;

      // One entry per device, but keep every description it offers: the first is often empty.
      if (!found.has(rinfo.address)) {
        found.set(rinfo.address, { ip: rinfo.address, location, locations: new Set(), server, usn, st });
      }
      const { locations } = found.get(rinfo.address);
      if (location && locations.size < 8) locations.add(location);
    });

    // If the socket errors out, resolve with whatever we have so far
    socket.on("error", () => {
      try { socket.close(); } catch { /* ignore */ }
      resolve([...found.values()]);
    });

    // Bind to a random port and send the multicast discovery packet
    // Bind to the scanned network: with VMware, Docker or WSL installed, the
    // system may otherwise send the search out on a virtual network card.
    socket.bind(0, lanIP, () => {
      try {
        socket.setMulticastInterface(lanIP);
        socket.setBroadcast(true);
        socket.send(Buffer.from(msearch), 1900, "239.255.255.250");
      } catch { /* ignore send error */ }

      // After the timeout, close the socket and return all collected results
      setTimeout(() => {
        try { socket.close(); } catch { /* ignore */ }
        resolve([...found.values()]);
      }, timeoutMs);
    });
  });
}

/* ============================================================================
   UPnP Device Description Fetcher
   ============================================================================
   Fetches and parses the UPnP device description XML from a LOCATION URL
   returned by SSDP. This XML contains rich metadata about the device:
   friendly name, manufacturer, model, firmware/software version, etc.
   ========================================================================== */

/**
 * fetchSsdpDescription — Fetches and parses UPnP device description XML.
 *
 * Given a LOCATION URL from an SSDP response, performs an HTTP GET and
 * extracts key XML elements using simple regex-based parsing (no full
 * XML parser needed for the flat UPnP device description format).
 *
 * @param {string} ip - Sender of the SSDP reply.
 * @param {string} locationUrl - The LOCATION URL from the SSDP response.
 * @returns {Promise<Object|null>} Parsed device description or null on failure.
 */
export async function fetchSsdpDescription(locationUrl, ip) {
  if (!isSafeLocation(locationUrl, ip)) return null;
  try {
    const { body: xml } = await fetchDevice(locationUrl, 3000, 64 * 1024);

    // Simple regex-based XML tag extractor (sufficient for UPnP descriptions)
    const pick = (tag) =>
      xml.match(new RegExp(`<${tag}[^>]*>([^<]*)</${tag}>`, "i"))?.[1]?.trim() || null;

    return {
      friendlyName:    pick("friendlyName"),
      manufacturer:    pick("manufacturer"),
      modelName:       pick("modelName"),
      modelNumber:     pick("modelNumber"),
      modelDescription:pick("modelDescription"),
      // Try multiple possible firmware/software version tag names
      softwareVersion: pick("softwareVersion") || pick("firmwareVersion") || pick("softwareId"),
      presentationURL: pick("presentationURL"),
    };
  } catch {
    return null;
  }
}

/**
 * @file scanning.js — A.M.N Core Scanning Engine
 *
 * This is the main scanning engine for the A.M.N project. It provides
 * the POST /start endpoint that performs the full IoT security scanning
 * pipeline:
 *
 *   1. Asset Discovery      — ping sweep, ARP table parsing, SSDP/UPnP multicast
 *   2. Port Scanning        — TCP connect probes on common IoT service ports
 *   3. HTTP Banner Grabbing — extracting firmware hints from HTTP headers & body
 *   4. SSDP/UPnP Discovery  — collecting manufacturer/model metadata via UPnP XML
 *   5. Device Fingerprinting — correlating all evidence into vendor/model/firmware
 *   6. Vulnerability Detection — flagging exposed services, weak credentials, etc.
 *   7. Firmware Health Check — comparing detected firmware against known baselines
 *   8. Risk Scoring         — weighted score mapped to traffic-light colors
 *
 * Two operating modes are supported:
 *   - "sim"  — Simulated lab mode using Docker containers on localhost.
 *              Ideal for PoC demos without a real network.
 *   - "real" — Actual LAN scanning against the subnet the host machine
 *              is connected to (ping sweep + ARP + real SSDP).
 *
 * Results are persisted to SQLite via Prisma models (Device, Network,
 * FirmwareBaseline) so the frontend dashboard can display them.
 *
 * Additional CRUD endpoints are provided for device listing, network
 * registration, network history retrieval, and network deletion.
 *
 * @module routes/scanning
 */

import express from "express";
import Device from "../models/Device.js";
import net from "net";
import os from "os";
import { exec } from "child_process";
import ping from "ping";
import FirmwareBaseline from "../models/FirmwareBaseline.js";
import Network from "../models/Network.js";
import Alert from "../models/Alert.js";
import Report from "../models/Report.js";
import dgram from "dgram";

const router = express.Router();

export function isSafeLocation(url, ip) {
  try {
    const location = new URL(url);
    return net.isIPv4(ip) && location.hostname === ip &&
      ["http:", "https:"].includes(location.protocol) &&
      !location.username && !location.password;
  } catch {
    return false;
  }
}

// Limit decoded bytes while streaming, even for compressed or chunked responses.
// Exiting the loop cancels the stream. Status-only probes skip the body entirely.
async function fetchDevice(url, timeoutMs, limit = 0, headers = {}) {
  const res = await fetch(url, {
    redirect: "manual",
    signal: AbortSignal.timeout(timeoutMs),
    headers: { "User-Agent": "AMN-Scanner/1.0", ...headers },
  });
  const result = { status: res.status, headers: res.headers, body: "" };
  if (!res.body) return result;
  if (!limit || (res.status >= 300 && res.status < 400)) {
    await res.body.cancel();
    return result;
  }

  const buffer = Buffer.alloc(Math.min(limit, 64 * 1024));
  let size = 0;
  for await (const chunk of res.body) {
    const part = chunk.subarray(0, buffer.length - size);
    buffer.set(part, size);
    size += part.length;
    if (size === buffer.length) break;
  }
  result.body = buffer.toString("utf8", 0, size);
  return result;
}

/* ============================================================================
   SIMULATED LAB TARGETS (SIM_DEVICES)
   ============================================================================
   Predefined targets that map to Docker containers running on localhost.
   Each entry contains:
     - label:  Human-readable identifier used for DB lookups and display.
     - ip:     Simulated LAN IP stored in SQLite (not actually routable).
     - mac:    Simulated MAC address for the device record.
     - host:   The real host to connect to (127.0.0.1 since Docker exposes
               ports on localhost).
     - ports:  The list of ports to probe — these correspond to the Docker
               container's exposed ports (e.g., 8081 = camera HTTP,
               8554 = RTSP, 1883 = MQTT).
   ========================================================================== */
// Device records are keyed by IP. Use TEST-NET-1 so a lab scan cannot overwrite a LAN device.
export const SIM_DEVICES = [
  {
    label: "router-gateway",
    deviceName: "Home-Gateway-01",
    ip: "192.0.2.1",
    mac: "00:1A:2B:3C:4D:5E",
    host: "127.0.0.1",          // Reachable host
    ports: [8080],              // Router HTTP
  },
  {
    label: "camera1",
    ip: "192.0.2.10",
    mac: "02:42:C0:A8:64:0A",
    host: "127.0.0.1",          // real reachable host (Windows)
    ports: [8081, 8554, 8901],  // http, rtsp, onvif-ish
  },
  {
    label: "plug1",
    ip: "192.0.2.20",
    mac: "02:42:C0:A8:64:14",
    host: "127.0.0.1",
    ports: [8082, 1883],        // http, mqtt
  },
  {
    label: "smartlock1",
    ip: "192.0.2.44",
    mac: "02:42:C0:A8:64:2C",
    host: "127.0.0.1",
    ports: [8085],              // http (TTLock web management interface)
  },
];

/* ============================================================================
   SECTION 1: Asset Discovery Helpers — TCP Port Scanning
   ============================================================================
   These two functions form the port-scanning layer of asset discovery.
   tcpProbe() checks a single host:port, scanPorts() iterates over a list.
   ========================================================================== */

/**
 * tcpProbe — Attempts a TCP connect to a single host:port.
 *
 * Opens a TCP socket and waits for either a successful "connect" event
 * (port is open) or a "timeout" / "error" event (port is closed or
 * filtered). The socket is destroyed immediately after the result is known
 * to avoid resource leaks.
 *
 * @param {string}  host      - Target hostname or IP address.
 * @param {number}  port      - Target TCP port number.
 * @param {number}  timeoutMs - Max milliseconds to wait (default 800).
 * @returns {Promise<boolean>} Resolves true if the port is open, false otherwise.
 */
function tcpProbe(host, port, timeoutMs = 300) {
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let done = false;

    // Ensure we only resolve once, even if multiple events fire
    const finish = (ok) => {
      if (done) return;
      done = true;
      socket.destroy();
      resolve(ok);
    };

    socket.setTimeout(timeoutMs);
    socket.once("connect", () => finish(true));   // Port is open
    socket.once("timeout", () => finish(false));   // No response within timeout
    socket.once("error", () => finish(false));     // Connection refused or network error
    socket.connect(port, host);
  });
}

/**
 * scanPorts — Probes a list of ports on a given host.
 *
 * Iterates over the provided port list and uses tcpProbe() to test each one.
 * Returns only the ports that responded successfully (open).
 *
 * @param {string}   host  - Target hostname or IP address.
 * @param {number[]} ports - Array of TCP port numbers to check.
 * @returns {Promise<number[]>} Array of open port numbers.
 */
async function scanPorts(host, ports) {
  const results = await Promise.all(ports.map(p => tcpProbe(host, p).then(ok => ok ? p : null)));
  return results.filter(Boolean);
}

/* ============================================================================
   SECTION 2: Firmware Identification — HTTP Header & Banner Grabbing
   ============================================================================
   Performs an HTTP GET request against a device's web interface and inspects
   both the response headers and body for firmware/version strings. This is
   the primary active fingerprinting technique for IoT devices that expose
   an HTTP management interface.
   ========================================================================== */

/**
 * httpHeaderAndBanner — Extracts firmware version hints from HTTP responses.
 *
 * Strategy:
 *   1. Send a plain HTTP GET to the root path (/) of the device.
 *   2. Scan RESPONSE HEADERS for keys containing "firmware", "version",
 *      "build", or "x-device" / "x-firmware" — these are common in IoT
 *      devices that advertise their firmware in custom headers.
 *   3. Scan the first 800 characters of the RESPONSE BODY with a regex
 *      looking for patterns like "firmware: 1.2.3", "version=4.0", etc.
 *   4. Pick a "best guess" firmware string, preferring header hints that
 *      explicitly mention "firmware" over generic "version" hints.
 *
 * @param {string} host - Target hostname or IP.
 * @param {number} port - Target HTTP port.
 * @returns {Promise<Object>} Object with:
 *   - ok {boolean}           - Whether the HTTP request succeeded.
 *   - url {string}           - The URL that was fetched.
 *   - status {number}        - HTTP status code.
 *   - headers {Object}       - All response headers as a plain object.
 *   - bodySample {string}    - First 800 chars of the response body.
 *   - versionHints {Array}   - Body-based version matches (legacy field).
 *   - headerHints {Array}    - Header-based firmware/version matches.
 *   - firmwareGuess {Object} - Single best firmware guess with source info.
 */
async function httpHeaderAndBanner(host, port) {
  const url = `http://${host}:${port}/`;
  try {
    const res = await fetchDevice(url, 3000, 800);

    // Collect headers into a plain object for easy inspection
    const headers = Object.create(null);
    res.headers.forEach((v, k) => (headers[k.toLowerCase()] = v));

    // Read a limited portion of the body to avoid downloading large pages
    const body = res.body;

    // --- Body-based version hints ---
    // Regex matches patterns like "firmware: 2.800.0", "version=1.2.3", etc.
    const versionRegex = /(firmware|fw|build|version)\s*[:=]?\s*([^\s<]{3,40})/gi;
    const bodyHints = [];
    let m;
    while ((m = versionRegex.exec(body)) !== null) {
      bodyHints.push({ key: m[1].toLowerCase(), value: m[2], source: "http-body" });
    }

    // --- Header-based firmware/banner hints ---
    // Many IoT devices include X-Firmware-Version, X-Build, Server, etc.
    const headerHints = [];

    for (const [k, v] of Object.entries(headers)) {
      const key = k.toLowerCase();
      const val = String(v);

      // Capture typical IoT banner patterns in header names
      if (
        key.includes("firmware") ||
        key.includes("version") ||
        key.includes("build") ||
        key.startsWith("x-device") ||
        key.startsWith("x-firmware")
      ) {
        headerHints.push({ key, value: val, source: "http-header" });
      }
    }

    // --- Best-guess firmware selection ---
    // Priority: header with "firmware" > header with "version" > build header > body hint
    const bestHeader =
      headerHints.find((h) => h.key.includes("firmware")) ||
      headerHints.find((h) => h.key.includes("version")) ||
      headerHints.find((h) => h.key.includes("build")) ||
      null;

    const bestBody =
      bodyHints.find((h) => h.key.includes("firmware")) ||
      bodyHints.find((h) => h.key.includes("version")) ||
      bodyHints[0] ||
      null;

    // Prefer header-based hints over body-based hints
    const firmwareGuess =
      bestHeader?.key?.includes("firmware")
        ? { value: bestHeader.value, source: `http-header:${bestHeader.key}` }
        : bestHeader
          ? { value: bestHeader.value, source: `http-header:${bestHeader.key}` }
          : bestBody
            ? { value: bestBody.value, source: `http-body:${bestBody.key}` }
            : null;

    return {
      ok: true,
      url,
      status: res.status,
      headers,
      bodySample: body,

      // Legacy field: body-only version hints (kept for backward compatibility)
      versionHints: bodyHints.map(({ key, value }) => ({ key, value })).slice(0, 10),

      // New fields: header hints and unified firmware guess
      headerHints: headerHints.slice(0, 10),
      firmwareGuess,
    };
  } catch (e) {
    // Return a failure object if the HTTP request fails entirely
    return { ok: false, url, error: String(e) };
  }
}

/* ============================================================================
   SECTION 2b: Default Credential Testing (SIM mode only)
   ============================================================================
   Tests whether a device accepts the default admin:admin credentials via
   HTTP Basic Auth. This is a SAFE, single-attempt check — it does NOT
   brute-force passwords. It only targets the /protected endpoint on
   simulated Docker containers.
   ========================================================================== */

/**
 * tryDefaultBasicAuth — Tests if admin:admin is accepted via HTTP Basic Auth.
 *
 * Sends a single GET request with Basic Auth credentials to the /protected
 * endpoint. If the server responds with 200, the default creds are accepted
 * (a significant security risk). A 401 means the device properly rejects
 * default credentials.
 *
 * @param {string} host - Target hostname or IP.
 * @param {number} port - Target HTTP port.
 * @returns {Promise<Object>} { ok: boolean, evidence: string }
 */
async function tryDefaultBasicAuth(host, port) {
  if (host !== "127.0.0.1") return { ok: null, evidence: "Not tested" };
  // Only try once: admin:admin
  const user = "admin";
  const pass = "admin";

  // Encode credentials as Base64 for the Authorization header
  const token = Buffer.from(`${user}:${pass}`, "utf8").toString("base64");
  const url = `http://${host}:${port}/protected`;

  try {
    const res = await fetchDevice(url, 3000, 0, { Authorization: `Basic ${token}` });

    if (res.status === 200) {
      // Default credentials were accepted — this is a vulnerability
      return { ok: true, evidence: `Basic Auth accepted on ${url} with admin:admin` };
    }

    if (res.status !== 401) return { ok: null, evidence: "Inconclusive response" };
    return { ok: false, evidence: `Default creds rejected (${res.status}) on ${url}` };
  } catch (e) {
    return { ok: null, evidence: "Check failed" };
  }
}

/* ============================================================================
   SECTION 2c: Web Interface Inspection
   ============================================================================
   Crawls common web paths on a device looking for firmware version strings
   in the HTML body. This supplements the root-path banner grab by checking
   additional pages that IoT devices often expose (/about, /status, etc.).
   ========================================================================== */

/**
 * webInterfaceInspection — Crawls common web paths for firmware strings.
 *
 * Iterates over a list of well-known IoT management page paths and applies
 * the same firmware/version regex used in httpHeaderAndBanner(). Returns
 * an array of findings, each containing the path, HTTP status, and any
 * version-related regex matches found in the response body.
 *
 * @param {string} host - Target hostname or IP.
 * @param {number} port - Target HTTP port.
 * @returns {Promise<Array>} Array of { path, status, matches[] } objects.
 */
async function webInterfaceInspection(host, port) {
  const paths = ["/about", "/status", "/system"];

  const results = await Promise.all(paths.map(async (path) => {
    const url = `http://${host}:${port}${path}`;
    try {
      const res = await fetchDevice(url, 2000, 800);
      const text = res.body;
      const fwRegex = /(firmware|fw|build|version)\s*[:=]?\s*([^\s<]{3,40})/gi;
      const matches = [];
      let m;
      while ((m = fwRegex.exec(text)) !== null) {
        matches.push({ key: m[1].toLowerCase(), value: m[2] });
      }
      if (matches.length) return { path, status: res.status, matches: matches.slice(0, 10) };
    } catch { }
    return null;
  }));

  return results.filter(Boolean);
}

/* ============================================================================
   SECTION 2d: Simulated SSDP/UPnP Metadata
   ============================================================================
   Returns hardcoded SSDP/UPnP metadata for simulated lab devices. In sim
   mode, real SSDP multicast discovery does not work against localhost Docker
   containers, so we provide synthetic metadata that mimics what real devices
   would advertise via UPnP.
   ========================================================================== */

/**
 * ssdpMetadataSim — Provides simulated SSDP metadata for known lab devices.
 *
 * @param {string} label - The device label (e.g., "camera1", "plug1").
 * @returns {Object} SSDP metadata with { present, manufacturer, modelName, deviceClass, firmware }.
 */
function ssdpMetadataSim(label) {
  if (label === "camera1") {
    return {
      present: true,
      manufacturer: "Dahua (Simulated)",
      modelName: "IPC Camera (Simulated)",
      deviceClass: "urn:schemas-upnp-org:device:Basic:1",
      firmware: "2.8.0 (Simulated)",
    };
  }
  if (label === "plug1") {
    return {
      present: true,
      manufacturer: "Tuya (Simulated)",
      modelName: "Smart Plug (Simulated)",
      deviceClass: "urn:schemas-upnp-org:device:Basic:1",
      firmware: "1.2.3 (Simulated)",
    };
  }
  if (label === "smartlock1") {
    return {
      present: true,
      manufacturer: "TTLock (Simulated)",
      modelName: "Smart Lock (Simulated)",
      deviceClass: "urn:schemas-upnp-org:device:Basic:1",
      firmware: "3.2.1 (Simulated)",
    };
  }
  // Devices without SSDP metadata (e.g., router, controller) return not-present
  return { present: false };
}

/* ============================================================================
   SECTION 3 & 4: Device Type Identification & Profile Matching
   ============================================================================
   Classifies devices by matching open ports and keyword evidence against
   predefined profiles. Each profile defines:
     - profile:     Human-readable profile name.
     - type:        Canonical device type (Camera, Smart Home Device, etc.).
     - portsAny:    Ports that indicate this device type if any are open.
     - keywordsAny: Keywords to search for in hostnames, headers, SSDP data,
                    body content, etc.

   Scoring: +4 for a port match, +4 for a keyword match.
   Confidence: >= 8 = "high", >= 4 = "medium", otherwise "low".
   ========================================================================== */
const PROFILES = [
  {
    profile: "IP Camera (generic)",
    type: "Camera",
    portsAny: [8554, 8001, 554, 8000, 8899],        // RTSP, ONVIF, streaming ports
    keywordsAny: ["dahua", "onvif", "rtsp", "camera", "ipc"],
  },
  {
    profile: "Smart Plug (generic)",
    type: "Smart Home Device",
    portsAny: [1883],                                 // MQTT broker
    keywordsAny: ["tuya", "plug", "mqtt", "smart"],
  },
  {
    profile: "Smart Lock (generic)",
    type: "Smart Lock",
    portsAny: [8085],                                  // TTLock web management HTTP
    keywordsAny: ["ttlock", "lock", "door", "smart lock", "bluetooth"],
  },
];

/**
 * inferTypeAndProfile — Matches device evidence against known profiles.
 *
 * Builds a "haystack" string from all available evidence (hostname, HTTP
 * server header, SSDP metadata, firmware hints, body text) and scores
 * each profile based on port overlap and keyword presence.
 *
 * @param {Object} evidence - Collected evidence about the device.
 * @param {string}   evidence.hostname        - Resolved or assigned hostname.
 * @param {number[]} evidence.openPorts       - List of open TCP ports.
 * @param {string}   evidence.httpServer      - HTTP Server header value.
 * @param {string}   evidence.ssdpManufacturer - SSDP manufacturer string.
 * @param {string}   evidence.ssdpModel       - SSDP model name.
 * @param {string}   evidence.firmwareHint    - Best firmware guess string.
 * @param {string[]} evidence.textHints       - Additional text clues (body samples).
 * @returns {Object} { deviceType, profile, confidence }
 */
function inferTypeAndProfile(evidence) {
  // Concatenate all text evidence into a single lowercase string for matching
  const haystack = [
    evidence.hostname,
    evidence.httpServer,
    evidence.ssdpManufacturer,
    evidence.ssdpModel,
    evidence.firmwareHint,
    ...(evidence.textHints || []),
  ]
    .filter(Boolean)
    .join(" ")
    .toLowerCase();

  let best = { score: 0, match: null };

  for (const p of PROFILES) {
    let score = 0;

    // +4 if any profile port is found in the device's open ports
    if (p.portsAny.some((pt) => evidence.openPorts.includes(pt))) score += 4;
    // +4 if any profile keyword appears in the evidence haystack
    if (p.keywordsAny.some((k) => haystack.includes(k))) score += 4;

    if (score > best.score) best = { score, match: p };
  }

  // Map numeric score to confidence level
  const confidence =
    best.score >= 8 ? "high" :
      best.score >= 4 ? "medium" :
        "low";

  if (!best.match) {
    return { deviceType: "Unknown", profile: null, confidence: "low" };
  }

  return { deviceType: best.match.type, profile: best.match.profile, confidence };
}

/* ============================================================================
   SECTION 5: Device Fingerprinting (Phase 1.5)
   ============================================================================
   Combines all collected evidence — profiles, SSDP, HTTP headers, body
   content, open ports — into a unified device fingerprint containing:
   vendor, model, firmware version, device type, and confidence score.
   ========================================================================== */

/**
 * pickFirmwareBestGuess — Aggregates firmware hints and picks the best one.
 *
 * Priority order (highest to lowest):
 *   1. HTTP header hints (most reliable — explicit firmware headers)
 *   2. SSDP metadata firmware field
 *   3. HTTP body regex matches
 *   4. Web interface inspection matches
 *
 * @param {Object}  params
 * @param {Object}  params.ssdp    - SSDP metadata object.
 * @param {Object}  params.httpInfo - HTTP banner/header result.
 * @param {Array}   params.webInfo  - Web interface inspection results.
 * @returns {Object} { value: string|null, source: string }
 */
function pickFirmwareBestGuess({ ssdp, httpInfo, webInfo }) {
  // 1) Prefer HTTP header banner hints (most explicit firmware signal)
  if (httpInfo?.ok && Array.isArray(httpInfo.headerHints) && httpInfo.headerHints.length) {
    const best =
      httpInfo.headerHints.find((h) => (h.key || "").includes("firmware")) ||
      httpInfo.headerHints.find((h) => (h.key || "").includes("version")) ||
      httpInfo.headerHints.find((h) => h.key.includes("build"));

    if (best?.value) return { value: best.value, source: `http-header:${best.key}` };
  }

  // 2) SSDP metadata firmware (strong signal from UPnP device description)
  if (ssdp?.present && ssdp.firmware) return { value: ssdp.firmware, source: "ssdp" };

  // 3) HTTP body regex hints (weaker — could match page content noise)
  if (httpInfo?.ok && Array.isArray(httpInfo.versionHints) && httpInfo.versionHints.length) {
    return { value: httpInfo.versionHints[0].value, source: "http-body" };
  }

  // 4) Web inspection hints from crawled pages (weakest signal)
  if (Array.isArray(webInfo) && webInfo.length && webInfo[0].matches?.length) {
    return { value: webInfo[0].matches[0].value, source: `web:${webInfo[0].path}` };
  }

  return { value: null, source: "unknown" };
}

/**
 * normalizeVendor — Cleans up a vendor string (trim whitespace, etc.).
 *
 * @param {string|null} v - Raw vendor string.
 * @returns {string|null} Cleaned vendor string or null.
 */
function normalizeVendor(v) {
  if (!v) return null;
  return String(v).trim();
}

/**
 * fingerprintDevice — Builds a complete device fingerprint from all evidence.
 *
 * Correlates data from profile matching, SSDP, HTTP headers, HTTP body
 * content, and open ports to determine:
 *   - deviceType:  Camera, Smart Home Device, Computer, Unknown
 *   - vendor:      Manufacturer name (from SSDP or heuristic body matching)
 *   - model:       Device model (from SSDP or inferred from port presence)
 *   - firmware:    Best firmware version guess
 *   - confidence:  Fingerprint confidence score (low / medium / high)
 *   - evidence:    Array of human-readable strings explaining each signal
 *
 * Confidence scoring: +2 for known type, +3 for vendor, +2 for model,
 *   +2 for firmware, +1 for any open ports.  >= 8 = high, >= 5 = medium.
 *
 * @param {Object} params
 * @param {string}   params.label     - Device label or hostname.
 * @param {number[]} params.openPorts - Open TCP ports.
 * @param {Object}   params.httpInfo  - HTTP banner/header result.
 * @param {Array}    params.webInfo   - Web interface inspection results.
 * @param {Object}   params.ssdp     - SSDP metadata.
 * @param {Object}   params.match    - Profile match result from inferTypeAndProfile().
 * @returns {Object} Complete fingerprint object.
 */
function fingerprintDevice({ label, openPorts, httpInfo, webInfo, ssdp, match }) {
  const evidence = [];

  // Start with the device type from profile matching
  const deviceType = match?.deviceType || "Unknown";
  if (match?.profile) evidence.push(`profile=${match.profile} (${match.confidence})`);

  // --- Vendor and model extraction ---
  // Primary source: SSDP/UPnP metadata (strongest signal in sim mode)
  let vendor = ssdp?.present ? normalizeVendor(ssdp.manufacturer) : null;
  let model = ssdp?.present ? ssdp.modelName : null;

  if (vendor) evidence.push(`ssdp.manufacturer=${vendor}`);
  if (model) evidence.push(`ssdp.model=${model}`);

  // HTTP Server header as an additional signal
  const serverHeader = httpInfo?.ok ? (httpInfo.headers?.["server"] || null) : null;
  if (serverHeader) evidence.push(`http.server=${serverHeader}`);

  const body = httpInfo?.ok ? (httpInfo.bodySample || "") : "";
  const bodyLower = body.toLowerCase();

  // --- Heuristic vendor fill ---
  // If SSDP didn't provide a vendor, try to infer from HTTP body keywords
  if (!vendor && bodyLower.includes("dahua")) {
    vendor = "Dahua (Heuristic)";
    evidence.push("body contains 'dahua'");
  }
  if (!vendor && bodyLower.includes("tuya")) {
    vendor = "Tuya (Heuristic)";
    evidence.push("body contains 'tuya'");
  }
  if (!vendor && bodyLower.includes("windows")) {
    vendor = "Microsoft (Heuristic)";
    evidence.push("body contains 'windows'");
  }

  // --- Heuristic model fill ---
  // If SSDP didn't provide a model, infer from device type + port presence
  if (!model && deviceType === "Camera" && openPorts.includes(8554)) {
    model = "IP Camera (RTSP-capable)";
    evidence.push("rtsp port present");
  }
  if (!model && deviceType === "Smart Home Device" && openPorts.includes(1883)) {
    model = "Smart Device (MQTT-capable)";
    evidence.push("mqtt port present");
  }

  // --- Firmware best guess ---
  const fw = pickFirmwareBestGuess({ ssdp, httpInfo, webInfo });
  let firmware = fw.value;
  if (firmware) evidence.push(`firmware=${firmware} via ${fw.source}`);

  // --- Confidence scoring ---
  // Each piece of identified information contributes points to the score
  let score = 0;
  if (deviceType !== "Unknown") score += 2;  // Known device type
  if (vendor) score += 3;                     // Identified manufacturer
  if (model) score += 2;                      // Identified model
  if (firmware) score += 2;                   // Identified firmware
  if (openPorts.length) score += 1;           // At least one open port

  const confidence =
    score >= 8 ? "high" :
      score >= 5 ? "medium" :
        "low";

  // Apply fallback values for any unresolved fields
  if (!vendor) vendor = "Unknown";
  if (!model) model = "Unknown";
  if (!firmware) firmware = "Unknown";

  return { deviceType, vendor, model, firmware, confidence, evidence };
}

/* ============================================================================
   Manufacturer Helper (Simulated)
   ============================================================================
   Maps simulated device labels to manufacturer names for the sim lab.
   Used when SSDP/fingerprinting doesn't provide a manufacturer.
   ========================================================================== */

/**
 * manufacturerFromSimLabel — Returns a simulated manufacturer for a device label.
 *
 * @param {string} label - The sim device label (e.g., "camera1").
 * @returns {string} Manufacturer name or "Unknown".
 */
function manufacturerFromSimLabel(label) {
  if (label === "router-gateway") return "TP-Link (Simulated)";
  if (label === "camera1") return "Dahua (Simulated)";
  if (label === "plug1") return "Tuya (Simulated)";
  if (label === "smartlock1") return "TTLock (Simulated)";
  return "Unknown";
}

/* ============================================================================
   SECTION 7: Real LAN Discovery Helpers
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
function getLanIPv4() {
  const nets = os.networkInterfaces();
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
function baseFromIP(ip) {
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
async function pingSweep(baseIP) {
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

function arpScan() {
  return new Promise((resolve) => {
    exec("arp -a", { windowsHide: true }, (err, stdout) => {
      resolve(err ? {} : parseArpTable(stdout));
    });
  });
}

/* ============================================================================
   PHASE 2: Vulnerability Detection (Heuristic / PoC)
   ============================================================================
   This section implements the vulnerability detection pipeline. It examines
   each device for:
     1. Exposed services    — RTSP, ONVIF, MQTT, web admin interfaces
     2. Firmware visibility — whether firmware version could be identified
     3. Weak credentials    — presence of login/admin endpoints (heuristic)
     4. Device-specific risks — e.g., camera with exposed RTSP stream

   Each finding has a severity level (LOW, MEDIUM, HIGH, CRITICAL) and
   a point value used for risk scoring.
   ========================================================================== */

/** Point values for each severity level, used by scoreFindings() */
const SEVERITY_POINTS = { LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };

/**
 * scoreFindings — Sums the severity points across all findings.
 *
 * @param {Array} findings - Array of finding objects, each with a `severity` field.
 * @returns {number} Total risk score.
 */
function scoreFindings(findings) {
  return findings.reduce((sum, f) => sum + (SEVERITY_POINTS[f.severity] || 0), 0);
}

/**
 * detectOpenPorts — Flags security-relevant exposed services.
 *
 * Checks for:
 *   - RTSP (554, 8554):  Camera streaming — may allow unauthenticated video access.
 *   - ONVIF (8000, 8001, 8901): Device control endpoints that could disclose info.
 *   - MQTT (1883):        IoT messaging — attackers can pub/sub if unauthenticated.
 *   - Web admin ports:    Management interfaces that should be access-controlled.
 *
 * @param {Object} params
 * @param {number[]} params.openPorts  - List of open ports.
 * @param {string}   params.deviceType - Identified device type.
 * @returns {Array} Array of finding objects.
 */
function detectOpenPorts({ openPorts, deviceType }) {
  const findings = [];

  // Helper to push a finding with consistent structure
  const add = (id, title, severity, detail, evidence = {}) =>
    findings.push({ id, title, severity, detail, evidence });

  // Open ports indicate possible services. They do not establish access rights.
  if (openPorts.includes(8554) || openPorts.includes(554)) {
    add(
      "EXPOSED_RTSP",
      "Possible camera streaming port is open",
      "HIGH",
      "A port commonly used for RTSP responded. Check whether the camera requires authentication for streaming.",
      { ports: openPorts.filter((p) => p === 8554 || p === 554), deviceType }
    );
  }

  // Potential camera management interface
  if (openPorts.includes(8001) || openPorts.includes(8000) || openPorts.includes(8901)) {
    add(
      "EXPOSED_ONVIF",
      "Possible camera control port is open",
      "MEDIUM",
      "A port used for camera management responded. Without proper authentication, someone could view or change your camera's settings.",
      { ports: openPorts.filter((p) => p === 8001 || p === 8000 || p === 8901), deviceType }
    );
  }

  // Possible MQTT broker
  if (openPorts.includes(1883)) {
    add(
      "EXPOSED_MQTT",
      "Possible MQTT port is open",
      "HIGH",
      "Port 1883 responded. Check whether the broker requires authentication and limits access to messages.",
      { port: 1883, deviceType }
    );
  }

  // Web management interface exposure — admin UI accessible without confirmed auth
  const webPorts = [80, 443, 8080, 8081, 8082, 8085, 8000, 8001];
  const exposedWeb = openPorts.filter((p) => webPorts.includes(p));
  if (exposedWeb.length) {
    add(
      "WEB_ADMIN_EXPOSED",
      "Possible web management port is open",
      "MEDIUM",
      "A port commonly used by web interfaces responded. If it uses a default or weak password, anyone on your network could take control of the device.",
      { ports: exposedWeb, deviceType }
    );
  }

  return findings;
}

/**
 * checkWeakPassword — Detects presence of login/admin endpoints (heuristic).
 *
 * This is a SAFE check that does NOT attempt any brute-force password
 * guessing. It simply probes common login paths (/login, /admin, /signin,
 * /user/login) and flags the device if any of them respond with 200, 401,
 * or 403 — indicating that an authentication interface exists and may be
 * using default or weak credentials.
 *
 * @param {Object} params
 * @param {string} params.host        - Target hostname or IP.
 * @param {number} params.httpPort    - Target HTTP port.
 * @param {string} params.mode        - Scan mode ("sim" or "real").
 * @param {string} params.vendorGuess - Best-guess vendor name.
 * @returns {Promise<Array>} Array of finding objects (0 or 1 entries).
 */
async function checkWeakPassword({ host, httpPort, mode, vendorGuess }) {
  if (!httpPort) return [];

  const candidates = ["/login", "/admin", "/signin", "/user/login"];
  const results = await Promise.all(candidates.map(async (path) => {
    const url = `http://${host}:${httpPort}${path}`;
    try {
      const res = await fetchDevice(url, 2000);
      if (res.status === 200 || res.status === 401 || res.status === 403) {
        return {
          id: "LOGIN_INTERFACE_PRESENT",
          title: "Possible login page found — review password settings",
          severity: "MEDIUM",
          detail:
            "A common login path responded. Many devices come with a default password of 'admin'. Make sure yours has been changed to something strong.",
          evidence: { url, status: res.status, vendorGuess },
        };
      }
    } catch { }
    return null;
  }));

  const found = results.find(r => r !== null);
  return found ? [found] : [];
}

/**
 * detectVulnerabilities — Orchestrates all vulnerability checks for a device.
 *
 * Runs the full vulnerability detection pipeline:
 *   1. Exposed service detection (ports)
 *   2. Firmware identification status
 *   3. Default/weak credential risk (heuristic)
 *   4. Device-specific risk checks (e.g., camera + RTSP)
 *
 * @param {Object} params
 * @param {string}   params.mode      - "sim" or "real".
 * @param {string}   params.host      - Target host.
 * @param {number}   params.httpPort  - HTTP port (or null).
 * @param {number[]} params.openPorts - Open TCP ports.
 * @param {Object}   params.fp        - Device fingerprint.
 * @param {Object}   params.ssdp     - SSDP metadata.
 * @param {Object}   params.httpInfo  - HTTP banner result.
 * @param {Array}    params.webInfo   - Web inspection results.
 * @returns {Promise<Object>} { findings: Array, riskScore: number }
 */
async function detectVulnerabilities({ mode, host, httpPort, openPorts, fp, ssdp, httpInfo, webInfo }) {
  const findings = [];

  // 1) Check for exposed services based on open ports
  findings.push(...detectOpenPorts({ openPorts, deviceType: fp?.deviceType || "Unknown" }));

  // 2) Check firmware identification status (ties into the scanning report)
  const fw = pickFirmwareBestGuess({ ssdp, httpInfo, webInfo });

  if (!fw.value) {
    // Firmware could not be identified — reduces patch visibility
    findings.push({
      id: "FIRMWARE_NOT_IDENTIFIED",
      title: "Device software version could not be read",
      severity: "LOW",
      detail:
        "A.M.N could not detect which software version this device is running. Without knowing this, it cannot check whether the device needs a security update.",
      evidence: { checked: ["http-headers", "http-body", "web-paths", "ssdp"] },
    });
  } else {
    // Firmware was identified — informational finding
    findings.push({
      id: "FIRMWARE_IDENTIFIED",
      title: "Device software version was detected",
      severity: "LOW",
      detail: `A.M.N detected this device's software version as ${fw.value}. Check the SW Health indicator to see if an update is needed.`,
      evidence: { firmware: fw.value, source: fw.source },
    });
  }

  // 3) Check for default/weak credentials risk (heuristic only)
  findings.push(
    ...(await checkWeakPassword({
      host,
      httpPort,
      mode,
      vendorGuess: fp?.vendor || "Unknown",
    }))
  );

  // 4) Device-specific extra risk: camera with exposed RTSP
  if ((fp?.deviceType === "Camera") && (openPorts.includes(8554) || openPorts.includes(554))) {
    findings.push({
      id: "CAMERA_STREAM_RISK",
      title: "Camera video may be viewable without a password",
      severity: "HIGH",
      detail:
        "A possible camera stream port responded. The scan did not verify video access or test stream authentication.",
      evidence: { ports: openPorts.filter((p) => p === 8554 || p === 554) },
    });
  }

  // Calculate total risk score from all findings
  const riskScore = scoreFindings(findings);

  return { findings, riskScore };
}

/* ============================================================================
   SECTION 8: Firmware Health — Semantic Version Parsing & Comparison
   ============================================================================
   Utilities for parsing and comparing semantic version strings (e.g.,
   "2.800.0") so that detected firmware can be compared against known-good
   baselines stored in the FirmwareBaseline table (SQLite).
   ========================================================================== */

/**
 * parseSemverish — Extracts a [major, minor, patch] triple from a version string.
 *
 * Handles non-standard version strings by extracting the first three
 * dot-separated numbers found (e.g., "v2.800.0-beta" -> [2, 800, 0]).
 *
 * @param {string} v - Version string.
 * @returns {number[]|null} [major, minor, patch] or null if unparseable.
 */
function parseSemverish(v) {
  const m = String(v).match(/(\d+)\.(\d+)\.(\d+)/);
  if (!m) return null;
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

/**
 * cmpSemver — Compares two [major, minor, patch] version arrays.
 *
 * @param {number[]} a - First version triple.
 * @param {number[]} b - Second version triple.
 * @returns {number} 1 if a > b, -1 if a < b, 0 if equal.
 */
function cmpSemver(a, b) {
  for (let i = 0; i < 3; i++) {
    if (a[i] > b[i]) return 1;
    if (a[i] < b[i]) return -1;
  }
  return 0;
}

/* ============================================================================
   SECTION 9: Final Risk Scoring — Weighted Points & Traffic-Light Color
   ============================================================================
   Combines three risk factors into a single weighted score:
     - Device type impact:   +3 for high-risk types (Camera, Smart Lock)
     - Software health:      +3 if firmware is outdated or unknown
     - Default password:     +7 if default credentials are accepted

   The total is mapped to a traffic-light color:
     - >= 7 points: RED    (danger)
     - >= 4 points: YELLOW (warning)
     - < 4 points:  GREEN  (all clear)
   ========================================================================== */

/**
 * calculateWeightedPoints — Computes the weighted risk score for a device.
 *
 * @param {Object} params
 * @param {string} params.deviceType         - Device type classification.
 * @param {Object} params.softwareHealth     - Software health assessment object.
 * @param {boolean} params.usesDefaultPassword - Whether default creds were accepted.
 * @returns {number} Weighted risk score.
 */
function calculateWeightedPoints({ deviceType, softwareHealth, usesDefaultPassword }) {
  let points = 0;
  if (deviceType === "Camera" || deviceType === "Smart Lock") points += 3;
  if (softwareHealth?.status === "outdated" || softwareHealth?.status === "unknown") points += 3;
  if (usesDefaultPassword) points += 7;
  return points;
}

/**
 * mapScoreToColor — Maps a numeric risk score to a traffic-light indicator.
 *
 * @param {number} points - Weighted risk score.
 * @returns {Object} { level: string, color: string }
 */
function mapScoreToColor(points) {
  if (points >= 7) return { level: "danger", color: "red" };
  if (points >= 4) return { level: "warning", color: "yellow" };
  return { level: "all_clear", color: "green" };
}

/**
 * computeTrafficLight — Combines weighted-points score with findings severity.
 *
 * Takes whichever is worse: the points-based score or the highest severity
 * finding. Fixes the disconnect where a device with CRITICAL findings could
 * still show SAFE because the points system never looked at findings.
 *
 * @param {number} points   - Weighted risk score from calculateWeightedPoints.
 * @param {Array}  findings - Array of finding objects with a severity field.
 * @returns {Object} { level: string, color: string }
 */
function computeTrafficLight(points, findings) {
  const fromPoints = mapScoreToColor(points);

  const RANK = { all_clear: 0, warning: 1, danger: 2 };
  const sevs = (findings || []).map(f => (f.severity || "").toUpperCase());
  const fromFindings =
    sevs.includes("CRITICAL") ? { level: "danger",    color: "red"    } :
    sevs.includes("HIGH")     ? { level: "warning",   color: "yellow" } :
                                { level: "all_clear",  color: "green"  };

  return RANK[fromFindings.level] > RANK[fromPoints.level] ? fromFindings : fromPoints;
}

/* ============================================================================
   SECTION 11: Real SSDP/UPnP Discovery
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
function ssdpSearch(lanIP, timeoutMs = 3500) {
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
   SECTION 12: UPnP Device Description Fetcher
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
async function fetchSsdpDescription(locationUrl, ip) {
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

/* ============================================================================
   MAIN ROUTE: POST /start
   ============================================================================
   The primary scan endpoint. Accepts a JSON body with { mode: "sim"|"real" }
   and executes the full IoT security scanning pipeline.

   REAL MODE pipeline:
     1. getLanIPv4()   — detect the scanner's own LAN IP
     2. pingSweep()    — ICMP sweep of the /24 subnet
     3. arpScan()      — parse the ARP table for MAC addresses
     4. ssdpSearch()   — multicast UPnP discovery
     5. For each discovered device:
        a. scanPorts()              — TCP port probe
        b. httpHeaderAndBanner()    — HTTP fingerprinting
        c. webInterfaceInspection() — crawl common web paths
        d. inferTypeAndProfile()    — classify device type
        e. fingerprintDevice()      — build complete fingerprint
        f. detectVulnerabilities()  — find security issues
        g. FirmwareBaseline lookup  — compare firmware health
        h. Risk scoring             — weighted score + traffic light
     6. Save each device to SQLite via Device.saveScan

   SIM MODE pipeline:
     Same fingerprinting + vulnerability pipeline, but runs against the
     predefined SIM_DEVICES array (Docker containers on localhost).
     Additionally tests default credentials via tryDefaultBasicAuth().

   Both modes return a JSON response with the scan results and persist
   all device records to SQLite for the dashboard.
   ========================================================================== */
let scanning = false;
router.post("/start", async (req, res) => {
  const mode = req.body?.mode;
  if (mode !== "sim" && mode !== "real") {
    return res.status(400).json({ error: "Mode must be sim or real" });
  }
  if (scanning) return res.status(409).json({ error: "A scan is already running" });
  scanning = true;
  try {
    const devicesOut = [];                 // Accumulates all device records for the response

    // =========================
    // REAL MODE: Full Pipeline
    // =========================
    if (mode === "real") {
      // Step 1: Detect the scanner's own LAN IP to determine the subnet
      const lanIP = getLanIPv4();
      if (!lanIP) {
        return res.status(400).json({
          error: "Could not detect LAN IPv4. Connect to Wi-Fi/Ethernet and try again."
        });
      }

      const baseIP = baseFromIP(lanIP);

      // -- Phase 1: Asset Discovery (run ping sweep, ARP scan, and SSDP in parallel) --
      const [aliveIPs, arpMap, ssdpRaw] = await Promise.all([
        pingSweep(baseIP),    // ICMP sweep: find alive hosts
        arpScan(),            // ARP table: get MAC addresses
        ssdpSearch(lanIP),    // SSDP multicast: find UPnP devices
      ]);

      // SSDP replies are already grouped by IP. Cap devices before fetching any XML.
      const MAX_REAL_HOSTS = 30;
      const localReplies = ssdpRaw.filter(dev => baseFromIP(dev.ip) === baseIP);
      const ssdpDescPromises = localReplies.slice(0, MAX_REAL_HOSTS).map(async (dev) => {
        const urls = [...dev.locations];
        const descriptions = await Promise.all(urls.map((url) => fetchSsdpDescription(url, dev.ip)));
        const best = descriptions.findIndex((d) => d?.friendlyName);
        if (best >= 0) {
          dev.location = urls[best];
          dev.description = descriptions[best];
        }
        return dev;
      });
      const ssdpDevices = await Promise.all(ssdpDescPromises);

      // Build a lookup map: IP -> SSDP device record
      const ssdpMap = {};
      for (const s of ssdpDevices) {
        if (!ssdpMap[s.ip]) ssdpMap[s.ip] = s;
      }

      // Merge discovered IPs: combine ping results with SSDP-only devices
      // (some devices respond to SSDP but not to ICMP ping)
      const rawIPs = [...new Set([...aliveIPs, ...Object.keys(ssdpMap)])];

      // Prioritise SSDP-responding devices (richer metadata), cap total to avoid
      // scanning hundreds of hosts and overwhelming the pipeline.
      const allIPs = [
        ...rawIPs.filter(ip => ssdpMap[ip]),   // SSDP devices first
        ...rawIPs.filter(ip => !ssdpMap[ip]),  // ping-only devices second
      ].slice(0, MAX_REAL_HOSTS);

      // Common IoT ports to probe on real devices
      const REAL_PORTS = [80, 443, 8080, 8443, 554, 1883, 22, 23, 8554, 5000];

      // -- Phase 2: Per-device deep scan (up to 10 hosts concurrently) --
      const DEVICE_CONCURRENCY = 10;
      let devIdx = 0;
      const deviceResultsArr = new Array(allIPs.length);

      async function runDeviceWorker() {
        while (devIdx < allIPs.length) {
          const idx = devIdx++;
          const ip  = allIPs[idx];

          const mac     = arpMap[ip] || null;
          const ssdpDev = ssdpMap[ip] || null;
          const desc    = ssdpDev?.description || null;

          const ssdp = ssdpDev ? {
            present:      true,
            manufacturer: desc?.manufacturer     || null,
            modelName:    desc?.modelName        || null,
            modelNumber:  desc?.modelNumber      || null,
            firmware:     desc?.softwareVersion  || null,
            friendlyName: desc?.friendlyName     || null,
            server:       ssdpDev.server         || null,
            location:     ssdpDev.location       || null,
          } : { present: false };

          // Avoid sending reverse lookups to an external DNS resolver.
          const openPorts = await scanPorts(ip, REAL_PORTS);

          const httpPort = openPorts.find((p) => [80, 8080, 8443, 443].includes(p)) || null;

          const [httpInfo, webInfo] = await Promise.all([
            httpPort ? httpHeaderAndBanner(ip, httpPort) : Promise.resolve({ ok: false }),
            httpPort ? webInterfaceInspection(ip, httpPort) : Promise.resolve([]),
          ]);

          const evidence = {
            hostname: ssdp.friendlyName,
            openPorts,
            httpServer:       httpInfo.ok ? (httpInfo.headers?.["server"] || null) : null,
            ssdpManufacturer: ssdp.present ? ssdp.manufacturer : null,
            ssdpModel:        ssdp.present ? ssdp.modelName    : null,
            firmwareHint:     httpInfo?.firmwareGuess?.value || (ssdp.present ? ssdp.firmware : null),
            textHints:        httpInfo.ok ? [httpInfo.bodySample] : [],
          };

          const match = inferTypeAndProfile(evidence);

          const fp = fingerprintDevice({
            label: ssdp.friendlyName || ip,
            openPorts,
            httpInfo,
            webInfo,
            ssdp,
            match,
          });

          const phase2 = await detectVulnerabilities({
            mode: "real",
            host: ip,
            httpPort,
            openPorts,
            fp,
            ssdp,
            httpInfo,
            webInfo,
          });

          let baseline = null;
          if (fp.vendor !== "Unknown" && fp.model !== "Unknown") {
            baseline = await FirmwareBaseline.findOne({ vendor: fp.vendor, model: fp.model }).lean();
          }

          const softwareHealth = {
            hasBaseline:     Boolean(baseline),
            baselineVendor:  baseline?.vendor || null,
            baselineModel:   baseline?.model  || null,
            minSafeFirmware: baseline?.minSafeFirmware || null,
            latestFirmware:  baseline?.latestFirmware  || null,
            currentFirmware: fp.firmware || "Unknown",
            status:          "unknown",
            reason:          null,
          };

          if (!baseline) {
            softwareHealth.reason = "no baseline entry for vendor+model";
          } else if (!fp.firmware || fp.firmware === "Unknown") {
            softwareHealth.reason = "firmware not identified";
          } else {
            const cur = parseSemverish(fp.firmware);
            const min = parseSemverish(baseline.minSafeFirmware);
            if (!cur || !min) {
              softwareHealth.reason = "firmware format not parseable";
            } else {
              softwareHealth.status = cmpSemver(cur, min) < 0 ? "outdated" : "ok";
              softwareHealth.reason = `compared to minSafeFirmware=${baseline.minSafeFirmware}`;
            }
          }

          const weightedPoints = calculateWeightedPoints({
            deviceType:          fp.deviceType,
            softwareHealth,
            usesDefaultPassword: false,
          });
          const traffic = computeTrafficLight(weightedPoints, phase2.findings);

          // We only have ping or SSDP evidence, not a confirmed gateway address.
          const label = ssdp.friendlyName || ip;

          const deviceRecord = {
            ip,
            mac:          mac || "Unknown",
            label,
            status:       "Online", // Every host here answered ping or SSDP.
            lastSeen:     new Date(),
            manufacturer: fp.vendor,
            deviceFingerprint: fp,
            softwareHealth,
            authEvidence: {
              defaultCredsAccepted: null,
              evidence:   "Not tested in real mode",
              checkedUrl: null,
            },
            riskScoring: {
              points: weightedPoints,
              level:  traffic.level,
              color:  traffic.color,
              breakdown: {
                deviceImpact:     (fp.deviceType === "Camera" || fp.deviceType === "Smart Lock") ? 3 : 0,
                softwareHealth:   (softwareHealth.status === "outdated" || softwareHealth.status === "unknown") ? 3 : 0,
                passwordStrength: 0,
              },
              updatedAt: new Date(),
            },
            vulnerabilityDetection: {
              findings:  phase2.findings,
              riskScore: phase2.riskScore,
              updatedAt: new Date(),
            },
            assetDiscovery: {
              method:       "PingSweep+ARP+SSDP+TCPProbe",
              scannerHost:  lanIP,
              subnet:       `${baseIP}.0/24`,
              checkedPorts: REAL_PORTS,
              openPorts,
            },
            firmwareIdentification: {
              http: httpInfo.ok ? {
                url:           httpInfo.url,
                status:        httpInfo.status,
                headers:       httpInfo.headers,
                versionHints:  httpInfo.versionHints,
                headerHints:   httpInfo.headerHints,
                firmwareGuess: httpInfo.firmwareGuess,
              } : null,
              webInspection: webInfo,
              ssdpMetadata:  ssdp.present ? ssdp : null,
            },
            deviceTypeIdentification: {
              hostnameHint: ssdp.friendlyName || null,
              portHints:    openPorts,
              ssdpHints:    ssdp.present
                ? { manufacturer: ssdp.manufacturer, modelName: ssdp.modelName }
                : null,
            },
            deviceProfileMatching: match,
          };

          deviceResultsArr[idx] = await Device.saveScan(deviceRecord);
        }
      }

      const workers = await Promise.allSettled(
        Array.from({ length: Math.min(DEVICE_CONCURRENCY, allIPs.length) }, () => runDeviceWorker())
      );

      const failed = workers.find(worker => worker.status === "rejected");
      if (failed) throw failed.reason;

      for (const rec of deviceResultsArr) devicesOut.push(rec);

      // Return the complete scan results for the real LAN
      return res.json({
        ...await finishScan(devicesOut, mode),
        scannerHost: lanIP,
        subnet:      `${baseIP}.0/24`,
        ssdpDevicesFound: localReplies.length,
      });
    }

// =========================
// SIM MODE: Docker Lab Targets
// =========================
// Iterates over SIM_DEVICES and runs the same fingerprinting + vulnerability
// pipeline, but connects to Docker containers on localhost instead of real
// LAN devices. Additionally tests default credentials (admin:admin).
for (const d of SIM_DEVICES) {
  // Port scan: check which of the expected ports are actually open on the container
  const openPorts = await scanPorts(d.host, d.ports);

  // The first published port is the simulator web interface.
  const httpPort = d.ports[0];
  if (!openPorts.includes(httpPort)) continue;
  const httpInfo = await httpHeaderAndBanner(d.host, httpPort);
  // A port alone could belong to an unrelated local service. Only trust the lab simulator.
  if (httpInfo.headers?.["x-device-name"] !== (d.deviceName || d.label)) continue;
  const webInfo = await webInterfaceInspection(d.host, httpPort);
  // Get simulated SSDP metadata for this device label
  const ssdp = ssdpMetadataSim(d.label);

  // --- Default credentials check (SIM mode only) ---
  // Tests admin:admin via Basic Auth against the /protected endpoint
  let defaultCreds = { ok: null, evidence: "Not tested" };
  if (mode === "sim" && httpPort) {
    defaultCreds = await tryDefaultBasicAuth(d.host, httpPort);
  }

  // Build evidence object for profile matching (same structure as real mode)
  const evidence = {
    hostname: d.label,
    openPorts,
    httpServer: httpInfo.ok ? httpInfo.headers["server"] : null,
    ssdpManufacturer: ssdp.present ? ssdp.manufacturer : null,
    ssdpModel: ssdp.present ? ssdp.modelName : null,
    firmwareHint: httpInfo?.firmwareGuess?.value || (ssdp.present ? ssdp.firmware : null),
    textHints: httpInfo.ok ? [httpInfo.bodySample] : [],
  };

  // Classify the device type and match against known profiles
  const match = inferTypeAndProfile(evidence);

  // Build the complete device fingerprint
  const fp = fingerprintDevice({
    label: d.label,
    openPorts,
    httpInfo,
    webInfo,
    ssdp,
    match,
  });

  // Phase 2: Run vulnerability detection pipeline
  const phase2 = await detectVulnerabilities({
    mode,
    host: d.host,
    httpPort,
    openPorts,
    fp,
    ssdp,
    httpInfo,
    webInfo,
  });

  // Critical only with proof: the lab device really accepted the default password.
  const login = phase2.findings.find((f) => f.id === "LOGIN_INTERFACE_PRESENT");
  if (defaultCreds.ok && login) {
    login.title = "Default password accepted";
    login.severity = "CRITICAL";
    login.detail = "The scanner signed in with the factory password. Change it now.";
    phase2.riskScore = scoreFindings(phase2.findings);
  }

  // Firmware baseline lookup from SQLite
  let baseline = null;
  if (fp.vendor !== "Unknown" && fp.model !== "Unknown") {
    baseline = await FirmwareBaseline.findOne({
      vendor: fp.vendor,
      model: fp.model,
    }).lean();
  }

  // --- Software Health Assessment ---
  // Build the health object, then determine status by comparing firmware versions
  const softwareHealth = {
    hasBaseline: Boolean(baseline),
    baselineVendor: baseline?.vendor || null,
    baselineModel: baseline?.model || null,
    minSafeFirmware: baseline?.minSafeFirmware || null,
    latestFirmware: baseline?.latestFirmware || null,
    currentFirmware: fp.firmware || "Unknown",
    status: "unknown",
    reason: null,
  };

  if (!baseline) {
    softwareHealth.status = "unknown";
    softwareHealth.reason = "no baseline entry for vendor+model";
  } else if (!fp.firmware || fp.firmware === "Unknown") {
    softwareHealth.status = "unknown";
    softwareHealth.reason = "firmware not identified";
  } else {
    const cur = parseSemverish(fp.firmware);
    const min = parseSemverish(baseline.minSafeFirmware);

    if (!cur || !min) {
      softwareHealth.status = "unknown";
      softwareHealth.reason = "firmware format not parseable";
    } else {
      // Mark as outdated if current firmware is below minimum safe version
      softwareHealth.status = cmpSemver(cur, min) < 0 ? "outdated" : "ok";
      softwareHealth.reason = `compared to minSafeFirmware=${baseline.minSafeFirmware}`;
    }
  }

  // --- Risk Scoring ---
  // Default password acceptance drives +7 points (the biggest single factor)
  const usesDefaultPassword = defaultCreds.ok;

  const weightedPoints = calculateWeightedPoints({
    deviceType: fp.deviceType,
    softwareHealth,
    usesDefaultPassword,
  });

  const traffic = computeTrafficLight(weightedPoints, phase2.findings);

  // --- Build the complete device record for SQLite ---
  const deviceRecord = {
    ip: d.ip,                                    // Simulated IP (not the real localhost)
    mac: d.mac,
    label: d.label + " (Simulated)",
    status: "Online",
    lastSeen: new Date(),
    manufacturer: manufacturerFromSimLabel(d.label),

    deviceFingerprint: fp,

    softwareHealth,

    // Store default credential test results for dashboard display
    authEvidence: {
      defaultCredsAccepted: defaultCreds.ok,
      evidence: defaultCreds.evidence,
      checkedUrl: httpPort ? `http://${d.host}:${httpPort}/protected` : null,
    },

    riskScoring: {
      points: weightedPoints,
      level: traffic.level,
      color: traffic.color,
      breakdown: {
        deviceImpact: (fp.deviceType === "Camera" || fp.deviceType === "Smart Lock") ? 3 : 0,
        softwareHealth: (softwareHealth.status === "outdated" || softwareHealth.status === "unknown") ? 3 : 0,
        passwordStrength: usesDefaultPassword ? 7 : 0,
      },
      updatedAt: new Date(),
    },

    vulnerabilityDetection: {
      findings: phase2.findings,
      riskScore: phase2.riskScore,
      updatedAt: new Date(),
    },

    assetDiscovery: {
      method: "SimulatedTargets+TCPProbe",
      reachableHost: d.host,
      checkedPorts: d.ports,
      openPorts,
    },

    firmwareIdentification: {
      http: httpInfo.ok
        ? {
            url: httpInfo.url,
            status: httpInfo.status,
            headers: httpInfo.headers,
            versionHints: httpInfo.versionHints,
            headerHints: httpInfo.headerHints,
            firmwareGuess: httpInfo.firmwareGuess,
          }
        : null,
      webInspection: webInfo,
      ssdpMetadata: ssdp.present ? ssdp : null,
    },

    deviceTypeIdentification: {
      hostnameHint: d.label,
      portHints: openPorts,
      ssdpHints: ssdp.present ? { manufacturer: ssdp.manufacturer, modelName: ssdp.modelName } : null,
    },

    deviceProfileMatching: match,
  };

  devicesOut.push(await Device.saveScan(deviceRecord));
}

    if (!devicesOut.length) {
      return res.status(503).json({ error: "No lab devices responded. Start the local lab and try again." });
    }

    return res.json(await finishScan(devicesOut, mode));
  } catch (err) {
    console.error("Scanner Error:", err);
    return res.status(500).json({ error: "Internal Scanner Error" });
  } finally {
    scanning = false;
  }
});

/* ============================================================================
   GET /devices — Retrieve Recent Device Records
   ============================================================================
   Returns the 20 most recently updated device records from SQLite,
   sorted by updatedAt descending. Used by the dashboard to display
   the current device inventory.
   ========================================================================== */
  router.get("/devices", async (req, res) => {
    const devices = await Device.find().sort({ updatedAt: -1 }).limit(20);
    res.json(devices);
  });

/* ============================================================================
   POST /add-network — Register a Simulated Gateway Network
   ============================================================================
   Creates (or updates) a simulated gateway network record in SQLite.
   This represents the "Home Gateway" (router) entry that anchors the
   network topology in the dashboard. Uses findOneAndUpdate with upsert
   to ensure idempotency (re-registering the same gateway IP updates
   rather than duplicates).
   ========================================================================== */
router.post("/add-network", async (req, res) => {
  try {
    const gatewayData = {
      name: "Home Gateway (Simulated)",
      ssid: "AMN_Lab_WiFi",
      gatewayIp: "192.0.2.1",
      mac: "00:1A:2B:3C:4D:5E",
      manufacturer: "TP-Link (Simulated)",
      status: "Active"
    };

    // Persist the network record to SQLite (upsert by gateway IP)
    const newNetwork = await Network.findOneAndUpdate(
      { gatewayIp: gatewayData.gatewayIp },
      gatewayData,
      { upsert: true, new: true }
    );

    res.status(201).json({ message: "Network registered", network: newNetwork });
  } catch (err) {
    console.error("addNetwork Error:", err);
    res.status(500).json({ error: "Failed to save network" });
  }
});

/* ============================================================================
   GET /networks — Retrieve All Registered Networks
   ============================================================================
   Returns all network records from SQLite, sorted by creation date
   (newest first). This is the "retrieveHistory()" equivalent — the
   dashboard uses it to populate the network list/selector.
   ========================================================================== */
router.get("/networks", async (req, res) => {
  try {
    const history = await Network.find().sort({ createdAt: -1 });
    res.json(history);
  } catch (err) {
    console.error("retrieveHistory Error:", err);
    res.status(500).json({ error: "Could not fetch network history" });
  }
});

/* ============================================================================
   DELETE /networks/:id — Delete a Network Record
   ============================================================================
   Removes a network record from SQLite by its primary key. This is a
   standard CRUD delete operation used by the dashboard's network
   management UI.
   ========================================================================== */
router.delete("/networks/:id", async (req, res) => {
  try {
    await Network.findByIdAndDelete(req.params.id);
    res.json({ message: "Network deleted successfully" });
  } catch (err) {
    console.error("Delete Error:", err);
    res.status(500).json({ error: "Delete operation failed" });
  }
});

/* ============================================================================
   HELPERS: Alert + Report generation after each scan
   ============================================================================ */

async function finishScan(devices, mode) {
  const failed = new Set();
  function alertFailed(error) {
    console.error("Scan alert error:", error);
    failed.add("alerts");
  }
  await createAlertsFromScan(devices, alertFailed).catch(alertFailed);
  await createReportFromScan(devices, mode).catch(error => {
    console.error("Scan report error:", error);
    failed.add("the report");
  });

  if (failed.size) {
    return { devices, warning: `Devices saved. Could not save ${[...failed].join(" and ")}.` };
  }
  const message = mode === "sim" ? "Simulated Scan Successful"
    : "Real LAN Scan Complete (PingSweep + ARP + SSDP/UPnP + PortScan + HTTP + Fingerprint)";
  return { devices, message };
}

/**
 * createAlertsFromScan(devices, alertFailed)
 * Inspects each scanned device record and creates Alert documents for:
 *   - Default credentials accepted (Critical / Security)
 *   - Critical risk score (Critical / Security)
 *   - High risk score (Warning / Security)
 *   - New device discovered (Info / Network)
 */
async function createAlertsFromScan(devices, alertFailed) {
  for (const d of devices) {
    const label  = d.label || d.ip || "Unknown Device";
    const ip     = d.ip    || "—";

    // Default credentials alert
    if (d.authEvidence?.defaultCredsAccepted) {
      await Alert.create({
        title:    "Default Password Detected",
        message:  `${label} (${ip}) is using factory-default credentials. Change immediately.`,
        severity: "Critical",
        type:     "Security",
        device:   label,
        ip,
      }).catch(alertFailed);
    }

    // Risk-score based alerts
    // mapScoreToColor() returns level: "danger" (>=7 pts) or "warning" (>=4 pts)
    const level = d.riskScoring?.level;
    if (level === "danger") {
      await Alert.create({
        title:    "Critical Risk Device Detected",
        message:  `${label} (${ip}) scored Critical on the risk assessment.`,
        severity: "Critical",
        type:     "Security",
        device:   label,
        ip,
      }).catch(alertFailed);
    } else if (level === "warning") {
      await Alert.create({
        title:    "High Risk Device Detected",
        message:  `${label} (${ip}) scored High on the risk assessment.`,
        severity: "Warning",
        type:     "Security",
        device:   label,
        ip,
      }).catch(alertFailed);
    }

    // New device discovered alert — only create once per IP (no duplicates across scans)
    const alreadyDiscovered = await Alert.existsWithTitleAndIp("Device Discovered", ip)
      .catch(alertFailed);
    if (!alreadyDiscovered) {
      await Alert.create({
        title:    "Device Discovered",
        message:  `${label} (${ip}) was found during the network scan.`,
        severity: "Info",
        type:     "Network",
        device:   label,
        ip,
      }).catch(alertFailed);
    }
  }
}

/**
 * createReportFromScan(devices, mode)
 * Builds a Report record summarising the completed scan:
 * total devices, vulnerability findings broken down by severity.
 */
async function createReportFromScan(devices, mode) {
  const allFindings = [];
  for (const d of devices) {
    const findings = d.vulnerabilityDetection?.findings || [];
    allFindings.push(...findings);
  }

  const counts = { Critical: 0, High: 0, Medium: 0, Low: 0 };
  for (const f of allFindings) {
    const s = (f.severity || f.risk || "").toLowerCase();
    if (s === "critical" || s === "very high") counts.Critical++;
    else if (s === "high") counts.High++;
    else if (s === "low" || s === "info") counts.Low++;
    else counts.Medium++;
  }

  const findings = Object.entries(counts)
    .filter(([, c]) => c > 0)
    .map(([severity, count]) => ({ severity, count }));

  await Report.create({
    title:         mode === "sim" ? "Simulated Lab Scan" : "Real LAN Scan",
    type:          "Full Scan",
    status:        "Completed",
    devicesScanned: devices.length,
    totalFindings:  allFindings.length,
    findings,
  });
}

// Export the router so server.js can mount it (e.g., app.use("/api/scanning", router))
export default router;

// Named exports for unit testing
export { calculateWeightedPoints, mapScoreToColor, computeTrafficLight, inferTypeAndProfile };
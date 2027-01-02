/** TCP and HTTP probes used by the LAN and lab scans. */
import net from "net";
import https from "node:https";

export function deviceUrl(host, port, path = "/") {
  const protocol = port === 443 || port === 8443 ? "https" : "http";
  return `${protocol}://${host}:${port}${path}`;
}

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

async function getHttpsPage(url, signal) {
  if (url.username || url.password) throw new Error("Device URL contains credentials");
  const body = await new Promise((resolve, reject) => {
    https.get(url, {
      signal, agent: false,
      // Home devices use self-signed certificates. We only read public pages and never send a password.
      rejectUnauthorized: false,
      headers: { "User-Agent": "AMN-Scanner/1.0", "Accept-Encoding": "identity" },
    }, resolve).on("error", reject);
  });
  const headers = new Headers();
  for (const [key, value] of Object.entries(body.headers)) {
    if (Array.isArray(value)) {
      for (const item of value) headers.append(key, item);
    } else headers.set(key, value);
  }
  return { status: body.statusCode, headers, body };
}

// Limit bytes while streaming, even for chunked responses.
// Exiting the loop cancels the stream. Status-only probes skip the body entirely.
export async function fetchDevice(url, timeoutMs, limit = 0, headers = {}) {
  const signal = AbortSignal.timeout(timeoutMs);
  const address = new URL(url);
  const res = address.protocol === "https:"
    ? await getHttpsPage(address, signal)
    : await fetch(address, {
        redirect: "manual",
        signal,
        headers: { "User-Agent": "AMN-Scanner/1.0", ...headers },
      });
  const result = { status: res.status, headers: res.headers, body: "" };
  if (!res.body) return result;
  if (!limit || (res.status >= 300 && res.status < 400)) {
    if (res.body.cancel) await res.body.cancel();
    else res.body.destroy();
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
   Asset Discovery Helpers — TCP Port Scanning
   ============================================================================
   These two functions form the port-scanning layer of asset discovery.
   tcpProbe() checks a single host:port, scanPorts() iterates over a list.
   ========================================================================== */

/**
 * tcpProbe — Attempts a TCP connect to a single host:port.
 *
 * Opens a TCP socket and waits for either a successful "connect" event
 * (port is open) or a "timeout" / "error" event. Only a timeout gets one retry.
 *
 * @param {string}  host      - Target hostname or IP address.
 * @param {number}  port      - Target TCP port number.
 * @param {number}  timeoutMs - Max milliseconds per attempt (default 300).
 * @returns {Promise<boolean>} Resolves true if the port is open, false otherwise.
 */
function tcpProbe(host, port, timeoutMs = 300, retry = true) {
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let done = false;

    // Ensure we only resolve once, even if multiple events fire
    const finish = (ok, timedOut = false) => {
      if (done) return;
      done = true;
      socket.destroy();
      resolve(timedOut && retry ? tcpProbe(host, port, timeoutMs, false) : ok);
    };

    socket.setTimeout(timeoutMs);
    socket.once("connect", () => finish(true));   // Port is open
    socket.once("timeout", () => finish(false, true));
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
export async function scanPorts(host, ports) {
  const results = await Promise.all(ports.map(p => tcpProbe(host, p).then(ok => ok ? p : null)));
  return results.filter(Boolean);
}

/* ============================================================================
   Firmware Identification — HTTP Header & Banner Grabbing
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
 *   1. Send an HTTP or HTTPS GET to the root path (/) of the device.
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
export async function httpHeaderAndBanner(host, port) {
  const url = deviceUrl(host, port);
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
   Default Credential Testing (SIM mode only)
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
export async function tryDefaultBasicAuth(host, port) {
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
   Web Interface Inspection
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
export async function webInterfaceInspection(host, port) {
  const paths = ["/about", "/status", "/system"];

  const results = await Promise.all(paths.map(async (path) => {
    const url = deviceUrl(host, port, path);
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

/**
 * @file IoT Device Simulator — Node HTTP Server
 *
 * Simulates a generic IoT device's web interface for testing the A.M.N
 * network scanner. Each Docker container running this server is configured via
 * environment variables to impersonate a specific device (camera, smart plug,
 * router, etc.).
 *
 * The scanner uses three main techniques against this server:
 *   1. HTTP header fingerprinting — reads X-Device-Name, X-Firmware-Version,
 *      and the Server banner header set by setDeviceHeaders().
 *   2. HTML body scraping — parses the root page for vendor/model/firmware text.
 *   3. Default-credential testing — attempts HTTP Basic Auth (e.g. admin:admin)
 *      against the /protected endpoint.
 *
 * Environment variables consumed:
 *   DEVICE_NAME, VENDOR, MODEL, FIRMWARE — device identity shown in headers/HTML
 *   DEFAULT_USER, DEFAULT_PASS             — factory-default credentials
 *   CURRENT_USER, CURRENT_PASS             — active credentials (may differ from
 *                                             defaults to simulate a password change)
 */
import { createServer } from "node:http";

/* =========================
   ENV CONFIGURATION
========================= */

// Device identity — injected by docker-compose environment block.
// These values appear in HTTP response headers and the HTML body so the
// scanner can fingerprint the device type and firmware revision.
const DEVICE_NAME = process.env.DEVICE_NAME || "device";
const VENDOR = process.env.VENDOR || "Generic";
const MODEL = process.env.MODEL || "ModelX";
const FIRMWARE = process.env.FIRMWARE || "0.0.0";

// Factory-default credentials that the scanner will attempt when probing
// the /protected endpoint with HTTP Basic Auth.
const DEFAULT_USER = process.env.DEFAULT_USER || "admin";
const DEFAULT_PASS = process.env.DEFAULT_PASS || "admin";

/*
   CURRENT_USER / CURRENT_PASS
   If different from default → simulates "password changed"
*/
// When CURRENT_USER/CURRENT_PASS differ from DEFAULT_USER/DEFAULT_PASS, the
// scanner's default-credential check should fail, verifying that the scanner
// correctly reports "credentials changed" rather than a false positive.
const CURRENT_USER = process.env.CURRENT_USER || DEFAULT_USER;
const CURRENT_PASS = process.env.CURRENT_PASS || DEFAULT_PASS;

/* =========================
   HELPERS
========================= */

/**
 * Injects custom HTTP response headers that mimic a real IoT device.
 * The scanner's httpHeaderAndBanner() function reads these headers to
 * extract vendor, model, and firmware information for fingerprinting.
 */
function setDeviceHeaders(res) {
  res.setHeader("X-Device-Name", DEVICE_NAME);
  res.setHeader("X-Device-Vendor", VENDOR);
  res.setHeader("X-Device-Model", MODEL);
  res.setHeader("X-Firmware-Version", FIRMWARE);

  // Realistic banner header — many IoT devices embed vendor/model/firmware
  // in the Server header, which the scanner also inspects.
  res.setHeader("Server", `${VENDOR}-${MODEL}/${FIRMWARE}`);
}

/**
 * Decodes an HTTP Basic Authorization header into { user, pass }.
 * Returns null if the header is missing, malformed, or not Basic scheme.
 *
 * The Authorization header format is: "Basic <base64(user:pass)>"
 */
function parseBasicAuth(req) {
  const header = req.headers.authorization;
  if (!header || !header.startsWith("Basic ")) return null;

  try {
    // Strip the "Basic " prefix and decode the base64 payload.
    const base64 = header.replace("Basic ", "").trim();
    const decoded = Buffer.from(base64, "base64").toString("utf8");
    // Split on the first colon — username:password
    const [user, pass] = decoded.split(":");
    return { user, pass };
  } catch {
    return null;
  }
}

/**
 * Enforce HTTP Basic Auth for the simulated protected resource.
 * Compares supplied credentials against CURRENT_USER / CURRENT_PASS.
 * If authentication fails, responds with 401 and a WWW-Authenticate
 * challenge header, which is what the scanner expects when probing
 * for default credentials.
 */
function requireBasicAuth(req, res, next) {
  const creds = parseBasicAuth(req);

  if (
    !creds ||
    creds.user !== CURRENT_USER ||
    creds.pass !== CURRENT_PASS
  ) {
    res.setHeader(
      "WWW-Authenticate",
      'Basic realm="Device Admin", charset="UTF-8"'
    );
    return res.writeHead(401).end("Unauthorized");
  }

  // Credentials match — allow the request to proceed to the route handler.
  next();
}

/* =========================
   ROUTES
========================= */

// The lab image can run offline using only Node's built-in HTTP server.
function escapeHtml(text) {
  return text.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
}

function overview(res) {
  res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" }).end(`
    <html>
      <head><title>${escapeHtml(DEVICE_NAME)}</title></head>
      <body>
        <h1>${escapeHtml(DEVICE_NAME)} Web Interface</h1>
        <p><b>Vendor:</b> ${escapeHtml(VENDOR)}</p>
        <p><b>Model:</b> ${escapeHtml(MODEL)}</p>
        <p><b>Firmware:</b> ${escapeHtml(FIRMWARE)}</p>
        <p>Try <a href="/login">/login</a> or <a href="/protected">/protected</a></p>
      </body>
    </html>
  `);
}

function loginInfo(res) {
  res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" }).end(`
    <html>
      <body>
        <h2>Login Page</h2>
        <p>This device uses HTTP Basic Authentication.</p>
        <p>Protected endpoint: <code>/protected</code></p>
      </body>
    </html>
  `);
}

function protectedInfo(res) {
  res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify({
    ok: true,
    device: DEVICE_NAME,
    vendor: VENDOR,
    model: MODEL,
    firmware: FIRMWARE,
    message: "Authenticated access granted"
  }));
}

const app = createServer((req, res) => {
  if (req.method !== "GET") return res.writeHead(405).end();
  const path = req.url.split("?")[0];
  setDeviceHeaders(res);
  if (path === "/") return overview(res);
  if (path === "/login") return loginInfo(res);
  if (path === "/protected") return requireBasicAuth(req, res, () => protectedInfo(res));
  res.writeHead(404).end();
});

// Listen on port 80 inside the container. docker-compose maps this to a
// unique host port per simulated device (e.g. 8081 for camera1, 8082 for plug1).
const PORT = 80;

app.listen(PORT, () => {
  console.log(`[device-sim] ${DEVICE_NAME} running on port ${PORT}`);
});

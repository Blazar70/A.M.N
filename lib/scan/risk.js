/** Heuristic findings, firmware version comparison and risk scoring. */
import { pickFirmwareBestGuess } from "./identify.js";
import { fetchDevice } from "./probe.js";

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
export function scoreFindings(findings) {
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
export async function detectVulnerabilities({ mode, host, httpPort, openPorts, fp, ssdp, httpInfo, webInfo }) {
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
      title: "Check that this camera's video needs a password",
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
   Firmware Health — Semantic Version Parsing & Comparison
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
export function parseSemverish(v) {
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
export function cmpSemver(a, b) {
  for (let i = 0; i < 3; i++) {
    if (a[i] > b[i]) return 1;
    if (a[i] < b[i]) return -1;
  }
  return 0;
}

/* ============================================================================
   Final Risk Scoring — Weighted Points & Traffic-Light Color
   ============================================================================
   Combines three risk factors into a single weighted score:
     - Device type impact:   +3 for high-risk types (Camera, Smart Lock)
     - Software health:      +3 if firmware is outdated or unknown
     - Default password:     +7 if default credentials are accepted

   The total sets the initial traffic-light color:
     - >= 7 points: RED    (danger)
     - >= 4 points: YELLOW (warning)
     - < 4 points:  GREEN  (all clear)

   Findings can raise the level, and outdated firmware is at least yellow.
   An otherwise green result is gray when type, vendor and firmware health are unknown.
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
export function calculateWeightedPoints({ deviceType, softwareHealth, usesDefaultPassword }) {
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
export function mapScoreToColor(points) {
  if (points >= 7) return { level: "danger", color: "red" };
  if (points >= 4) return { level: "warning", color: "yellow" };
  return { level: "all_clear", color: "green" };
}

/**
 * computeTrafficLight — Combines points, finding severity and device information.
 *
 * Keeps the worse of the points and findings. If the result is all clear,
 * outdated firmware makes it yellow, and missing type, vendor and firmware
 * health make it gray.
 *
 * @param {number} points   - Weighted risk score from calculateWeightedPoints.
 * @param {Array}  findings - Array of finding objects with a severity field.
 * @param {Object} device   - Device type, vendor and software health.
 * @returns {Object} { level: string, color: string }
 */
export function computeTrafficLight(points, findings, { deviceType, vendor, softwareHealth }) {
  const fromPoints = mapScoreToColor(points);

  const RANK = { all_clear: 0, warning: 1, danger: 2 };
  const sevs = (findings || []).map(f => (f.severity || "").toUpperCase());
  const fromFindings =
    sevs.includes("CRITICAL") ? { level: "danger",    color: "red"    } :
    sevs.includes("HIGH")     ? { level: "warning",   color: "yellow" } :
                                { level: "all_clear",  color: "green"  };

  const result = RANK[fromFindings.level] > RANK[fromPoints.level] ? fromFindings : fromPoints;
  if (result.level !== "all_clear") return result;
  if (softwareHealth?.status === "outdated") return { level: "warning", color: "yellow" };
  if (deviceType === "Unknown" && vendor === "Unknown" && softwareHealth?.status === "unknown") {
    return { level: "unknown", color: "gray" };
  }
  return result;
}

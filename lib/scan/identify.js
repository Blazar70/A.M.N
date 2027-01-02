/** Device profiles, firmware hints and fingerprinting. */

/* ============================================================================
   Device Type Identification & Profile Matching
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
export function inferTypeAndProfile(evidence) {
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
   Device Fingerprinting (Phase 1.5)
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
export function pickFirmwareBestGuess({ ssdp, httpInfo, webInfo }) {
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
 *   - vendor:      Manufacturer name (SSDP, MAC address or body keywords)
 *   - model:       Device model (SSDP, mDNS or port presence)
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
 * @param {string}   [params.maker]  - Maker from the MAC address.
 * @param {string}   [params.mdnsModel] - Model advertised over mDNS.
 * @param {Object}   params.match    - Profile match result from inferTypeAndProfile().
 * @returns {Object} Complete fingerprint object.
 */
export function fingerprintDevice({ label, openPorts, httpInfo, webInfo, ssdp, match, maker, mdnsModel }) {
  const evidence = [];

  // Start with the device type from profile matching
  const deviceType = match?.deviceType || "Unknown";
  if (match?.profile) evidence.push(`profile=${match.profile} (${match.confidence})`);

  // --- Vendor and model extraction ---
  // Primary source: SSDP/UPnP metadata (strongest signal in sim mode)
  let vendor = ssdp?.present ? normalizeVendor(ssdp.manufacturer) : null;
  let model = ssdp?.present ? ssdp.modelName : null;

  if (vendor) evidence.push(`ssdp.manufacturer=${vendor}`);
  else if (maker) {
    vendor = maker;
    evidence.push(`MAC address maker=${maker}`);
  }
  if (model) evidence.push(`ssdp.model=${model}`);
  else if (mdnsModel) {
    model = mdnsModel;
    evidence.push(`mdns.model=${model}`);
  }

  // HTTP Server header as an additional signal
  const serverHeader = httpInfo?.ok ? (httpInfo.headers?.["server"] || null) : null;
  if (serverHeader) evidence.push(`http.server=${serverHeader}`);

  const body = httpInfo?.ok ? (httpInfo.bodySample || "") : "";
  const bodyLower = body.toLowerCase();

  // --- Heuristic vendor fill ---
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

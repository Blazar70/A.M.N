/** Scan the simulated IoT devices exposed by the local Docker lab. */
import Device from "../../models/Device.js";
import FirmwareBaseline from "../../models/FirmwareBaseline.js";
import { inferTypeAndProfile, fingerprintDevice } from "./identify.js";
import { scanPorts, httpHeaderAndBanner, webInterfaceInspection, tryDefaultBasicAuth } from "./probe.js";
import { detectVulnerabilities, parseSemverish, cmpSemver, calculateWeightedPoints, computeTrafficLight, scoreFindings } from "./risk.js";
import { finishScan } from "./results.js";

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
   Simulated SSDP/UPnP Metadata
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

// =========================
// SIM MODE: Docker Lab Targets
// =========================
// Iterates over SIM_DEVICES and runs the same fingerprinting + vulnerability
// pipeline, but connects to Docker containers on localhost instead of real
// LAN devices. Additionally tests default credentials (admin:admin).
export async function scanLab(mode) {
  const devicesOut = [];                 // Accumulates all device records for the response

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
      baseline = FirmwareBaseline.lookup(fp.vendor, fp.model);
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

    const traffic = computeTrafficLight(weightedPoints, phase2.findings, {
      deviceType: fp.deviceType, vendor: fp.vendor, softwareHealth,
    });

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

  if (!devicesOut.length) return null;

  return await finishScan(devicesOut, mode);
}

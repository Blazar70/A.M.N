/** Discover, scan and save devices on the local network. */
import os from "node:os";
import Device from "../../models/Device.js";
import FirmwareBaseline from "../../models/FirmwareBaseline.js";
import { inferTypeAndProfile, fingerprintDevice } from "./identify.js";
import { getLanIPv4, baseFromIP, pingSweep, arpScan, filterArpTable, ssdpSearch, fetchSsdpDescription } from "./discovery.js";
import { findMaker, isPrivateMac } from "./makers.js";
import { mdnsSearch } from "./mdns.js";
import { scanPorts, httpHeaderAndBanner, webInterfaceInspection } from "./probe.js";
import { detectVulnerabilities, parseSemverish, cmpSemver, calculateWeightedPoints, computeTrafficLight } from "./risk.js";
import { finishScan } from "./results.js";

export async function scanLan(mode) {
  const devicesOut = [];                 // Accumulates all device records for the response

  // Step 1: Detect the scanner's own LAN IP to determine the subnet
  const interfaces = os.networkInterfaces();
  const lanIP = getLanIPv4(interfaces);
  if (!lanIP) return null;

  const ownMac = Object.values(interfaces).flat().find(net => net?.address === lanIP)?.mac?.toUpperCase();
  const baseIP = baseFromIP(lanIP);

  const [aliveIPs, ssdpRaw, mdns] = await Promise.all([
    pingSweep(baseIP),
    ssdpSearch(lanIP),
    mdnsSearch(lanIP),
  ]);
  // The sweep populates ARP even for devices that ignore ping.
  let arpMap = filterArpTable(await arpScan(), baseIP);
  // Windows lists a device that just left for up to about 8 seconds. Look again after that.
  if (Object.keys(arpMap).some(ip => !aliveIPs.includes(ip))) {
    await new Promise(resolve => setTimeout(resolve, 7000));
    arpMap = filterArpTable(await arpScan(), baseIP);
  }

  // SSDP replies are already grouped by IP. Cap devices before fetching any XML.
  const MAX_REAL_HOSTS = 30;
  const localReplies = ssdpRaw.filter(dev => baseFromIP(dev.ip) === baseIP);
  const ssdpDescPromises = localReplies.slice(0, MAX_REAL_HOSTS).map(async (dev) => {
    const urls = [...dev.locations];
    const descriptions = await Promise.all(urls.map((url) => fetchSsdpDescription(url, dev.ip)));
    let best = descriptions.findIndex((d) => d?.friendlyName);
    if (best < 0) best = descriptions.findIndex(d => d?.manufacturer || d?.modelName);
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

  // Keep SSDP devices first, then ping replies, then ARP-only entries.
  const allIPs = [...new Set([...Object.keys(ssdpMap), ...aliveIPs, ...Object.keys(arpMap)])]
    .slice(0, MAX_REAL_HOSTS);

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

      const mac     = ip === lanIP ? ownMac : arpMap[ip];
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
      const advertised = mdns.get(ip);
      const label = ssdp.friendlyName || advertised?.name || (ip === lanIP ? "This computer" : ip);
      const fp = fingerprintDevice({
        label,
        maker: findMaker(mac),
        mdnsModel: advertised?.model,
        openPorts,
        httpInfo,
        webInfo,
        ssdp,
        match,
      });
      if (isPrivateMac(mac)) fp.privateMac = true;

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
        baseline = FirmwareBaseline.lookup(fp.vendor, fp.model);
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
      const traffic = computeTrafficLight(weightedPoints, phase2.findings, {
        deviceType: fp.deviceType, softwareHealth,
      });

      const deviceRecord = {
        ip,
        mac:          mac || "Unknown",
        label,
        status:       "Online",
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
          method:       "PingSweep+ARP+SSDP+mDNS+TCPProbe",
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
  return {
    ...await finishScan(devicesOut, mode),
    scannerHost: lanIP,
    subnet:      `${baseIP}.0/24`,
    ssdpDevicesFound: localReplies.length,
  };
}

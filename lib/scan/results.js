/** Save the completed scan before creating alerts and a report. */
import Alert from "../../models/Alert.js";
import Device from "../../models/Device.js";
import Report from "../../models/Report.js";

export async function finishScan(records, mode, partial = false) {
  const result = Device.saveScan(records, partial);
  if (!result.devices.length) return result;
  const failed = new Set();
  function alertFailed(error) {
    console.error("Scan alert error:", error);
    failed.add("alerts");
  }
  await createAlertsFromScan(result, alertFailed).catch(alertFailed);
  await createReportFromScan(result.devices, mode).catch(error => {
    console.error("Scan report error:", error);
    failed.add("the report");
  });

  if (failed.size) {
    return { ...result, warning: `Devices saved. Could not save ${[...failed].join(" and ")}.` };
  }
  const message = mode === "sim" ? "Simulated Scan Successful"
    : "Real LAN Scan Complete (PingSweep + ARP + SSDP/UPnP + PortScan + HTTP + Fingerprint)";
  return { ...result, message };
}

async function createAlertsFromScan({ devices, firstScan, changes }, alertFailed) {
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

    if (firstScan) {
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

  for (const { type, label, ip, port } of changes) {
    if (type === "new") {
      await Alert.create({
        title: "New Device on Your Network",
        message: `${label} (${ip}) joined your network. Check that you know this device. A phone with a private address can show up as new.`,
        severity: "Warning", type: "Network", device: label, ip,
      }).catch(alertFailed);
    } else if (type === "port-open") {
      await Alert.create({
        title: "New Open Port",
        message: `${label} (${ip}): port ${port} is now open.`,
        severity: "Warning", type: "Security", device: label, ip,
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

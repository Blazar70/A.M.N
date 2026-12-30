/**
 * models/Device.js — Prisma Adapter for IoT Devices
 *
 * Scalar fields map to typed Prisma columns; nested scan data maps to
 * Json columns defined in schema.prisma. Unknown fields are silently dropped.
 */

import prisma from "../lib/prisma.js";

// Fields stored as scalar columns in SQLite
const SCALAR_FIELDS = new Set([
  "ip", "mac", "label", "manufacturer", "lastSeen", "status",
]);

// Fields stored as Json columns in SQLite
const JSON_FIELDS = new Set([
  "deviceFingerprint", "softwareHealth", "authEvidence", "riskScoring",
  "vulnerabilityDetection", "assetDiscovery", "firmwareIdentification",
  "deviceTypeIdentification", "deviceProfileMatching", "networkInfo",
]);

/**
 * mapData(data) — Filter a raw scanning record down to the fields Prisma knows.
 * Scalar and JSON fields are kept; anything else is dropped.
 */
function mapData(data) {
  const mapped = {};
  for (const [k, v] of Object.entries(data)) {
    if (SCALAR_FIELDS.has(k) || JSON_FIELDS.has(k)) {
      mapped[k] = v;
    }
  }
  return mapped;
}

const Device = {
  // Both scan modes and finding edits serialize their read/write pairs in SQLite.
  async saveScan(record) {
    return prisma.$transaction(async (tx) => {
      const where = { ip: record.ip };
      const previous = await tx.device.findUnique({ where });
      const data = mapData(record);
      const changedMac = previous?.mac && previous.mac !== "Unknown" &&
        data.mac && data.mac !== "Unknown" && previous.mac !== data.mac;

      data.labelEdited = !changedMac && Boolean(previous?.labelEdited);
      if (data.labelEdited) data.label = previous.label;
      if (changedMac) {
        for (const field of JSON_FIELDS) data[field] ??= null;
      }

      // Keep new evidence. Only an explicit Ignore survives rediscovery.
      const oldFindings = previous?.vulnerabilityDetection?.findings;
      const ignored = new Set();
      if (!changedMac && Array.isArray(oldFindings)) {
        for (const f of oldFindings) if (f.status === "Ignored") ignored.add(f.id);
      }
      if (Array.isArray(data.vulnerabilityDetection?.findings)) {
        data.vulnerabilityDetection = {
          ...data.vulnerabilityDetection,
          findings: data.vulnerabilityDetection.findings.map(f => ({
            ...f, status: ignored.has(f.id) ? "Ignored" : "Open",
          })),
        };
      }
      return tx.device.upsert({ where, update: data, create: data });
    });
  },

  async setFindingStatus(id, findingId, status) {
    return prisma.$transaction(async (tx) => {
      const device = await tx.device.findUnique({ where: { id } });
      if (!device) return "Device not found";

      const vulnerabilityDetection = device.vulnerabilityDetection;
      const findings = vulnerabilityDetection?.findings;
      const finding = Array.isArray(findings) && findings.find(f => f.id === findingId);
      if (!finding) return "Finding not found";

      finding.status = status;
      await tx.device.update({ where: { id }, data: { vulnerabilityDetection } });
    });
  },

  /**
   * find() — Returns a chainable thenable builder.
   * Supports: .sort({ field: -1 }).limit(n).
   *
   * Usage:
   *   await Device.find().sort({ updatedAt: -1 }).limit(20)
   *   await Device.find().sort({ updatedAt: -1, createdAt: -1 })
   */
  find() {
    let _orderBy = [];
    let _take    = undefined;

    const builder = {
      sort(sortObj) {
        _orderBy = Object.entries(sortObj).map(([k, v]) => ({
          [k]: v === -1 ? "desc" : "asc",
        }));
        return builder;
      },
      limit(n) {
        _take = n;
        return builder;
      },
      then(resolve, reject) {
        return prisma.device
          .findMany({ orderBy: _orderBy.length ? _orderBy : undefined, take: _take })
          .then(resolve, reject);
      },
      catch(reject) {
        return this.then(undefined, reject);
      },
    };
    return builder;
  },
};

export default Device;

/**
 * models/Network.js — Prisma Adapter for Networks
 *
 * Prisma adapter for networks.
 * Exposes an adapter API so that routes/scanning.js and routes/networks.js
 * require zero changes.
 *
 * Adapter shims:
 *   - findOneAndUpdate(filter, data, { upsert }) → prisma.network.upsert (keyed by gatewayIp)
 *   - find().sort({...})                         → chainable thenable builder
 *   - findByIdAndDelete(id)                      → prisma.network.delete
 */

import prisma from "../lib/prisma.js";

// Fields defined as typed columns in schema.prisma
const KNOWN_FIELDS = new Set([
  "name", "ssid", "gatewayIp", "mac", "manufacturer", "status",
]);

/** Filter data down to fields Prisma knows about. */
function mapData(data) {
  const mapped = {};
  for (const [k, v] of Object.entries(data)) {
    if (KNOWN_FIELDS.has(k)) mapped[k] = v;
  }
  return mapped;
}

const Network = {
  /**
   * findOneAndUpdate(filter, data, options)
   * Upserts by gatewayIp — the natural unique key for a network gateway.
   */
  async findOneAndUpdate(filter, data, options = {}) {
    const mapped = mapData(data);
    const gatewayIp = filter.gatewayIp || mapped.gatewayIp;
    if (options.upsert) {
      return prisma.network.upsert({
        where:  { gatewayIp },
        update: mapped,
        create: { gatewayIp, ...mapped },
      });
    }
    return prisma.network.update({ where: { gatewayIp }, data: mapped });
  },

  /**
   * find() — Chainable thenable builder.
   *
   * Usage:
   *   await Network.find().sort({ createdAt: -1 })
   */
  find() {
    let _orderBy = [];

    const builder = {
      sort(sortObj) {
        _orderBy = Object.entries(sortObj).map(([k, v]) => ({
          [k]: v === -1 ? "desc" : "asc",
        }));
        return builder;
      },
      then(resolve, reject) {
        return prisma.network
          .findMany({ orderBy: _orderBy.length ? _orderBy : undefined })
          .then(resolve, reject);
      },
      catch(reject) {
        return this.then(undefined, reject);
      },
    };
    return builder;
  },

  /**
   * findByIdAndDelete(id) — Delete a network record by its primary key.
   */
  async findByIdAndDelete(id) {
    return prisma.network.delete({ where: { id } });
  },
};

export default Network;

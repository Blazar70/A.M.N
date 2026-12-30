/**
 * models/Alert.js — Prisma Adapter for Alerts
 *
 * Provides a simple interface for creating and querying alert records.
 * Used by routes/alerts.js (CRUD) and routes/scanning.js (auto-creation).
 */

import prisma from "../lib/prisma.js";

const Alert = {
  /** Create a new alert record. */
  async create(data) {
    return prisma.alert.create({ data });
  },

  /**
   * find() — Chainable thenable builder.
   * Usage: await Alert.find().sort({ timestamp: -1 })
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
        return prisma.alert
          .findMany({ orderBy: _orderBy.length ? _orderBy : undefined })
          .then(resolve, reject);
      },
      catch(reject) { return this.then(undefined, reject); },
    };
    return builder;
  },

  /** Update the status of a single alert by ID. */
  async findByIdAndUpdate(id, data) {
    return prisma.alert.update({ where: { id }, data });
  },

  /** Returns true if an alert with the given title and ip already exists. */
  async existsWithTitleAndIp(title, ip) {
    const found = await prisma.alert.findFirst({ where: { title, ip } });
    return Boolean(found);
  },
};

export default Alert;

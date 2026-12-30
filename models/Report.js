/**
 * models/Report.js — Prisma Adapter for Reports
 *
 * Provides create and query methods for scan report records.
 * Used by routes/reports.js.
 */

import prisma from "../lib/prisma.js";

const Report = {
  /** Create a new report record. */
  async create(data) {
    for (let attempt = 0; ; attempt++) {
      try {
        return await prisma.$transaction(async (tx) => {
          const { _max } = await tx.report.aggregate({ _max: { reportNumber: true } });
          return tx.report.create({
            data: { ...data, reportNumber: (_max.reportNumber ?? 0) + 1 },
          });
        });
      } catch (err) {
        // Another writer may have claimed this number. Re-read the max on retry.
        if (err.code !== "P2002" || attempt >= 2) throw err;
      }
    }
  },

  /**
   * find() — Chainable thenable builder.
   * Usage: await Report.find().sort({ generatedAt: -1 })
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
        return prisma.report
          .findMany({ orderBy: _orderBy.length ? _orderBy : undefined })
          .then(resolve, reject);
      },
      catch(reject) { return this.then(undefined, reject); },
    };
    return builder;
  },
};

export default Report;

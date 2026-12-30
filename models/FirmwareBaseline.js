/**
 * models/FirmwareBaseline.js — Prisma Adapter for Firmware Baselines
 *
 * Prisma adapter for firmware baselines.
 * Exposes an adapter API so that routes/scanning.js requires zero changes.
 *
 * Adapter shims:
 *   - findOne({ vendor, model }).lean() → prisma.firmwareBaseline.findFirst + lean() no-op
 *   - findOneAndUpdate({ vendor, model }, data, { upsert }) → prisma.firmwareBaseline.upsert
 *     (used in the commented-out seedBaselines() in server.js)
 */

import prisma from "../lib/prisma.js";

const FirmwareBaseline = {
  /**
   * findOne(filter) — Find a baseline by vendor + model.
   * Returns a thenable with a .lean() no-op (Prisma always returns plain objects).
   *
   * Usage (from scanning.js):
   *   const baseline = await FirmwareBaseline.findOne({ vendor, model }).lean();
   */
  findOne(filter) {
    const promise = prisma.firmwareBaseline.findFirst({
      where: { vendor: filter.vendor, model: filter.model },
    });
    return {
      lean()               { return promise; },
      then(resolve, reject) { return promise.then(resolve, reject); },
      catch(reject)         { return promise.catch(reject); },
    };
  },

  /**
   * findOneAndUpdate(filter, data, options)
   * Upserts a firmware baseline record keyed by the unique (vendor, model) pair.
   * Used by the seedBaselines() function in server.js.
   */
  async findOneAndUpdate(filter, data, options = {}) {
    const { vendor, model, ...rest } = { ...filter, ...data };
    if (options.upsert) {
      return prisma.firmwareBaseline.upsert({
        where:  { vendor_model: { vendor, model } },
        update: rest,
        create: { vendor, model, ...rest },
      });
    }
    return prisma.firmwareBaseline.update({
      where: { vendor_model: { vendor, model } },
      data:  rest,
    });
  },
};

export default FirmwareBaseline;

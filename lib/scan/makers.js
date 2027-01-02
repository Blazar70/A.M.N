import { readFileSync } from "node:fs";

let makers;

function macDigits(mac) {
  const digits = mac?.replace(/[:-]/g, "").toUpperCase();
  return /^[0-9A-F]{12}$/.test(digits) ? digits : null;
}

export function isPrivateMac(mac) {
  const digits = macDigits(mac);
  return Boolean(digits && (parseInt(digits.slice(0, 2), 16) & 3) === 2);
}

export function findMaker(mac) {
  const digits = macDigits(mac);
  if (!digits || digits === "000000000000" || (parseInt(digits.slice(0, 2), 16) & 3)) return null;

  if (!makers) {
    const text = readFileSync(new URL("./makers.txt", import.meta.url), "utf8");
    makers = new Map();
    for (const line of text.split(/\r?\n/)) {
      if (!line || line.startsWith("#")) continue;
      const [prefix, maker] = line.split("\t");
      makers.set(prefix, maker);
    }
  }
  return makers.get(digits.slice(0, 9)) || makers.get(digits.slice(0, 7)) ||
    makers.get(digits.slice(0, 6)) || null;
}

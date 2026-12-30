/**
 * middleware/localOnly.js — Access control for an app without accounts
 *
 * A.M.N has no login, because only the person at this computer can reach it.
 * The server listens on 127.0.0.1, which keeps other devices out. These checks
 * keep out the other route in: a website open in the same browser.
 *
 * localHostOnly  — the address in the request must be this computer. Stops DNS
 *                  rebinding, where a site points its own name at 127.0.0.1.
 * sameOriginOnly — API calls must come from A.M.N's own pages, so another site
 *                  or another local app cannot start scans or change data.
 */

const LOCAL_HOST = /^(localhost|127\.0\.0\.1)(:\d{1,5})?$/i;
const LOOPBACK = new Set(["127.0.0.1", "::1", "::ffff:127.0.0.1"]);

const refuse = (res) => res.status(403).json({ error: "Only available from A.M.N on this computer" });

export function localHostOnly(req, res, next) {
  if (!LOOPBACK.has(req.socket.remoteAddress) || !LOCAL_HOST.test(req.headers.host ?? "")) return refuse(res);
  next();
}

export function sameOriginOnly(req, res, next) {
  const { origin, host } = req.headers;
  const site = req.headers["sec-fetch-site"]; // set by the browser; pages cannot fake it
  if (origin !== undefined && origin.toLowerCase() !== `http://${host.toLowerCase()}`) return refuse(res);
  if (site !== undefined && site !== "same-origin" && site !== "none") return refuse(res);
  next();
}

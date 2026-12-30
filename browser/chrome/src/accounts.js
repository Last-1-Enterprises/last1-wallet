// The list of accounts the person sent from their iPhone: sites, usernames
// and relay addresses. Never a password or a two-factor secret.

/** Same rule as PasswordVault.host: "www.Amazon.com" is amazon.com. */
export function normalHost(host) {
  return String(host || "").toLowerCase().replace(/^www\./, "").replace(/\.$/, "");
}

/** Same rule as PasswordVault.matches: a site's logins fit its subdomains. */
export function matches(site, host) {
  return Boolean(site) && (site === host || host.endsWith(`.${site}`));
}

const text = (value, max) => (typeof value === "string" ? value.slice(0, max) : "");
const rows = (value) => (Array.isArray(value) ? value.filter((row) => row && typeof row === "object") : []);

/** Keeps only the fields shown here, so nothing else the phone sends is stored. */
export function cleanList(reply) {
  const logins = rows(reply.logins)
    .map((row) => ({ site: normalHost(text(row.site, 253)), username: text(row.username, 256), code: row.code === true }))
    .filter((row) => row.site);
  const relays = rows(reply.relays)
    .map((row) => ({ address: text(row.address, 320), title: text(row.title, 120), site: normalHost(text(row.site, 253)), on: row.on === true }))
    .filter((row) => row.address.includes("@"));
  return { logins, relays, total: Number.isInteger(reply.total) ? Math.max(reply.total, logins.length) : logins.length };
}

export function loginsFor(list, rawHost) {
  const host = normalHost(rawHost);
  return (list?.logins || []).filter((login) => matches(login.site, host));
}

export function hasCodeFor(list, host) {
  return loginsFor(list, host).some((login) => login.code);
}

/** The list with this login in it. */
export function withLogin(list, rawHost, username) {
  if (loginsFor(list, rawHost).some((login) => login.username === username)) return list;
  return { ...list, logins: [{ site: normalHost(rawHost), username, code: false }, ...list.logins], total: list.total + 1 };
}

/** Logins and relay addresses by site, A to Z, like the wallet's Accounts tab. */
export function bySite(list, search = "") {
  const sites = new Map();
  const at = (site) => sites.get(site) || sites.set(site, { site, logins: [], relays: [] }).get(site);
  for (const login of list?.logins || []) at(login.site).logins.push(login);
  for (const relay of list?.relays || []) {
    const parent = [...sites.keys()].find((site) => matches(site, relay.site));
    at(parent || relay.site).relays.push(relay);
  }
  const wanted = search.trim().toLowerCase();
  const found = ({ site, logins, relays }) => !wanted || site.includes(wanted)
    || logins.some((login) => login.username.toLowerCase().includes(wanted))
    || relays.some((relay) => `${relay.address} ${relay.title}`.toLowerCase().includes(wanted));
  // Relay addresses made for no site come last.
  return [...sites.values()].filter(found).sort((a, b) => !a.site - !b.site || a.site.localeCompare(b.site));
}

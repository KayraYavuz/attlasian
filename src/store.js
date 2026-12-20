// Forge KVS storage: config, scan results, agent sessions, approvals, audit log.
// No secret or work item text is stored, only findings (rule, location, a ≤90-character sample) and decisions.
import { kvs, WhereConditions } from "@forge/kvs";
import { DEFAULT_ZONES, parseZones } from "./core/gate.js";

export const DEFAULT_CONFIG = {
  zonesText: Object.fromEntries(Object.entries(DEFAULT_ZONES).map(([z, v]) => [z, Array.isArray(v) ? v.join("\n") : v])),
  sensitiveLabels: "confidential\nsecurity\nhr\nlegal\ncustomer-data\npii",
  autoLabel: true,
  autoComment: true,
  // Teamwork Graph objects are visible to the whole workspace, so publishing findings is off until an admin turns it on.
  graphSync: false,
};
const ISSUE_LOG_MAX = 25;
const SESSION_STEPS_MAX = 40;
export const APPROVAL_TTL_MS = 30 * 60 * 1000;
// Storage expiry (KVS TTL; Forge deletes expired keys within about 48 hours). Nothing is kept forever.
const DAYS = (value) => ({ ttl: { unit: "DAYS", value } });
const AUDIT_TTL = DAYS(90);
const SCAN_TTL = DAYS(90);
const SESSION_TTL = DAYS(30);
const APPROVAL_TTL = DAYS(1);
// A revision claim older than this belongs to a call that died between its claim and its write.
const STALE_CLAIM_MS = 30 * 1000;

/** KVS keys allow [a-zA-Z0-9:._ -#]; anything an agent sends is reduced to that and capped. */
export const safeId = (s, max = 64) => String(s ?? "").replace(/[^a-zA-Z0-9._-]/g, "_").slice(0, max) || "default";

export async function getConfig() {
  const stored = (await kvs.get("config")) || {};
  const cfg = { ...DEFAULT_CONFIG, ...stored, zonesText: { ...DEFAULT_CONFIG.zonesText, ...(stored.zonesText || {}) } };
  return {
    ...cfg,
    zones: parseZones(cfg.zonesText),
    sensitiveLabelList: String(cfg.sensitiveLabels).split(/[\n,]/).map((s) => s.trim()).filter(Boolean),
  };
}

export async function saveConfig(input) {
  const cur = await getConfig();
  const next = {
    zonesText: { ...cur.zonesText, ...(input.zonesText || {}) },
    sensitiveLabels: input.sensitiveLabels ?? cur.sensitiveLabels,
    autoLabel: Boolean(input.autoLabel ?? cur.autoLabel),
    autoComment: Boolean(input.autoComment ?? cur.autoComment),
    graphSync: Boolean(input.graphSync ?? cur.graphSync),
  };
  await kvs.set("config", next);
  return getConfig();
}

export const getScan = (issueKey) => kvs.get(`scan:${safeId(issueKey)}`);
export const setScan = (issueKey, scan) => kvs.set(`scan:${safeId(issueKey)}`, scan, SCAN_TTL);

const sessionKey = (accountId, sessionId) => `session:${safeId(accountId, 128)}:${safeId(sessionId)}`;
export async function getSession(accountId, sessionId) {
  return (await kvs.get(sessionKey(accountId, sessionId))) || { flags: [], steps: [], issueKeys: [], rev: 0, createdAt: Date.now() };
}
export async function saveSession(accountId, sessionId, session) {
  const s = { ...session, steps: (session.steps || []).slice(-SESSION_STEPS_MAX), updatedAt: Date.now() };
  await kvs.set(sessionKey(accountId, sessionId), s, SESSION_TTL);
  return s;
}

/**
 * Optimistic concurrency for sessions: before writing revision `rev`, claim it with FAIL_IF_EXISTS. Only one caller can
 * claim a revision, so two parallel steps cannot both build on the same session state.
 * Returns "claimed", "taken" (someone else is writing it: re-read and decide again) or "stale" (its writer died: skip it).
 */
export async function claimRevision(accountId, sessionId, rev) {
  const key = `sessionrev:${safeId(accountId, 128)}:${safeId(sessionId)}:${rev}`;
  try {
    await kvs.set(key, { ts: Date.now() }, { keyPolicy: "FAIL_IF_EXISTS", ...DAYS(1) });
    return "claimed";
  } catch {
    const held = await kvs.get(key).catch(() => null);
    return held?.ts && Date.now() - held.ts > STALE_CLAIM_MS ? "stale" : "taken";
  }
}
export const deleteKey = (key) => kvs.delete(key);

export async function listByPrefix(prefix, limit = 50) {
  const out = [];
  let cursor;
  do {
    let q = kvs.query().where("key", WhereConditions.beginsWith(prefix)).limit(Math.min(limit - out.length, 50));
    if (cursor) q = q.cursor(cursor);
    const page = await q.getMany();
    out.push(...page.results);
    cursor = page.nextCursor;
  } while (cursor && out.length < limit);
  return out;
}

export async function getApproval(id) {
  return kvs.get(`approval:${safeId(id, 80)}`);
}
export async function setApproval(id, approval) {
  await kvs.set(`approval:${safeId(id, 80)}`, approval, APPROVAL_TTL);
  return approval;
}

/** Append to the work item's log (newest first) and the site-wide audit log. */
export async function logEvent(event) {
  const e = { ts: Date.now(), ...event };
  // Reverse timestamp: key order is newest first.
  const rev = String(9_999_999_999_999 - e.ts).padStart(13, "0");
  await kvs.set(`audit:${rev}:${Math.random().toString(36).slice(2, 8)}`, e, AUDIT_TTL);
  if (e.issueKey) {
    const key = `issuelog:${safeId(e.issueKey)}`;
    const log = (await kvs.get(key)) || [];
    await kvs.set(key, [e, ...log].slice(0, ISSUE_LOG_MAX), AUDIT_TTL);
  }
  return e;
}

export async function recentAudit(limit = 50) {
  return (await listByPrefix("audit:", limit)).map((r) => r.value).sort((a, b) => b.ts - a.ts);
}
export async function issueLog(issueKey) {
  return (await kvs.get(`issuelog:${safeId(issueKey)}`)) || [];
}

/** Teamwork Graph connection (set by the connector's onConnectionChange) and the last sync result. */
export const getGraphState = () => kvs.get("twg:state");
export const setGraphState = (v) => (v ? kvs.set("twg:state", v) : kvs.delete("twg:state"));

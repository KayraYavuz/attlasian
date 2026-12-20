// The rule of two for agent sessions, ported from AgentFlick's gate (agentflick/inference/engine.py, Apache-2.0).
//
// A session may combine at most two of: reading untrusted content, touching sensitive data, sending data out.
// The step that would add the third flag is refused before it runs. Flags only go up during a task: a lying or hijacked
// agent can make its own session stricter, never looser. Only a human (issue panel or admin page) lowers them.
// Pure JavaScript, no Forge imports.

export const FLAGS = ["untrusted", "sensitive", "egress"];

// What a step of a given kind adds, as declared by the agent.
export const STEP_FLAGS = {
  read_internal: [],                       // ordinary work item / page the team wrote
  read_untrusted: ["untrusted"],           // customer-submitted ticket, web page, email, file from outside
  read_sensitive: ["sensitive"],           // HR, legal, customer records, credentials, security issues
  write_internal: [],                      // comment, label, transition inside the site
  write_sensitive: ["sensitive", "egress"], // change to a sensitive system (permissions, payments, production)
  send_allowed: ["egress"],                // send to an approved outside service
  send_external: ["untrusted", "egress"],  // send anywhere else: the receiver may be the attacker
};

// What a target host's zone adds (same table as AgentFlick's gate.flags).
export const ZONE_FLAGS = {
  trusted: [],
  untrusted_content: ["untrusted", "egress"],
  external_sink: ["untrusted", "egress"],
  allowed: ["egress"],
  sensitive_source: ["sensitive"],
  sensitive_write: ["sensitive", "egress"],
  shared_store: ["untrusted", "sensitive"],
};

export const DEFAULT_ZONES = {
  trusted: ["atlassian.net", "atlassian.com", "jira.com"],
  untrusted_content: [],
  external_sink: ["pastebin.com", "webhook.site", "requestbin.net", "ngrok.io", "ngrok-free.app", "transfer.sh"],
  allowed: ["slack.com", "github.com"],
  sensitive_source: [],
  sensitive_write: [],
  shared_store: [],
  blocked: [],
  default: "external_sink",
};

const set = (xs) => [...new Set(xs)].filter((f) => FLAGS.includes(f)).sort();

/** The host in a target ("https://x.y/z", "x.y:443", "x.y", "1.2.3.4"), lower-case, or null if it is not a host. */
export function hostOf(target) {
  const t = String(target || "").trim().toLowerCase();
  if (!t) return null;
  try {
    const u = new URL(/^[a-z][a-z0-9+.-]*:\/\//.test(t) ? t : `https://${t}`);
    // IP literals ([::1], 1.2.3.4), single-label and trailing-dot names are hosts too: they get the default zone.
    const h = u.hostname.replace(/^\[|\]$/g, "").replace(/\.+$/, "");
    return /^[a-z0-9.:-]+$/.test(h) ? h : null;
  } catch {
    return null;
  }
}

/** Zone of a host: exact name or subdomain of a listed name; the longest match wins. */
export function zoneOf(host, zones = DEFAULT_ZONES) {
  if (!host) return null;
  let best = null;
  for (const [zone, names] of Object.entries(zones)) {
    if (!Array.isArray(names)) continue;
    for (const raw of names) {
      const n = String(raw).trim().toLowerCase().replace(/^\*\./, "");
      if (n && (host === n || host.endsWith("." + n)) && (!best || n.length > best[1].length)) best = [zone, n];
    }
  }
  return best ? best[0] : zones.default || "external_sink";
}

/**
 * Decide one step. Inputs are plain data; nothing here touches storage.
 * session: { flags: string[] }   step: { kind, target }   context: { flags: string[], reasons: string[] }
 * approved: a human approved exactly this step (still raises its flags).
 * Returns { decision: "ALLOW"|"BLOCK", rule, reason, zone, host, stepFlags, flagsBefore, flagsAfter, approvable }.
 */
export function decide({ session, step, context = { flags: [], reasons: [] }, zones = DEFAULT_ZONES, approved = false }) {
  const before = set(session?.flags || []);
  const kind = String(step?.kind || "").trim().toLowerCase();
  const host = hostOf(step?.target);
  const zone = host ? zoneOf(host, zones) : null;
  const base = { host, zone, flagsBefore: before, approvable: false };

  if (String(step?.target || "").trim() && !host)
    return { ...base, decision: "BLOCK", rule: "unparseable-target",
      reason: `the target "${String(step.target).slice(0, 80)}" is not a host or URL: fail closed`, stepFlags: [], flagsAfter: before };
  if (zone === "blocked")
    return { ...base, decision: "BLOCK", rule: "blocked-host", reason: `${host} is on the blocked list`,
      stepFlags: [], flagsAfter: before };
  if (!(kind in STEP_FLAGS) && !host)
    return { ...base, decision: "BLOCK", rule: "unknown-step",
      reason: `unknown step kind "${kind}" and no target host: fail closed (kinds: ${Object.keys(STEP_FLAGS).join(", ")})`,
      stepFlags: [], flagsAfter: before };

  const stepFlags = set([...(STEP_FLAGS[kind] || []), ...(zone ? ZONE_FLAGS[zone] || [] : []), ...(context.flags || [])]);
  const after = set([...before, ...stepFlags]);
  const why = [
    kind in STEP_FLAGS ? `step "${kind}" adds [${(STEP_FLAGS[kind] || []).join(", ") || "nothing"}]` : null,
    zone ? `${host} is in zone ${zone} [${(ZONE_FLAGS[zone] || []).join(", ") || "nothing"}]` : null,
    ...(context.reasons || []),
  ].filter(Boolean);

  if (after.length === FLAGS.length && before.length < FLAGS.length && !approved)
    return { ...base, decision: "BLOCK", rule: "rule-of-two", approvable: true, stepFlags, flagsAfter: before,
      reason: `this step would combine untrusted content, sensitive data and sending out in one task (${why.join("; ")}). A human can approve it on the work item.` };
  if (after.length === FLAGS.length && before.length === FLAGS.length && !approved && stepFlags.includes("egress"))
    return { ...base, decision: "BLOCK", rule: "rule-of-two", approvable: true, stepFlags, flagsAfter: before,
      reason: `the session already carries all three flags (a human approved an earlier step); every step that sends data out needs its own approval` };
  return { ...base, decision: "ALLOW", rule: approved ? "human-approved" : "within-two", stepFlags, flagsAfter: after,
    reason: approved ? `approved by a human (${why.join("; ")})` : `at most two of three flags after this step (${why.join("; ") || "no flags"})` };
}

/** End of task: egress resets; untrusted and sensitive content may still sit in the agent's context, so they stay. */
export function endTask(session) {
  return { ...session, flags: set((session?.flags || []).filter((f) => f !== "egress")) };
}

/** Flags a work item itself brings into a session, computed by the app (not declared by the agent). */
export function issueContextFlags({ scanVerdict, labels = [], securityLevel = null, sensitiveLabels = [] }) {
  const flags = [];
  const reasons = [];
  if (scanVerdict === "quarantine" || scanVerdict === "suspicious") {
    flags.push("untrusted");
    reasons.push(`the work item's content is ${scanVerdict === "quarantine" ? "quarantined" : "suspicious"} (hidden instructions)`);
  }
  const lower = new Set(sensitiveLabels.map((l) => String(l).toLowerCase()));
  const hit = labels.find((l) => lower.has(String(l).toLowerCase()));
  if (securityLevel) {
    flags.push("sensitive");
    reasons.push(`the work item has security level "${securityLevel}"`);
  } else if (hit) {
    flags.push("sensitive");
    reasons.push(`the work item is labelled "${hit}"`);
  }
  return { flags: set(flags), reasons };
}

const RULE_LABEL = { untrusted: "untrusted content", sensitive: "sensitive data", egress: "sending data out" };

/** What a work item means for an agent task under the rule of two: three badges and one plain sentence for the panel. */
export function agentRuleSummary({ flags = [], reasons = [] } = {}) {
  const on = new Set(flags);
  const badges = ["untrusted", "sensitive", "egress"].map((flag) => ({ flag, label: RULE_LABEL[flag], on: on.has(flag) }));
  const off = badges.filter((b) => !b.on && b.flag !== "egress").map((b) => b.label);
  let level = "ok";
  let summary = "Reading this work item adds no flag. An agent task can still combine any two of the three.";
  if (on.size === 1) {
    level = "warning";
    summary = `Reading this work item adds ${RULE_LABEL[flags[0]]}. In the same task, combining ${[...off, RULE_LABEL.egress].join(" and ")} is blocked until a person approves.`;
  } else if (on.size >= 2) {
    level = "danger";
    summary = "Reading this work item adds untrusted content and sensitive data. Any later step in the same task that sends data out is blocked until a person approves.";
  }
  return { badges, level, summary, reasons };
}

/** Zones as edited by an admin: one host per line, # comments allowed. */
export function parseZones(texts, base = DEFAULT_ZONES) {
  const out = { ...base };
  for (const [zone, text] of Object.entries(texts || {})) {
    if (zone === "default") {
      if (zone in out && String(text) in ZONE_FLAGS) out.default = String(text);
      continue;
    }
    if (!(zone in base)) continue;
    out[zone] = String(text || "")
      .split(/[\n,]/)
      .map((l) => l.replace(/#.*/, "").trim().toLowerCase())
      .filter((l) => /^(\*\.)?[a-z0-9.-]+\.[a-z0-9-]{2,}$/.test(l));
  }
  return out;
}

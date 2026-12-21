// AgentFlick Guard service: scan work items, decide agent steps, keep approvals. Used by the Rovo actions (and so the
// MCP tools), the product-event trigger and the UI resolvers.
import { createHash } from "node:crypto";
import { scanText, merge } from "./core/scanner.js";
import { scanAdf } from "./core/adf.js";
import { decide, endTask as endTaskFlags, issueContextFlags, hostOf, STEP_FLAGS } from "./core/gate.js";
import * as store from "./store.js";
import { syncFinding } from "./graph.js";
import { fetchIssue, setLabel, addComment, quarantineComment, QUARANTINE_LABEL } from "./jira.js";

const MAX_COMMENTS = 50;
const MAX_TARGET = 2048;

/** Scan description, summary and comments (not the app's own comments). Persists the result and logs a verdict change. */
export async function scanIssue(as, issueKey, { actor = "agent" } = {}) {
  const issue = await fetchIssue(as, issueKey);
  const parts = [scanText(issue.summary, "summary"), scanAdf(issue.description, "description")];
  // Every comment is scanned, whoever wrote it: an app or automation can copy a stranger's text into a comment. The app's
  // own warning comment scans clean by design (a test keeps it that way), so it never re-quarantines a work item.
  const comments = issue.comments.slice(-MAX_COMMENTS);
  // Location is the comment id only: an author's display name is user-controlled text and would end up in the warning
  // comment (and could make that comment itself look like an injection).
  for (const c of comments) parts.push(scanAdf(c.body, `comment ${c.id}`));
  // Comments that were not scanned are not clean: say so, which makes the work item at least suspicious.
  const unscanned = Math.max(0, (issue.commentTotal || 0) - issue.comments.length) + Math.max(0, issue.comments.length - MAX_COMMENTS);
  if (unscanned > 0) parts.push({ findings: [{ rule: "unscanned", level: "medium", where: "comments", line: 0,
    description: `${unscanned} older comment(s) were not scanned; treat this work item as untrusted`, sample: "" }] });
  const result = merge(parts);
  const prev = await store.getScan(issue.key);
  const scan = {
    issueKey: issue.key,
    verdict: result.verdict,
    findings: result.findings.slice(0, 40),
    findingCount: result.findings.length,
    sources: 2 + comments.length,
    labels: issue.labels,
    securityLevel: issue.securityLevel,
    scannedAt: Date.now(),
    scannedBy: actor,
  };
  await store.setScan(issue.key, scan);
  if (!prev || prev.verdict !== scan.verdict) {
    await store.logEvent({ kind: "scan", issueKey: issue.key, decision: scan.verdict.toUpperCase(), actor,
      reason: scan.findings.length ? [...new Set(scan.findings.map((f) => f.rule))].join(", ") : "no findings" });
  }
  return { scan, prev, issue };
}

/** Product event: rescan as the app, label and warn on a change to quarantine, unlabel once clean. */
export async function onIssueChanged(as, issueKey) {
  const cfg = await store.getConfig();
  const { scan, prev, issue } = await scanIssue(as, issueKey, { actor: "event" });
  const labelled = issue.labels.includes(QUARANTINE_LABEL);
  if (cfg.autoLabel && scan.verdict === "quarantine" && !labelled) await setLabel(as, issue.key, true);
  if (cfg.autoLabel && scan.verdict !== "quarantine" && labelled) await setLabel(as, issue.key, false);
  if (cfg.autoComment && scan.verdict === "quarantine" && prev?.verdict !== "quarantine") {
    await addComment(as, issue.key, quarantineComment(scan));
  }
  await syncFinding({ scan, prev, issue });
  return scan;
}

const approvalId = (accountId, sessionId, kind, target) =>
  createHash("sha256").update([accountId, sessionId, kind, String(target || "").toLowerCase()].join("\u0000")).digest("hex").slice(0, 32);

/**
 * Write a session change with optimistic concurrency: `change(session)` returns the next session, or null to write
 * nothing. If another call wrote the session meanwhile, re-read and run `change` again; after a few tries, give up.
 * Returns { session, next, written } where `next` is what `change` returned for the session that was finally used.
 * `onClaimed` runs after the claim and before the write (used to spend a one-time approval).
 */
async function updateSession(accountId, sid, change, { tries = 5, onClaimed = null } = {}) {
  for (let i = 0; i < tries; i++) {
    const session = await store.getSession(accountId, sid);
    const next = await change(session);
    if (!next) return { session, next, written: false };
    let rev = (session.rev || 0) + 1;
    for (let skip = 0; skip < 3; skip++, rev++) {
      const claim = await store.claimRevision(accountId, sid, rev);
      if (claim === "claimed") {
        // Runs while this call holds the revision and before the new session is readable by anyone else.
        if (onClaimed) await onClaimed();
        await store.saveSession(accountId, sid, { ...next, rev });
        return { session, next, written: true };
      }
      if (claim === "taken") break; // someone else is writing: re-read and decide again
    }
    await new Promise((r) => setTimeout(r, 40 * (i + 1) + Math.floor(Math.random() * 40)));
  }
  return { session: null, next: null, written: false, busy: true };
}

/** One agent step through the rule of two. Fails closed when the work item cannot be read. */
export async function checkStep(as, { accountId, sessionId, stepKind, target, issueKey, note }) {
  const cfg = await store.getConfig();
  const sid = store.safeId(sessionId);
  // Decide on the full target; it is shortened only for storage, and an over-long one is refused, never cut and then
  // parsed (a cut "....slack.com.evil.example" would read as slack.com).
  const fullTarget = String(target || "").trim();
  const step = { kind: String(stepKind || "").trim().toLowerCase(), target: fullTarget.length > MAX_TARGET ? `(target longer than ${MAX_TARGET} characters)` : fullTarget };
  let context = { flags: [], reasons: [] };
  let key = issueKey ? String(issueKey).trim().toUpperCase() : null;

  if (key) {
    try {
      const { scan } = await scanIssue(as, key);
      key = scan.issueKey;
      context = issueContextFlags({ scanVerdict: scan.verdict, labels: scan.labels, securityLevel: scan.securityLevel,
        sensitiveLabels: cfg.sensitiveLabelList });
    } catch (err) {
      console.warn(`AgentFlick Guard: work item ${key} unreadable for a step check: ${err.message}`);
      const session = await store.getSession(accountId, sid);
      const d = { decision: "BLOCK", rule: "context-unavailable", reason: `could not read work item ${key}: ${err.message}`,
        flagsBefore: session.flags, flagsAfter: session.flags, stepFlags: [], approvable: false };
      await store.logEvent({ kind: "gate", accountId, sessionId: sid, issueKey: null, step, ...pick(d), note });
      return result(d, sid, null);
    }
  }

  const id = approvalId(accountId, sid, step.kind, step.target);
  let approval = null;
  let approved = false;
  let decision = null;
  // Decide against the latest session; an ALLOW is only final once its session write wins the revision claim, so two
  // parallel steps cannot both pass on the same flags. A BLOCK writes nothing and is always safe.
  const up = await updateSession(accountId, sid, async (session) => {
    approval = await store.getApproval(id);
    approved = approval?.status === "approved" && approval.expiresAt > Date.now() && !approval.used;
    const d = decide({ session, step, context, zones: cfg.zones, approved });
    decision = d;
    if (d.decision !== "ALLOW") return null;
    return {
      ...session,
      flags: d.flagsAfter,
      issueKeys: [...new Set([...(session.issueKeys || []), ...(key ? [key] : [])])],
      steps: [...(session.steps || []), { ts: Date.now(), ...step, issueKey: key, decision: d.decision, rule: d.rule }],
    };
  }, { onClaimed: async () => {
    if (approved) await store.setApproval(id, { ...approval, used: true, usedAt: Date.now() });
  } });
  if (up.busy) {
    console.warn(`AgentFlick Guard: session ${sid} busy, step ${step.kind.slice(0, 40)} blocked`);
    const d = { decision: "BLOCK", rule: "busy", reason: "another step of this task is being checked right now: check steps one at a time, in order",
      flagsBefore: [], flagsAfter: [], stepFlags: [], approvable: false };
    await store.logEvent({ kind: "gate", accountId, sessionId: sid, issueKey: key, step, ...pick(d), note: note || "" });
    return result(d, sid, null);
  }
  const d = decision;
  const session = up.session;

  // A send-out step rarely names a work item: file it under the last work item this task read, so that item's panel shows
  // the block and can approve it.
  const shownOn = key || (d.approvable ? session.issueKeys?.at(-1) || null : null);
  if (d.decision !== "ALLOW" && d.approvable && !(approval?.status === "pending" && approval.expiresAt > Date.now())) {
    await store.setApproval(id, {
      id, status: "pending", accountId, sessionId: sid, step, issueKey: shownOn, reason: d.reason, note: note || "",
      flagsBefore: d.flagsBefore, stepFlags: d.stepFlags, createdAt: Date.now(), expiresAt: Date.now() + store.APPROVAL_TTL_MS,
    });
  }
  await store.logEvent({ kind: "gate", accountId, sessionId: sid, issueKey: shownOn, step, ...pick(d), note: note || "" });
  return result(d, sid, d.approvable ? id : null, shownOn);
}

const pick = (d) => ({ decision: d.decision, rule: d.rule, reason: d.reason, zone: d.zone || null, flagsAfter: d.flagsAfter });

function result(d, sessionId, approvalId, approveOn = null) {
  const where = approveOn
    ? `open work item ${approveOn}, click the Apps button next to its title and choose AgentFlick Guard (a Jira admin can use "Show for all work items" in the panel's ••• menu so it is always there), then click Approve once`
    : "a Jira admin can approve it in Jira settings > Apps > AgentFlick Guard > Approvals";
  return {
    decision: d.decision,
    rule: d.rule,
    reason: d.reason,
    sessionId,
    sessionFlags: d.flagsAfter,
    stepFlags: d.stepFlags,
    targetZone: d.zone || null,
    approvalRequestId: approvalId,
    approveOn: approvalId ? approveOn : null,
    whatToDo: d.decision === "ALLOW"
      ? "Go ahead with this step. Call check-agent-step again before the next one."
      : d.approvable
        ? `Do NOT perform this step. Tell the user it was blocked and why, and how to approve it: ${where}. After approval, call check-agent-step again with the same values.`
        : "Do NOT perform this step. Tell the user it was blocked and why.",
  };
}

export async function endTask(accountId, sessionId) {
  const sid = store.safeId(sessionId);
  const up = await updateSession(accountId, sid, (session) => endTaskFlags(session));
  if (up.busy) throw new Error("another step of this task is being checked right now; try again");
  const next = up.next;
  return {
    sessionId: sid,
    sessionFlags: next.flags,
    note: "Egress budget reset for the next task. Untrusted and sensitive flags stay: that content may still be in your context. Start a new session id after clearing your context.",
  };
}

/** Human decision on a pending approval, from the issue panel (issue must match) or the admin page. */
/** ownerOnly: from the issue panel, only the person whose agent asked may decide; Jira admins decide any on the admin page. */
export async function resolveApproval(id, approve, approver, issueKey = null, { ownerOnly = false } = {}) {
  const a = await store.getApproval(id);
  if (!a) throw new Error("approval request not found");
  if (issueKey && a.issueKey !== issueKey) throw new Error("this approval belongs to another work item");
  if (ownerOnly && (!approver || a.accountId !== approver))
    throw new Error("only the person whose agent asked can decide this step here (a Jira admin can, on the admin page)");
  if (a.status !== "pending" || a.expiresAt < Date.now()) throw new Error("this approval request is no longer pending");
  const next = await store.setApproval(id, { ...a, status: approve ? "approved" : "denied", decidedBy: approver,
    decidedAt: Date.now(), expiresAt: Date.now() + store.APPROVAL_TTL_MS });
  await store.logEvent({ kind: "approval", accountId: a.accountId, sessionId: a.sessionId, issueKey: a.issueKey, step: a.step,
    decision: approve ? "APPROVED" : "DENIED", rule: "human", reason: `decided by ${approver}`, flagsAfter: a.flagsBefore });
  return next;
}

export async function pendingApprovals(issueKey = null, accountId = null) {
  const now = Date.now();
  const rows = await store.listByPrefix("approval:", 500);
  // Expired requests and decisions are useless after their TTL: drop them so the list stays small.
  await Promise.all(rows.filter((r) => r.value.expiresAt < now).map((r) => store.deleteKey(r.key)));
  return rows
    .map((r) => r.value)
    .filter((a) => a.status === "pending" && a.expiresAt > now && (!issueKey || a.issueKey === issueKey)
      && (!accountId || a.accountId === accountId))
    .sort((a, b) => b.createdAt - a.createdAt);
}

export const STEP_KINDS = Object.keys(STEP_FLAGS);

/**
 * Activity as a given viewer may see it. Anyone who can open a work item sees its log, so other users' steps show only
 * the step kind and target host: no agent note, session id, account or full URL (webhook paths often hold secrets).
 */
export function visibleEvents(events, viewer) {
  return (events || []).map(({ accountId, sessionId, note, ...e }) => {
    if (viewer && accountId === viewer) return { ...e, sessionId, note };
    return e.step ? { ...e, step: { kind: e.step.kind, target: e.step.target ? hostOf(e.step.target) || "(hidden)" : "" } } : e;
  });
}

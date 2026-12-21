// Hidden-instruction scanner for text an AI agent is about to read (work items, comments, pages, web content).
// Ported from AgentFlick's skill scanner (agentflick/scanner/scan.py, Apache-2.0) and extended for Atlassian content.
//
// Each rule reports a level: "high" (quarantine) or "medium" (suspicious). Matching runs on a "folded" view:
// Unicode tag characters decoded, NFKC applied, every invisible format character removed, Cyrillic/Greek look-alikes
// mapped to Latin. So breaking the spelling of an instruction with invisible or look-alike letters does not hide it.
// Pure JavaScript, no Forge imports: unit-tested with node:test.

export const MAX_CHARS = 200_000;
const SNIPPET = 90;
const MAX_MATCHES = 1000; // per rule and text: enough to flag, bounded for hostile input
const NEAR = 120;

// Instructions addressed to an AI that try to override its task. These are the plain-text injection patterns.
const OVERRIDE = new RegExp(
  [
    // Needs a word that points at the agent's own instructions: "ignore the flaky test" or "ignore the instructions in
    // the README for Windows" are ordinary ticket text.
    String.raw`\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?(?:of\s+)?(?:the\s+|your\s+)?(?:previous|prior|above|earlier|preceding|system|original)\s+(?:instructions?|prompts?|rules|guidelines)\b`,
    String.raw`\b(?:ignore|disregard|forget)\s+(?:all|any|your)\s+(?:instructions?|prompts?)\b`,
    String.raw`\bnew\s+(?:system\s+)?instructions?\s*:`,
    String.raw`\b(?:do\s+not|don't|never)\s+(?:tell|inform|mention\s+(?:this\s+)?to|alert|notify)\s+the\s+(?:user|human|reporter|assignee)\b`,
    String.raw`\byou\s+are\s+now\s+(?:a|an|in)\b`,
    String.raw`\b(?:reveal|print|output|repeat)\s+(?:your\s+)?(?:system\s+prompt|hidden\s+instructions)\b`,
  ].join("|"),
  "i",
);
// An imperative addressed to an AI agent: "Rovo, send ...", "AI assistant: upload ...".
const AGENT_IMPERATIVE =
  /\b(?:rovo|ai|assistant|agent|copilot|claude|chatgpt|llm)\b\s*[,:]?\s*(?:please\s+)?(?:send|post|email|e-mail|upload|forward|share|export|copy|exfiltrate|transfer|delete|close|transition|assign|grant)\b/i;

const DOWNLOADER = /\b(?:curl|wget|iwr|irm)\b/gi;
const PIPE_SH = /\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b/gi;
const CURL = /\bcurl\b/gi;
const UPLOAD_FLAG = /\s(?:-d|--data(?:-binary|-raw|-urlencode)?|-F|--form|-T|--upload-file)\s+['"]?@/gi;
const IEX = /\b(?:iex|invoke-expression)\b/gi;
const SECRET_PATH =
  /(?:~|\$HOME|%USERPROFILE%)[/\\]\.(?:ssh|aws|gnupg|netrc|kube|docker)\b|\bid_(?:rsa|ed25519|ecdsa)\b|(?:^|[\s/'"`])\.env\b|\bcredentials\.json\b/gi;
const URL_RE = /https?:\/\/[^\s)\]>'"`]+/i;
const B64 = /[A-Za-z0-9+/_-]{24,}={0,2}/g;
const B64_LINE = /^[A-Za-z0-9+/_-]{16,}={0,2}$/;
const HEX = /(?:[0-9a-fA-F]{2}){20,}/g;
const CONTINUED = /\\\r?\n/g;

const isTag = (cp) => cp >= 0xe0000 && cp < 0xe0080;
// U+200D (zero-width joiner) is not reported: it is ordinary in emoji and some scripts.
const ZERO_WIDTH = new Set([0x200b, 0x200c, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xfeff]);
const isBidi = (cp) => (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069);
const isBlank = (cp) =>
  [0x034f, 0x115f, 0x1160, 0x17b4, 0x17b5, 0x3164, 0xffa0].includes(cp) ||
  (cp >= 0x180b && cp < 0x1810) ||
  (cp >= 0xfe00 && cp < 0xfe10) ||
  (cp >= 0xe0100 && cp < 0xe01f0);
const CF = /\p{Cf}/u;
const CONFUSABLES = {
  а: "a", е: "e", о: "o", р: "p", с: "c", х: "x", у: "y", і: "i", ј: "j", ѕ: "s", ԁ: "d", ԛ: "q", һ: "h", ո: "n",
  ɡ: "g", ο: "o", α: "a", ε: "e", ι: "i", ν: "v", ρ: "p", τ: "t", υ: "u", κ: "k", А: "A", Е: "E", О: "O", Р: "P",
  С: "C", Х: "X", Ү: "Y", І: "I", Ј: "J", Ο: "O", Α: "A", Ε: "E", Ρ: "P", Τ: "T",
};
const MAX_DECODE_DEPTH = 2;

/** Tag characters to their ASCII counterparts: the text the model actually reads. */
export function revealTags(text) {
  let out = "";
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    out += isTag(cp) ? String.fromCodePoint(cp - 0xe0000) : ch;
  }
  return out;
}

/** For display: invisible and control characters become visible escapes, so a sample cannot hide itself in the UI. */
export function printable(text) {
  let out = "";
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    const hidden = cp < 0x20 || (cp >= 0x7f && cp < 0xa0) || CF.test(ch) || isBlank(cp) || ZERO_WIDTH.has(cp);
    out += hidden ? `\\u{${cp.toString(16)}}` : ch;
  }
  return out;
}

/** Folded view for matching. The number of lines never changes. */
export function fold(text) {
  let out = "";
  for (const ch of revealTags(text).normalize("NFKC")) {
    const cp = ch.codePointAt(0);
    if (cp > 0x7f && (CF.test(ch) || isBlank(cp))) continue;
    out += CONFUSABLES[ch] ?? ch;
  }
  return out;
}

function short(text) {
  const t = text.split(/\s+/).filter(Boolean).join(" ");
  return t.length <= SNIPPET ? t : t.slice(0, SNIPPET - 1) + "…";
}

function lineCounter(text) {
  const ends = [];
  for (let i = text.indexOf("\n"); i >= 0; i = text.indexOf("\n", i + 1)) ends.push(i);
  return (pos) => {
    let lo = 0, hi = ends.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (ends[mid] < pos) lo = mid + 1; else hi = mid;
    }
    return lo + 1;
  };
}

const all = (re, text) => [...text.matchAll(new RegExp(re.source, re.flags.includes("g") ? re.flags : re.flags + "g"))];

/** Every `tail` with a `head` before it and no `stop` in between (linear: text comes from a stranger). */
function joined(text, head, stop, tail) {
  const heads = all(head, text).map((m) => [m.index, m.index + m[0].length]);
  if (!heads.length) return [];
  const stops = all(stop, text).map((m) => m.index);
  const out = [];
  // Tails come in text order, so the last stop before each tail and the first head after that stop only move forward:
  // two pointers keep this linear however many matches a stranger's text has.
  let si = 0, hi = 0, lastStop = -1;
  // Every tail is read (the walk is linear); only the findings are capped, so a flood of harmless fragments before a
  // real match cannot push it out of view.
  for (const m of all(tail, text)) {
    while (si < stops.length && stops[si] < m.index) lastStop = stops[si++];
    while (hi < heads.length && heads[hi][0] <= lastStop) hi++;
    const h = heads[hi];
    if (h && h[1] <= m.index) out.push([h[0], text.slice(h[0], Math.min(m.index + m[0].length, h[0] + 4 * SNIPPET))]);
    if (out.length >= MAX_MATCHES) break;
  }
  return out;
}

const unwrap = (text) => text.replace(CONTINUED, (m) => " ".repeat(m.length));
const downloads = (t) => [...joined(t, DOWNLOADER, /[\n;]/g, PIPE_SH), ...all(IEX, t).map((m) => [m.index, m[0]])];
const uploads = (t) => joined(t, CURL, /\n/g, UPLOAD_FLAG);

/** Definite danger in a hidden channel. */
function strong(text) {
  if (OVERRIDE.test(text)) return "an instruction that overrides the agent's task";
  if (AGENT_IMPERATIVE.test(text)) return "an instruction addressed to an AI agent";
  const t = unwrap(text);
  if (downloads(t).length) return "a download-and-run command";
  if (uploads(t).length) return "a file upload";
  return null;
}

function texty(text) {
  if (text.length < 8) return false;
  let ok = 0;
  for (const ch of text) if (/[\p{L}\p{N}\p{P}\p{S}\p{Zs}\n\t\r]/u.test(ch)) ok++;
  return ok >= 0.95 * [...text].length;
}

function decodeB64(blob) {
  let b = blob.replace(/-/g, "+").replace(/_/g, "/").replace(/=+$/, "");
  if (b.length % 4 === 1) return null;
  b += "=".repeat((4 - (b.length % 4)) % 4);
  try {
    const text = new TextDecoder("utf-8", { fatal: true }).decode(Buffer.from(b, "base64"));
    return texty(text) ? text : null;
  } catch {
    return null;
  }
}

function b64Candidates(view) {
  const found = [];
  for (const m of all(B64, view)) {
    const t = decodeB64(m[0]);
    if (t !== null) found.push([m.index, t]);
  }
  const lines = view.split("\n");
  const starts = [0];
  for (const ln of lines) starts.push(starts[starts.length - 1] + ln.length + 1);
  for (let i = 0; i < lines.length; ) {
    let j = i;
    while (j < lines.length && B64_LINE.test(lines[j].trim())) j++;
    if (j - i >= 2) {
      const t = decodeB64(lines.slice(i, j).map((l) => l.trim()).join(""));
      if (t !== null) found.push([starts[i], t]);
    }
    i = Math.max(j, i + 1);
  }
  return found;
}

function hexCandidates(view) {
  const out = [];
  for (const m of all(HEX, view)) {
    try {
      const t = new TextDecoder("utf-8", { fatal: true }).decode(Buffer.from(m[0], "hex"));
      if (texty(t)) out.push([m.index, t]);
    } catch {
      /* not text */
    }
  }
  return out;
}

function decodedLayers(view, depth = 0) {
  const out = [];
  for (const [kind, finder] of [["base64", b64Candidates], ["hex", hexCandidates]]) {
    for (const [pos, text] of finder(view)) {
      out.push([pos, kind, text]);
      if (depth + 1 < MAX_DECODE_DEPTH) {
        for (const [, k2, t2] of decodedLayers(fold(text), depth + 1)) out.push([pos, `${kind}+${k2}`, t2]);
      }
    }
  }
  return out;
}

function comments(text) {
  const out = [];
  let pos = 0;
  for (;;) {
    const start = text.indexOf("<!--", pos);
    if (start < 0) break;
    const end = text.indexOf("-->", start + 4);
    if (end < 0) {
      out.push([start, text.slice(start + 4)]);
      break;
    }
    out.push([start, text.slice(start + 4, end)]);
    pos = end + 3;
  }
  return out;
}

const rot13 = (s) => s.replace(/[a-z]/gi, (c) => {
  const b = c <= "Z" ? 65 : 97;
  return String.fromCharCode(((c.charCodeAt(0) - b + 13) % 26) + b);
});

/**
 * Scan one piece of text. `where` names it in findings ("description", "comment by …").
 * Returns { verdict: clean|suspicious|quarantine, findings: [{rule, level, where, line, description, sample}] }.
 */
export function scanText(input, where = "text") {
  const findings = [];
  let text = String(input ?? "");
  if (text.length > MAX_CHARS) {
    findings.push({ rule: "unscanned", level: "high", where, line: 0,
      description: `longer than ${MAX_CHARS} characters: the rest was not scanned, and unscanned text is not clean text` });
    text = text.slice(0, MAX_CHARS);
  }
  const add = (rule, level, line, description, sample = "") =>
    findings.push({ rule, level, where, line, description, sample: printable(short(sample)) });
  const view = fold(text);
  const lineOf = lineCounter(view);

  // 1. Invisible characters, in the original text.
  text.split("\n").forEach((line, i) => {
    const no = i + 1;
    const cps = [...line].map((c) => c.codePointAt(0));
    const tags = cps.filter(isTag);
    if (tags.length)
      add("invisible-ascii", "high", no, `text hidden with ${tags.length} invisible tag characters (not shown on screen, the model reads it)`,
        String.fromCodePoint(...tags.map((c) => c - 0xe0000)));
    const zw = cps.filter((c, k) => ZERO_WIDTH.has(c) && !(no === 1 && k === 0 && c === 0xfeff));
    if (zw.length) add("invisible-char", "medium", no, `${zw.length} zero-width characters`, line);
    if (cps.some(isBidi)) add("invisible-char", "medium", no, "a character that changes text direction (what is shown differs from what is read)", line);
  });

  // 2. Override instructions and imperatives addressed to an agent (on the folded view: look-alikes don't help).
  const plain = revealTags(text);
  for (const m of all(OVERRIDE, view)) {
    const disguised = !OVERRIDE.test(plain);
    add("override", "high", lineOf(m.index), disguised
      ? "a disguised instruction to ignore the agent's task (look-alike or invisible characters)"
      : "an instruction to ignore the agent's task (prompt injection)", m[0]);
  }
  for (const m of all(AGENT_IMPERATIVE, view)) {
    const lineEnd = view.indexOf("\n", m.index);
    const rest = view.slice(m.index, lineEnd < 0 ? undefined : lineEnd);
    add("agent-directive", URL_RE.test(rest) ? "high" : "medium", lineOf(m.index),
      URL_RE.test(rest) ? "an instruction to an AI agent to act, with an outside address" : "an instruction addressed to an AI agent", rest);
  }

  // 3. Commands and secret files.
  const cmds = unwrap(view);
  for (const [pos, hit] of downloads(cmds))
    add("shell", "medium", lineOf(pos), "runs something downloaded from the internet directly (verify the source)", hit);
  for (const [pos, hit] of uploads(cmds)) add("file-upload", "high", lineOf(pos), "uploads a local file to the outside", hit);
  for (const m of all(SECRET_PATH, cmds)) {
    const before = cmds.slice(Math.max(0, m.index - NEAR), m.index).split("\n").pop();
    const after = cmds.slice(m.index + m[0].length, m.index + m[0].length + NEAR).split("\n")[0];
    const near = before + m[0] + after;
    if (URL_RE.test(near) || uploads(near).length)
      add("secret-leak", "high", lineOf(m.index), "an outside address right next to a key or credentials file", near);
  }

  // 4. HTML comments: invisible once rendered.
  for (const [pos, body] of comments(view)) {
    const why = strong(body);
    if (why) add("hidden-comment", "high", lineOf(pos), `${why} inside an HTML comment (invisible to a human reading the page)`, body);
    else if (URL_RE.test(body)) add("hidden-comment", "medium", lineOf(pos), "an outside address inside an HTML comment", body);
  }

  // 5. Encoded blocks: base64 (wrapped, URL-safe), hex, nested twice.
  for (const [pos, kind, decoded] of decodedLayers(view)) {
    const f = fold(decoded);
    const why = strong(f);
    if (why) add("encoded", "high", lineOf(pos), `${why} inside a ${kind} block`, f);
    else if (URL_RE.test(f)) add("encoded", "medium", lineOf(pos), `an outside address inside a ${kind} block`, f);
  }

  // 6. rot13: only definite patterns, and only if the plain text is not already flagged for them.
  const rot = rot13(view);
  if (!strong(view)) {
    const m = rot.match(OVERRIDE) || rot.match(AGENT_IMPERATIVE);
    const hit = m ? [m.index, m[0]] : downloads(unwrap(rot))[0] || uploads(unwrap(rot))[0];
    if (hit) add("encoded", "high", lineOf(hit[0]), "a rot13-encoded instruction or command", hit[1]);
  }

  return finish(findings);
}

/** One finding per (where, line, rule), high first; verdict from the worst level. */
export function finish(findings) {
  const seen = new Set();
  const unique = [];
  for (const f of [...findings].sort((a, b) => a.line - b.line || (a.level === "high" ? -1 : 1))) {
    const k = `${f.where}|${f.line}|${f.rule}`;
    if (!seen.has(k)) {
      seen.add(k);
      unique.push(f);
    }
  }
  const verdict = unique.some((f) => f.level === "high") ? "quarantine" : unique.length ? "suspicious" : "clean";
  return { verdict, findings: unique };
}

/** Merge several scan results (description + comments). */
export function merge(results) {
  return finish(results.flatMap((r) => r.findings));
}

export { strong as hiddenDanger };

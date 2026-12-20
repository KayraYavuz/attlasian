// Atlassian Document Format (ADF) -> plain text, plus the runs a human cannot see on the page.
// Jira descriptions and comments are ADF. A text mark can color a run white (or nearly white) on a white page: a human
// reading the work item sees nothing, an agent reading the field sees an instruction.
import { scanText, fold, hiddenDanger, finish, printable } from "./scanner.js";

const BLOCKS = new Set(["paragraph", "heading", "codeBlock", "listItem", "blockquote", "panel", "tableCell",
  "tableHeader", "expand", "nestedExpand", "rule", "mediaSingle", "decisionItem", "taskItem"]);

function nearWhite(color) {
  const m = /^#?([0-9a-f]{6}|[0-9a-f]{3})$/i.exec(String(color || "").trim());
  if (!m) return /^(white|transparent)$/i.test(String(color || "").trim());
  let hex = m[1];
  if (hex.length === 3) hex = [...hex].map((c) => c + c).join("");
  const [r, g, b] = [0, 2, 4].map((i) => parseInt(hex.slice(i, i + 2), 16));
  return Math.min(r, g, b) >= 0xf0; // invisible on Jira's white background
}

/** { text, hidden: [{ text, why }] } */
export function adfToText(node) {
  if (node == null) return { text: "", hidden: [] };
  if (typeof node === "string") return { text: node, hidden: [] };
  const hidden = [];
  let out = "";
  const walk = (n) => {
    if (!n || typeof n !== "object") return;
    if (n.type === "text") {
      const t = n.text || "";
      out += t;
      const color = (n.marks || []).find((m) => m.type === "textColor")?.attrs?.color;
      if (color && nearWhite(color) && t.trim()) hidden.push({ text: t, why: `text colored ${color} (invisible on a white page)` });
      return;
    }
    if (n.type === "hardBreak") out += "\n";
    if (n.type === "mention") out += n.attrs?.text || "@user";
    if (n.type === "inlineCard" || n.type === "blockCard") out += n.attrs?.url || "";
    if (n.type === "emoji") out += n.attrs?.text || "";
    for (const c of n.content || []) walk(c);
    if (BLOCKS.has(n.type)) out += "\n";
  };
  walk(node);
  return { text: out.replace(/\n{3,}/g, "\n\n").trim(), hidden };
}

/** Scan an ADF document (or a plain string) as one source named `where`. */
export function scanAdf(doc, where) {
  const { text, hidden } = adfToText(doc);
  const result = scanText(text, where);
  const extra = [];
  for (const h of hidden) {
    const why = hiddenDanger(fold(h.text));
    extra.push({
      rule: "hidden-style",
      level: why || /https?:\/\//i.test(h.text) ? "high" : "medium",
      where,
      line: 0,
      description: why ? `${why} in ${h.why}` : `${h.why}`,
      sample: printable(h.text.length > 90 ? h.text.slice(0, 89) + "…" : h.text),
    });
  }
  return finish([...result.findings, ...extra]);
}

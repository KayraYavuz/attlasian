import React, { useEffect, useState, useCallback } from "react";
import ForgeReconciler, {
  Box, Stack, Inline, Heading, Text, Strong, Lozenge, Button, SectionMessage, Spinner, DynamicTable, Code,
} from "@forge/react";
import { invoke } from "@forge/bridge";

const VERDICT = {
  clean: { appearance: "success", label: "Clean", text: "No hidden instructions for AI agents in this work item." },
  suspicious: { appearance: "moved", label: "Suspicious", text: "Something here could steer an AI agent. Check the findings before letting an agent act on it." },
  quarantine: { appearance: "removed", label: "Quarantined", text: "Hidden instructions for AI agents found. Agents treat this work item as untrusted content." },
};
const DECISION = { ALLOW: "success", BLOCK: "removed", APPROVED: "success", DENIED: "removed", CLEAN: "success",
  SUSPICIOUS: "moved", QUARANTINE: "removed", RESET: "default" };
const FLAG_TEXT = { untrusted: "untrusted content", sensitive: "sensitive data", egress: "sends out" };

const ago = (ts) => {
  const s = Math.round((Date.now() - ts) / 1000);
  return s < 60 ? `${s}s ago` : s < 3600 ? `${Math.round(s / 60)}m ago` : s < 86400 ? `${Math.round(s / 3600)}h ago` : new Date(ts).toLocaleDateString();
};

const RULE_MSG = { ok: "success", warning: "warning", danger: "error" };

function AgentRule({ rule }) {
  if (!rule) return null;
  return (
    <SectionMessage appearance={RULE_MSG[rule.level] || "information"} title="Rule of two for agents reading this work item">
      <Stack space="space.100">
        <Inline space="space.075">
          {rule.badges.map((b) => (
            <Lozenge key={b.flag} appearance={b.on ? (b.flag === "egress" ? "inprogress" : "moved") : "default"} isBold={b.on}>
              {b.on ? "● " : "○ "}{b.label}
            </Lozenge>
          ))}
        </Inline>
        <Text>{rule.summary}</Text>
        {rule.reasons.map((r, i) => <Text key={i} size="small">Because {r}.</Text>)}
      </Stack>
    </SectionMessage>
  );
}

function Flags({ flags }) {
  if (!flags?.length) return <Text>none</Text>;
  return (
    <Inline space="space.050">
      {flags.map((f) => <Lozenge key={f} appearance={f === "egress" ? "inprogress" : "moved"}>{FLAG_TEXT[f] || f}</Lozenge>)}
    </Inline>
  );
}

class Boundary extends React.Component {
  constructor(p) { super(p); this.state = { err: null }; }
  static getDerivedStateFromError(err) { return { err }; }
  componentDidCatch(err, info) {
    console.error("AgentFlick Guard UI error:", err);
    invoke("clientLog", { where: "panel-boundary", msg: `${err?.message || err} ${String(info?.componentStack || "").slice(0, 300)}` }).catch(() => {});
  }
  render() {
    return this.state.err
      ? <SectionMessage appearance="error" title="AgentFlick Guard could not render"><Text>{String(this.state.err?.message || this.state.err)}</Text></SectionMessage>
      : this.props.children;
  }
}

function App() {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    setBusy(true);
    setError(null);
    try {
      const d = await invoke("load");
      setData(d);
    } catch (e) {
      setError(e.message || String(e));
    }
    setBusy(false);
  }, []);
  useEffect(() => { load(); }, [load]);

  const decideApproval = async (id, approve) => {
    setBusy(true);
    try {
      await invoke("decide", { id, approve });
      await load();
    } catch (e) {
      setError(e.message || String(e));
      setBusy(false);
    }
  };

  if (error) return <SectionMessage appearance="error" title="AgentFlick Guard"><Text>{error}</Text><Button onClick={load}>Retry</Button></SectionMessage>;
  if (!data) return <Spinner label="Scanning this work item" />;

  const { scan, events, approvals, agentRule } = data;
  const v = VERDICT[scan.verdict];

  return (
    <Stack space="space.200">
      <Inline space="space.100" alignBlock="center" spread="space-between">
        <Inline space="space.100" alignBlock="center">
          <Lozenge appearance={v.appearance} isBold>{v.label}</Lozenge>
          <Text size="small">{scan.sources} sources scanned · {ago(scan.scannedAt)}</Text>
        </Inline>
        <Button appearance="subtle" onClick={load} isDisabled={busy}>{busy ? "Scanning…" : "Rescan"}</Button>
      </Inline>
      <Text>{v.text}</Text>
      <AgentRule rule={agentRule} />

      {approvals.length > 0 && (
        <SectionMessage appearance="warning" title={`${approvals.length} agent step(s) waiting for a person`}>
          <Stack space="space.150">
            {approvals.map((a) => (
              <Box key={a.id} backgroundColor="color.background.neutral.subtle" padding="space.100">
                <Stack space="space.075">
                  <Text><Strong>{a.step.kind}</Strong>{a.step.target ? ` → ${a.step.target}` : ""}</Text>
                  <Text size="small">{a.reason}</Text>
                  {a.note ? <Text size="small">Agent's note: {a.note}</Text> : null}
                  <Inline space="space.100">
                    <Button appearance="warning" onClick={() => decideApproval(a.id, true)} isDisabled={busy}>Approve once</Button>
                    <Button appearance="subtle" onClick={() => decideApproval(a.id, false)} isDisabled={busy}>Deny</Button>
                  </Inline>
                </Stack>
              </Box>
            ))}
          </Stack>
        </SectionMessage>
      )}

      {scan.findings.length > 0 && (
        <Stack space="space.100">
          <Heading size="xsmall">Findings</Heading>
          {scan.findings.map((f, i) => (
            <Box key={i} backgroundColor={f.level === "high" ? "color.background.danger" : "color.background.warning"} padding="space.100">
              <Stack space="space.050">
                <Inline space="space.100" alignBlock="center">
                  <Lozenge appearance={f.level === "high" ? "removed" : "moved"}>{f.level}</Lozenge>
                  <Text><Strong>{f.rule}</Strong> · {f.where}{f.line ? `, line ${f.line}` : ""}</Text>
                </Inline>
                <Text size="small">{f.description}</Text>
                {f.sample ? <Code>{f.sample}</Code> : null}
              </Stack>
            </Box>
          ))}
          {scan.findingCount > scan.findings.length ? <Text size="small">…and {scan.findingCount - scan.findings.length} more</Text> : null}
        </Stack>
      )}

      <Stack space="space.100">
        <Heading size="xsmall">Agent activity on this work item</Heading>
        {events.length === 0 ? (
          <Text size="small">No agent steps checked yet. Agents call AgentFlick Guard (Rovo action or MCP tool) before each step.</Text>
        ) : (
          <DynamicTable
            head={{ cells: [{ key: "d", content: "Decision" }, { key: "s", content: "Step" }, { key: "f", content: "Session flags" }, { key: "t", content: "When" }] }}
            rows={events.slice(0, 12).map((e, i) => ({
              key: `e${i}`,
              cells: [
                { key: "d", content: <Lozenge appearance={DECISION[e.decision] || "default"}>{e.decision}</Lozenge> },
                { key: "s", content: <Text size="small">{e.kind === "scan" ? `content scan: ${e.reason}` : e.step ? `${e.step.kind}${e.step.target ? ` → ${e.step.target}` : ""}` : e.reason}</Text> },
                { key: "f", content: <Flags flags={e.flagsAfter} /> },
                { key: "t", content: <Text size="small">{ago(e.ts)}</Text> },
              ],
            }))}
          />
        )}
      </Stack>
      <Text size="small">Rule of two: an agent task may combine at most two of untrusted content, sensitive data and sending data out. The step that would add the third is blocked until a person approves it.</Text>
    </Stack>
  );
}

ForgeReconciler.render(<Boundary><App /></Boundary>);

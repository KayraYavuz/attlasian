import React, { useEffect, useState, useCallback } from "react";
import ForgeReconciler, {
  Stack, Inline, Heading, Text, Strong, Lozenge, Button, SectionMessage, Spinner, DynamicTable, TextArea, Toggle, Label,
  Tabs, TabList, Tab, TabPanel, Box,
} from "@forge/react";
import { invoke } from "@forge/bridge";

const ZONES = [
  ["trusted", "Trusted: your own site and model provider. Adds no flag."],
  ["allowed", "Allowed outside services. Sending here adds: sends out."],
  ["external_sink", "Known exfiltration targets (paste sites, request bins). Adds: untrusted + sends out."],
  ["untrusted_content", "Sources of untrusted content (public web, forums). Adds: untrusted + sends out."],
  ["sensitive_source", "Hosts holding sensitive data (CRM, HR, billing). Adds: sensitive."],
  ["sensitive_write", "Hosts where a write changes something sensitive. Adds: sensitive + sends out."],
  ["shared_store", "Stores others also write to. Adds: untrusted + sensitive."],
  ["blocked", "Always blocked, no approval possible."],
];
const DECISION = { ALLOW: "success", BLOCK: "removed", APPROVED: "success", DENIED: "removed", CLEAN: "success",
  SUSPICIOUS: "moved", QUARANTINE: "removed", RESET: "default" };
const n = (count, word) => `${count} ${word}${count === 1 ? "" : "s"}`;
const when = (ts) => new Date(ts).toLocaleString();

class Boundary extends React.Component {
  constructor(p) { super(p); this.state = { err: null }; }
  static getDerivedStateFromError(err) { return { err }; }
  componentDidCatch(err, info) {
    console.error("AgentFlick Guard UI error:", err);
    invoke("clientLog", { where: "admin-boundary", msg: `${err?.message || err} ${String(info?.componentStack || "").slice(0, 300)}` }).catch(() => {});
  }
  render() {
    return this.state.err
      ? <SectionMessage appearance="error" title="AgentFlick Guard could not render"><Text>{String(this.state.err?.message || this.state.err)}</Text></SectionMessage>
      : this.props.children;
  }
}

function App() {
  const [data, setData] = useState(null);
  const [form, setForm] = useState(null);
  const [msg, setMsg] = useState(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      const d = await invoke("load");
      setData(d);
      setForm(d.config);
    } catch (e) {
      setMsg({ appearance: "error", text: e.message || String(e) });
    }
  }, []);
  useEffect(() => { load(); }, [load]);

  const run = async (fn, okText) => {
    setBusy(true);
    try {
      await fn();
      setMsg(okText ? { appearance: "success", text: okText } : null);
      await load();
    } catch (e) {
      setMsg({ appearance: "error", text: e.message || String(e) });
    }
    setBusy(false);
  };

  // data and form are set by two state updates; render only once both are there.
  if (!data || !form) return msg ? <SectionMessage appearance={msg.appearance}><Text>{msg.text}</Text></SectionMessage> : <Spinner label="Loading" />;

  const blocked = data.audit.filter((e) => e.decision === "BLOCK").length;
  const quarantined = data.audit.filter((e) => e.decision === "QUARANTINE").length;

  return (
    <Stack space="space.200">
      <Text>Hidden-instruction scanning for work items and a rule-of-two gate for every AI agent working in this site: Rovo agents, and outside agents through the Atlassian MCP server.</Text>
      <Inline space="space.100">
        <Lozenge appearance="removed" isBold>{n(blocked, "blocked step")}</Lozenge>
        <Lozenge appearance="moved" isBold>{n(quarantined, "quarantined work item")}</Lozenge>
        <Lozenge appearance="inprogress" isBold>{data.approvals.length} waiting for approval</Lozenge>
        <Lozenge isBold>{n(data.sessions.length, "agent session")}</Lozenge>
      </Inline>
      {data.graph?.connectionId
        ? <SectionMessage appearance={data.graph.lastError ? "warning" : "success"} title={form?.graphSync ? "Teamwork Graph connected" : "Teamwork Graph connected, publishing off"}>
            <Text>{data.graph.published || 0} finding(s) published{data.graph.lastSyncAt ? `, last sync ${when(data.graph.lastSyncAt)}` : ""}.{data.graph.lastError ? ` Last error: ${data.graph.lastError}` : ""}</Text>
          </SectionMessage>
        : <SectionMessage appearance="information" title="Teamwork Graph not connected">
            <Text>Optional. In Atlassian Administration open Apps, then your site, then Connected apps, pick AgentFlick Guard and connect "AgentFlick Guard findings". Quarantined work items then appear in Rovo search.</Text>
          </SectionMessage>}
      {msg && <SectionMessage appearance={msg.appearance}><Text>{msg.text}</Text></SectionMessage>}

      <Tabs id="tabs">
        <TabList>
          <Tab>Activity</Tab>
          <Tab>Approvals</Tab>
          <Tab>Sessions</Tab>
          <Tab>Policy</Tab>
        </TabList>

        <TabPanel>
          <Box paddingBlock="space.200">
            <DynamicTable
              emptyView={<Text>No activity yet.</Text>}
              head={{ cells: ["Time", "Decision", "Work item", "Step", "Reason"].map((c) => ({ key: c, content: c })) }}
              rows={data.audit.map((e, i) => ({
                key: `a${i}`,
                cells: [
                  { key: "Time", content: <Text size="small">{when(e.ts)}</Text> },
                  { key: "Decision", content: <Lozenge appearance={DECISION[e.decision] || "default"}>{e.decision}</Lozenge> },
                  { key: "Work item", content: <Text>{e.issueKey || "—"}</Text> },
                  { key: "Step", content: <Text size="small">{e.step ? `${e.step.kind}${e.step.target ? ` → ${e.step.target}` : ""}` : e.kind}</Text> },
                  { key: "Reason", content: <Text size="small">{e.reason}</Text> },
                ],
              }))}
              rowsPerPage={15}
            />
          </Box>
        </TabPanel>

        <TabPanel>
          <Box paddingBlock="space.200">
            <Stack space="space.150">
              {data.approvals.length === 0 && <Text>No agent step is waiting for a person.</Text>}
              {data.approvals.map((a) => (
                <SectionMessage key={a.id} appearance="warning" title={`${a.step.kind}${a.step.target ? ` → ${a.step.target}` : ""}`}>
                  <Text>{a.reason}</Text>
                  <Text size="small">Work item: {a.issueKey || "none"} · session {a.sessionId} · {when(a.createdAt)}</Text>
                  <Inline space="space.100">
                    <Button appearance="warning" isDisabled={busy} onClick={() => run(() => invoke("decide", { id: a.id, approve: true }), "Approved once.")}>Approve once</Button>
                    <Button isDisabled={busy} onClick={() => run(() => invoke("decide", { id: a.id, approve: false }), "Denied.")}>Deny</Button>
                  </Inline>
                </SectionMessage>
              ))}
            </Stack>
          </Box>
        </TabPanel>

        <TabPanel>
          <Box paddingBlock="space.200">
            <DynamicTable
              emptyView={<Text>No agent sessions yet.</Text>}
              head={{ cells: ["Session", "Flags", "Steps", "Work items", "Last step", ""].map((c, i) => ({ key: `h${i}`, content: c })) }}
              rows={data.sessions.map((s) => ({
                key: s.key,
                cells: [
                  { key: "s", content: <Text size="small">{s.key.split(":").slice(2).join(":")}</Text> },
                  { key: "f", content: <Inline space="space.050">{(s.flags || []).map((f) => <Lozenge key={f} appearance="moved">{f}</Lozenge>)}</Inline> },
                  { key: "n", content: <Text>{s.stepCount}</Text> },
                  { key: "i", content: <Text size="small">{(s.issueKeys || []).join(", ") || "—"}</Text> },
                  { key: "t", content: <Text size="small">{s.updatedAt ? when(s.updatedAt) : "—"}</Text> },
                  { key: "r", content: <Button appearance="subtle" isDisabled={busy} onClick={() => run(() => invoke("resetSession", { key: s.key }), "Session reset.")}>Reset</Button> },
                ],
              }))}
            />
          </Box>
        </TabPanel>

        <TabPanel>
          <Box paddingBlock="space.200">
            <Stack space="space.200">
              <Text>One host per line; subdomains match too (slack.com covers hooks.slack.com). Hosts in no zone count as <Strong>external_sink</Strong>.</Text>
              {ZONES.map(([zone, help]) => (
                <Stack key={zone} space="space.050">
                  <Label labelFor={`z-${zone}`}>{zone}</Label>
                  <Text size="small">{help}</Text>
                  <TextArea id={`z-${zone}`} value={form.zonesText[zone] || ""}
                    onChange={(e) => setForm({ ...form, zonesText: { ...form.zonesText, [zone]: e.target.value } })} />
                </Stack>
              ))}
              <Stack space="space.050">
                <Label labelFor="labels">Sensitive labels</Label>
                <Text size="small">A work item with one of these labels, or with any security level, makes the agent session carry the sensitive flag.</Text>
                <TextArea id="labels" value={form.sensitiveLabels} onChange={(e) => setForm({ ...form, sensitiveLabels: e.target.value })} />
              </Stack>
              <Inline space="space.100" alignBlock="center">
                <Toggle id="autoLabel" isChecked={form.autoLabel} onChange={() => setForm({ ...form, autoLabel: !form.autoLabel })} />
                <Label labelFor="autoLabel">Label quarantined work items (agentflick-quarantine)</Label>
              </Inline>
              <Inline space="space.100" alignBlock="center">
                <Toggle id="autoComment" isChecked={form.autoComment} onChange={() => setForm({ ...form, autoComment: !form.autoComment })} />
                <Label labelFor="autoComment">Comment a warning when a work item becomes quarantined</Label>
              </Inline>
              <Stack space="space.050">
                <Inline space="space.100" alignBlock="center">
                  <Toggle id="graphSync" isChecked={form.graphSync} onChange={() => setForm({ ...form, graphSync: !form.graphSync })} />
                  <Label labelFor="graphSync">Publish quarantine findings to Teamwork Graph</Label>
                </Inline>
                <Text size="small">Off by default. Graph objects are visible to everyone in the workspace, including people who cannot open the work item: they see its key and the rule names (never its text). Work items with a security level or a sensitive label are never published.</Text>
              </Stack>
              <Inline>
                <Button appearance="primary" isDisabled={busy} onClick={() => run(() => invoke("save", form), "Policy saved.")}>Save policy</Button>
              </Inline>
            </Stack>
          </Box>
        </TabPanel>
      </Tabs>
    </Stack>
  );
}

ForgeReconciler.render(<Boundary><App /></Boundary>);

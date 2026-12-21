# AgentFlick Guard for Jira: privacy and data handling

Last updated: 21 December 2026

AgentFlick Guard is a Forge app. It runs only on Atlassian's infrastructure: all code runs in Forge functions and all
data is kept in Forge storage on your site. The app makes **no outbound network calls**, calls **no AI model**, and
sends **no analytics**. It does not declare any external egress in its manifest.

## What the app reads

- Work item summary, description, comments, labels and security level name, when a work item is created, updated or
  commented, when someone opens the AgentFlick Guard panel, and when an agent asks the app to check a step that names
  a work item. Reads made for a person or their agent use that person's Jira permissions.
- Your Atlassian account ID, from the Forge invocation context, when you or your agent call the app.

## What the app writes to Jira

- The label `agentflick-quarantine` on a work item where hidden instructions are found (an admin can turn this off).
- One warning comment when a work item becomes quarantined (an admin can turn this off). The comment lists rule names
  and locations only, never the hidden text.

## What the app stores, and for how long

Everything below lives in Forge storage for your site and expires automatically.

| Data | Contents | Kept for |
|---|---|---|
| Scan result per work item | verdict, rule names, location (field, line), a sample of the matched text of at most 90 characters with hidden characters made visible, the work item's labels and security level name | 90 days |
| Activity log (site-wide and per work item) | decision, rule, reason, step kind, target host or URL (at most 300 characters), work item key, the agent's one-line note (at most 200 characters), account ID | 90 days |
| Agent sessions | account ID, session ID chosen by the agent, the three flags, the last 40 steps | 30 days after the last step |
| Approval requests | the step waiting for a person, who decided, when | 1 day |
| Settings | host zones, sensitive labels, on/off switches | until changed or the app is uninstalled |

Forge deletes expired data asynchronously, normally within 48 hours of expiry.

A sample of the matched text can contain words from the work item, which may include personal data if someone wrote it
there. Samples are shown only to people, in the app's own panel and admin page, and only to those who can read that work
item. The tools that agents call (scan-work-item and scan-text) return the rule name, the location and a description,
never the matched text, so an agent that scans a work item is not handed the hidden instructions it found.

## App logs

The app writes a log line only when something fails or is refused, for example a work item that could not be read, a
step blocked because the same task was being checked at that moment, a step without a signed-in user, a Teamwork Graph
sync error, or an error in the panel or admin page. A log line can contain a work item key, the session ID chosen by
the agent, a step kind, and an error message (at most a few hundred characters, which can include part of an error
returned by Jira). Log lines never contain account IDs, work item text or samples.

Logs are kept by the Forge platform. The app vendor reads them only to troubleshoot problems you report. A site admin
can turn off the vendor's access to these logs, or view and download them, in Atlassian Administration
(admin.atlassian.com).

## Teamwork Graph (optional, off by default)

If a site admin connects the "AgentFlick Guard findings" connector **and** switches on publishing on the admin page,
the app writes one object per quarantined work item to Teamwork Graph: the work item key and URL, the rule names and
the number of findings. It never writes work item text or samples. Graph objects are visible to everyone in the
workspace, including people who cannot open the work item, so work items with a security level or a sensitive label
are never published. Objects are removed when the work item becomes clean.

## Who can see what

- The panel on a work item: anyone who can open the work item. Approve once / Deny: only the person whose agent asked.
- The admin page (activity, sessions, approvals, settings): Jira administrators.
- Agent tools: return findings only for work items the calling user can open, and only that user's own sessions.

## Your choices

- Turn off labels, comments or Teamwork Graph publishing on the admin page.
- Reset an agent session on the admin page.
- Uninstall the app to stop all processing; the app's Forge storage is then handled under Atlassian's Forge data
  retention rules.

## Contact

Questions or requests about this policy: open an issue at https://github.com/KayraYavuz/attlasian/issues.

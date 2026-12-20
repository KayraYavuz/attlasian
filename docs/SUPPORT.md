# AgentFlick Guard for Jira: support

## Getting help

Open an issue at https://github.com/KayraYavuz/attlasian/issues. Include:

- what you did and what you expected,
- the work item key and the time (with time zone),
- for an agent step: the `decision`, `rule` and `reason` the tool returned,
- for an empty or broken panel: a screenshot. If the panel says "AgentFlick Guard could not render", copy that message.

Do not paste work item text that contains secrets or personal data. The rule name and location are enough.

Response target: within 3 business days. This is a free app maintained by one developer; there is no SLA.

## Security issues

Report vulnerabilities privately, not in a public issue. See [SECURITY.md](SECURITY.md).

## Common questions

**Where is the panel?** Open a work item, click the **Apps** button next to its title and choose AgentFlick Guard.
A Jira admin can choose **Show for all work items** in the panel's ••• menu so it appears on every work item.

**A work item was quarantined by mistake.** Open the panel to see which rule matched. A quarantine only adds a label
and a comment; nothing is locked. Removing only the label does not help: the change triggers a rescan and the label
comes back. Edit the flagged text instead; once a scan finds nothing, the app removes the label itself. An admin can
also turn automatic labels off. If the same harmless wording keeps matching, open an issue with the rule name and the
wording.

**My agent's step was blocked.** The step would have combined untrusted content, sensitive data and sending data out in
one task. The reason names where each flag came from. The person who started the agent can click **Approve once** in
the panel on the work item the task last read; a Jira admin can approve on the admin page. An approval is good for one
step and expires after 30 minutes.

**A step was blocked with `no-identity`.** The call reached the app without a signed-in user, so the app cannot keep a
session for it. Run the agent as a signed-in user.

**A step was blocked with `busy`.** Another step of the same task was being checked at the same moment. Check steps one
at a time, or send them together in `steps`.

**The admin page says Teamwork Graph is connected but nothing appears in search.** Publishing is off by default. Turn it
on in the Policy tab. Work items with a security level or a sensitive label are never published.

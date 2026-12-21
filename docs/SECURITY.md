# AgentFlick Guard for Jira: security

## Reporting a vulnerability

Use GitHub's private vulnerability reporting on https://github.com/KayraYavuz/attlasian (Security tab, "Report a
vulnerability"). Please do not open a public issue. Expect a first answer within 3 business days.

## How the app is built

- **Runs on Atlassian.** Forge functions and Forge storage only. No external egress, no remote back end, no AI model
  calls, no analytics.
- **Least privilege.** Scopes: read and write Jira work items (to scan, label and comment), app storage, and Teamwork
  Graph object scopes for the optional connector.
- **User permissions apply.** Anything a person or their agent triggers reads Jira as that person. Only product events
  (where there is no user) run as the app.
- **Identity from the platform.** The account behind an agent step comes from the Forge invocation context, never from
  the tool inputs, which are written by a model. A call without an account is blocked.
- **Fail closed.** An unreadable work item, an unknown step kind, a target that is not a host, a storage conflict or any
  error blocks the step.
- **No race through parallel calls.** Session updates use a revision claim (`FAIL_IF_EXISTS`), so parallel steps of one
  task cannot all pass on the same flags, and a one-time approval cannot be spent twice.
- **No payload echo.** The warning comment, Teamwork Graph objects and the results of the agent tools never contain the
  hidden text. Only people see samples, in the panel, with invisible characters made visible.
- **Human approval only in Jira.** No tool can approve a step. Approve once is limited to the person whose agent asked
  (or a Jira admin on the admin page) and is good for one step.

## Limits

The rule-of-two gate is a guardrail for agents that call it, not a sandbox. An agent that never calls
`check-agent-step` is not stopped by this app. To enforce it for agents started by Jira automation, add the condition
"labels do not contain `agentflick-quarantine`" to the rule that starts the agent (see the README).

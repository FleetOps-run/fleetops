# Notifications

Enterprise. FleetOps tells your team about new vulnerabilities in the images you run, and about operations failures (an agent that goes offline, a scheduled backup or a stack deploy that fails, a container that crashes), on Slack, by email, on Microsoft Teams or Discord, through PagerDuty, or to a webhook of your own. Vulnerability alerts build on [image scanning](security-scanning.md): turn scanning on first.

Nothing is sent until an admin adds a **destination** and a **rule** in **Admin → Notifications**.

## Destinations

Each destination is somewhere messages go. Its URL, key or secret is stored encrypted and never shown again; the page shows only the host.

| Kind | What to paste | Where to get it |
|---|---|---|
| Slack | Incoming-webhook URL | Slack app settings → *Incoming Webhooks* → *Add New Webhook to Workspace* |
| Microsoft Teams | Webhook URL | In the channel: *Workflows* → *Post to a channel when a webhook request is received* |
| Discord | Webhook URL | Channel settings → *Integrations* → *Webhooks* → *New Webhook* |
| PagerDuty | Routing key | Service → *Integrations* → *Events API v2* → *Integration Key* |
| Email | Recipients | Uses the SMTP settings below |
| Generic webhook | URL, optional signing secret | Your own tooling |

**Send test** sends a sample marked `[Test]` and shows the error if it fails.

### Email (SMTP)

Enter your mail server or relay: host, port, security (STARTTLS, TLS or none), username, password and the From address. **Amazon SES** works through its SMTP endpoint: `email-smtp.<region>.amazonaws.com`, port 587, STARTTLS, with SES SMTP credentials (not your AWS access keys). SendGrid, Postmark and company relays work the same way.

## Rules

A rule alerts on either **new vulnerabilities** or **operations failures**, picked when it is created.

### Vulnerability rules

A vulnerability rule picks what to send where:

- **Environments**: some, or every environment when none is picked.
- **Minimum severity**: critical, high, medium or low.
- **Only when a fix is available** and **only images with running containers** (both on by default).
- **Send to**: one or more destinations.

For example, *Prod → on-call*: production environments, critical, fix only, running only, to the on-call Slack channel; *Dev → security*: dev environments, high and above, to the security channel.

### Operations rules

An operations rule picks:

- **Environments**: some, or every environment when none is picked.
- **Send when**, one or more of:
  - **Agent offline**: an agent environment's agent (Docker, Kubernetes or Swarm) has been disconnected for 5 minutes. Shorter drops, such as an agent restart or upgrade, stay quiet. When it reconnects, a **back online** message follows, with how long it was gone. A Swarm counts as offline when no manager's agent is connected. Agents that haven't enrolled yet are not watched.
  - **Backup failed**: a scheduled backup failed. Backups aren't tied to an environment, so this goes to every rule that asks for it, whatever its environments.
  - **Deploy failed**: a stack deploy, rollback or git sync failed. A git sync that keeps failing on every poll is sent once an hour per stack.
  - **Container failing**: once a minute, FleetOps lists the containers (or, on Kubernetes, the pods) of every environment a rule watches for this. It sends when a running container exits with an error, starts restarting or turns unhealthy, or when a pod goes into `CrashLoopBackOff`, `OOMKilled`, `Error` or an image-pull or create error. Exit codes 0 and 143 count as a stop, not a crash. Exits within about two minutes of someone stopping, killing or restarting that container, or deploying its stack, in FleetOps are left out. Failures found in one environment at the same time are one message, and the same service, compose service or workload is sent at most once an hour. What is already failing when the server starts, or when a rule first covers an environment, is recorded, not sent. A container stopped outside FleetOps (with `docker stop`, say) that doesn't exit within its timeout is killed with exit 137 and is reported.
- **Send to**: one or more destinations.

Environments that no rule watches for failing containers are not listed at all.

Operations alerts start from when the server first runs with this feature: older failures in the audit log are not sent. After the server starts, agents get a minute to reconnect before any is judged.

## What gets sent

- **New CVE**: a CVE newly found on an image the rule already knows. One message per CVE, listing every affected image in the rule's environments with where it runs, the package and the fixed version.
- **New image**: an image (repository) the rule hasn't seen arrives with matching CVEs — deployed for the first time, or promoted from dev to production. One message for the image, listing its CVEs.

FleetOps tells a rule once per repository and CVE: a rebuild or redeploy that still carries a CVE you were told about stays quiet. Messages link back to FleetOps when `FLEETOPS_PUBLIC_URL` is set.

**No flood when you start.** When scanning is turned on for an environment, or a rule is created or widened, what is already there is recorded as known without sending anything. Alerts start with what is new after that.

**Batching.** Findings from a wave of scans are grouped: a message goes out two minutes after the last related finding, or ten minutes after the first, so one CVE across 30 images is one message.

**When.** Images are re-scanned daily, so a CVE published overnight reaches you within a day.

## Delivery and retries

The page lists recent deliveries. A failed send is retried after 2 minutes and again after 12; then it is marked failed and its destination shows **Failing** with the error. Other destinations are not held up.

## Generic webhook format

`POST` with `Content-Type: application/json`:

```json
{"version": 1, "event": "cve.new",
 "rule": {"id": 3, "name": "Prod → on-call"},
 "cve": {"id": "CVE-2024-5535", "severity": "critical", "fixed_version": "3.0.14-1~deb12u2", "title": "…",
         "packages": [{"name": "libssl3", "installed_version": "3.0.11-1~deb12u2"}]},
 "images": [{"image_ref": "nginx:1.25.3", "repository": "nginx", "envs": ["prod"], "running": 12}],
 "more": 0}
```

`event` is `image.new` for a new image, with `image` (`repository`, `image_ref`, `envs`, `running`) and `cves` instead.

Operations rules send these events, each with `version`, `event` and `rule` as above:

| `event` | Fields |
|---|---|
| `agent.offline` | `env`, `since` and `last_seen_at` (Unix seconds), `reason` (why the last session ended, or `null`) |
| `agent.online` | `env`, `down_secs` |
| `backup.failed` | `error`, `target` (`s3`, `local`, ...), `trigger` |
| `container.failed` | `env`, `kind` (`container` or `pod`), `items` (each `name`, `node`, `image`, `problem`), `more` |
| `deploy.failed` | `env`, `stack`, `action` (`deploy`, `rollback` or `git sync`), `error`, `revision`, `commit`, `by` (a user name, or `git`) |

With a signing secret, `X-FleetOps-Signature: sha256=<hex>` is the HMAC-SHA256 of the raw body. To check it:

```python
import hashlib, hmac
expected = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
ok = hmac.compare_digest(expected, request.headers["X-FleetOps-Signature"])
```

PagerDuty gets an Events API v2 `trigger` with `dedup_key` `fleetops:<rule>:<CVE>` (or `fleetops:<rule>:image:<repository>`), so repeats update one incident; severity maps critical→critical, high→error, medium→warning, low→info.

For operations alerts the `dedup_key` is `fleetops:<rule>:agent:<env>`, `fleetops:<rule>:backup`, `fleetops:<rule>:stack:<env>/<stack>` or `fleetops:<rule>:containers:<env>`. An agent offline is `critical`, failed backups, deploys and containers are `error`, and an agent coming back sends a `resolve` for its offline incident.

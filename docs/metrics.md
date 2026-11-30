# Prometheus metrics

FleetOps serves metrics in the Prometheus text format at `/metrics` (beside `/api/v1`, not under it). It is off until you set a scrape token:

```sh
FLEETOPS_METRICS_TOKEN=$(openssl rand -hex 32)   # or --metrics-token
```

Without the token set, `/metrics` answers 404. With it, a scrape must send `Authorization: Bearer <token>`; anything else gets 401. A browser session doesn't count. With the Helm chart, put the token in a Secret and pass it through `extraEnvFrom` or `extraEnv`.

```yaml
# prometheus.yml
scrape_configs:
  - job_name: fleetops
    scheme: https
    authorization:
      credentials_file: /etc/prometheus/fleetops-token
    static_configs:
      - targets: ["fleet.example.com"]
```

A scrape reads counters and what the server already holds, plus a few small database counts. It never calls Docker, Kubernetes or an agent, so scraping every 15 seconds is fine.

## Metrics

| Metric | Type | Labels | What |
|---|---|---|---|
| `fleetops_build_info` | gauge | `version`, `edition` | Always 1 |
| `fleetops_uptime_seconds` | gauge | | Seconds since the server started |
| `fleetops_environments` | gauge | `kind` | Environments, by kind (`docker-local`, `docker-agent`, `kube-agent`…) |
| `fleetops_agent_sessions` | gauge | | Agent sessions connected; a Swarm counts each node's agent |
| `fleetops_websocket_connections` | gauge | | Browser websocket connections open |
| `fleetops_tasks_running` | gauge | | Background tasks (image pulls, builds, deploys) running |
| `fleetops_http_requests_total` | counter | `method`, `route`, `status` | API requests; `route` is the route template (`/api/v1/envs/{env}/containers`), `status` the class (`2xx`, `4xx`…) |
| `fleetops_http_request_duration_seconds` | histogram | `method`, `route` | API request durations, 5 ms to 10 s |

Enterprise adds:

| Metric | Type | Labels | What |
|---|---|---|---|
| `fleetops_scans` | gauge | `status` | Image scans `queued` or `running` |
| `fleetops_notification_deliveries` | gauge | `status` | Notification deliveries kept (30 days): `queued`, `sent`, `failed` |
| `fleetops_audit_sink_backlog` | gauge | `sink` | Audit entries an enabled SIEM sink has yet to send |

Counters start at zero when the server starts.

## Alert ideas

```yaml
- alert: FleetOpsAuditForwardingBehind
  expr: fleetops_audit_sink_backlog > 1000
  for: 15m
- alert: FleetOpsNotificationsFailing
  expr: delta(fleetops_notification_deliveries{status="failed"}[1h]) > 0
- alert: FleetOpsApiErrors
  expr: sum(rate(fleetops_http_requests_total{status="5xx"}[5m])) > 0.1
  for: 10m
```

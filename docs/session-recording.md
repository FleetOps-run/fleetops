# Session recording

Enterprise. FleetOps records every shell session opened from the browser, in a container or a Kubernetes pod. An admin can replay a session later, exactly as the user saw it, and the session's text goes to your SIEM with the rest of the audit log.

## What is recorded

- **Recorded:** what the shell prints to the screen, including what the user types, since the shell echoes it. This covers shells in local and agent-managed Docker hosts and in Kubernetes pods, opened from a container or pod page.
- **Not recorded:** input the terminal doesn't echo back, such as a password typed at a `sudo` or `passwd` prompt. Also not recorded: `docker exec` or `kubectl exec` run outside FleetOps, and port-forward traffic.
- **Secrets on screen are recorded.** Anything a command prints, such as `env`, `cat .env` or a token, is kept in the recording and, for sinks that send transcripts, sent to your SIEM. Treat recordings and your SIEM as sensitive.

While a session is recorded, the terminal shows **This session is recorded.** above it. The notice can't be turned off. Without a license nothing is recorded and the notice doesn't show.

## Replaying a session

Open **Admin → Audit log** and select a `container.exec` or `k8s.exec` entry. If the session was recorded, its panel has a **Replay session** link. The replay page has play and pause, speeds of 1×, 2× and 4×, and a position slider. Pauses longer than 2 seconds play as 2 seconds.

**Download .cast** saves the recording as an [asciicast v2](https://docs.asciinema.org/manual/asciicast/v2/) file, which plays with `asciinema play session-12.cast`.

Only admins can replay or download recordings. Each replay is audited as `exec.recording.view` and each download as `exec.recording.download`.

A note above the player explains a recording that isn't complete:

| Status | Meaning |
|---|---|
| Capped | The session printed more than the recording cap; the rest was not recorded. |
| Gap | FleetOps couldn't keep up with the output, or couldn't write it, for a moment; part of the session is missing. |
| Interrupted | The server stopped while the session was open. |

## Size caps

Each session has two caps, set in **Admin → Audit forwarding → Session recording**:

- **Recording cap** (default 50 MB, 1 MB to 1 GB): output kept for replay. Past it, recording stops for that session; the shell keeps working.
- **Transcript cap** (default 200 MB, 1 MB to 4 GB): text sent to the audit log as `exec.transcript` entries. It is separate from the recording cap, so printing a lot of output to fill the recording doesn't hide later commands from your SIEM.

## In the audit log and your SIEM

A recorded session adds these audit entries next to its `container.exec` or `k8s.exec` entry:

- **`exec.transcript`**: the session's screen text, with colours and other terminal codes removed, in pieces of up to 6 KB. `detail` is `{"session": 12, "seq": 0, "text": "..."}`, with `seq` counting up from 0. When the transcript cap is reached, the last piece is `{"session": 12, "seq": N, "capped": true}`. They are written as the session runs, so a SIEM sees a long session while it is still open.
- **`exec.session.end`**: a summary when the session ends, with `session`, `start_audit_id`, `duration_secs`, `out_bytes`, `text_bytes`, `chunks`, `status` and `transcript_status` (each `complete`, `capped`, `gap` or `interrupted`), `exit_code`, and a `replay_url` when `FLEETOPS_PUBLIC_URL` is set.

The Audit page hides `exec.transcript` entries unless **Show session transcripts** is ticked, or you filter by that action.

Each [audit forwarding](audit-forwarding.md) sink has a **Send session transcripts** switch, on by default. Turn it off to send only the `exec.session.end` summaries to that sink.

Searching transcripts for a command:

- **Splunk:** `sourcetype=fleetops:audit action=exec.transcript "rm -rf"`
- **Datadog:** `source:fleetops @action:exec.transcript "rm -rf"`

## Retention and backups

Recordings live in the FleetOps database. They are deleted along with the session's `container.exec` or `k8s.exec` audit entry when [audit retention](audit-forwarding.md#retention) removes it, and they are included in backups.

## Without a license

When the license expires or is removed, new sessions aren't recorded. A session already being recorded carries on until it ends. Existing recordings can still be replayed and downloaded. Changing the caps needs a license.

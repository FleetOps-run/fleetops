import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import type { AuditEntry, RecordingView } from "@/api/gen/types.gen";
import { mockFetch } from "@/test/fetch";
import { loggedIn, renderApp } from "@/test/app";
import { compressIdle, eventsUntil, parseCast, type CastEvent } from "./recordings";

// xterm.js needs a real layout; the tests drive a stand-in.
const { FakeTerminal } = vi.hoisted(() => {
  class FakeTerminal {
    static all: FakeTerminal[] = [];
    written = "";
    size: [number, number] = [0, 0];
    constructor(opts: { cols: number; rows: number }) {
      this.size = [opts.cols, opts.rows];
      FakeTerminal.all.push(this);
    }
    static latest() {
      return FakeTerminal.all[FakeTerminal.all.length - 1];
    }
    open() {}
    write(s: string) {
      this.written += s;
    }
    reset() {
      this.written = "";
    }
    resize(cols: number, rows: number) {
      this.size = [cols, rows];
    }
    dispose() {}
  }
  return { FakeTerminal };
});
vi.mock("@xterm/xterm", () => ({ Terminal: FakeTerminal }));

const BASE = "/api/v1/ee/recordings";

const rec = (over: Partial<RecordingView> = {}): RecordingView => ({
  id: 7,
  audit_id: 3,
  user_id: 1,
  username: "dana",
  environment_id: 1,
  target_type: "container",
  target_id: "web",
  container: null,
  command: ["sh"],
  started_at: 1_795_800_000,
  ended_at: 1_795_800_030,
  exit_code: 0,
  out_bytes: 20,
  status: "complete",
  transcript_status: "complete",
  ...over,
});

const CAST = [
  JSON.stringify({ version: 2, width: 80, height: 24, timestamp: 1_795_800_000, title: "web", idle_time_limit: 2 }),
  JSON.stringify([0.5, "o", "$ ls\r\n"]),
  JSON.stringify([1.0, "o", "bin etc\r\n"]),
  JSON.stringify([1.2, "r", "100x30"]),
  JSON.stringify([12.0, "o", "$ exit\r\n"]),
].join("\n");

const exec = (over: Partial<AuditEntry> = {}): AuditEntry => ({
  id: 3,
  ts: 1_795_800_000,
  action: "container.exec",
  result: "success",
  user_id: 1,
  username: "dana",
  environment_id: 1,
  target_type: "container",
  target_id: "web",
  ...over,
});

const enterprise = { "GET /api/v1/edition": { json: { edition: "enterprise", features: ["session_recording"] } } };

describe("session replay", () => {
  it("caps idle gaps at the limit", () => {
    const ev: CastEvent[] = [
      [0.5, "o", "a"],
      [10.5, "o", "b"],
      [11, "o", "c"],
    ];
    expect(compressIdle(ev, 2).map((e) => e[0])).toEqual([0.5, 2.5, 3]);
  });

  it("seeks to the output written so far, with the size at that point", () => {
    const { events } = parseCast(CAST);
    const at = eventsUntil(compressIdle(events, 2), 1.1);
    expect(at.map((e) => e[2]).join("")).toBe("$ ls\r\nbin etc\r\n");
  });

  it("offers a replay for a recorded exec entry", async () => {
    mockFetch({
      ...loggedIn,
      ...enterprise,
      "GET /api/v1/audit": { json: [exec()] },
      [`GET ${BASE}`]: { json: rec() },
    });
    renderApp("/admin/audit");
    const table = await screen.findByRole("table", { name: "Audit log" });
    await userEvent.click(await within(table).findByText("container.exec"));
    const link = await screen.findByRole("link", { name: "Replay session" });
    expect(link).toHaveAttribute("href", "/admin/recordings/7");
  });

  it("offers nothing when the session was not recorded", async () => {
    const calls = mockFetch({
      ...loggedIn,
      ...enterprise,
      "GET /api/v1/audit": { json: [exec()] },
      [`GET ${BASE}`]: { status: 404, json: { code: "not_found", message: "that session was not recorded" } },
    });
    renderApp("/admin/audit");
    const table = await screen.findByRole("table", { name: "Audit log" });
    await userEvent.click(await within(table).findByText("container.exec"));
    await waitFor(() => expect(calls.some((c) => c.path === `${BASE}?audit_id=3`)).toBe(true));
    expect(screen.queryByRole("link", { name: "Replay session" })).toBeNull();
  });

  it("plays a recording back and seeks", async () => {
    FakeTerminal.all = [];
    const calls = mockFetch({
      ...loggedIn,
      ...enterprise,
      [`GET ${BASE}/7`]: { json: rec({ status: "capped" }) },
      [`GET ${BASE}/7/cast`]: () => new Response(CAST, { status: 200 }),
    });
    renderApp("/admin/recordings/7");
    expect(await screen.findByText("Recording stopped at the size limit.")).toBeInTheDocument();
    const seek = await screen.findByRole("slider", { name: "Position" });
    expect(calls.some((c) => c.path === `${BASE}/7/cast?for=replay`)).toBe(true);
    act(() => {
      fireEvent.change(seek, { target: { value: "1.1" } });
    });
    expect(FakeTerminal.latest().written).toBe("$ ls\r\nbin etc\r\n");
    act(() => {
      fireEvent.change(seek, { target: { value: "3.5" } });
    });
    expect(FakeTerminal.latest().written).toBe("$ ls\r\nbin etc\r\n$ exit\r\n");
    expect(FakeTerminal.latest().size).toEqual([100, 30]);
    expect(screen.getByRole("link", { name: "Download .cast" })).toHaveAttribute("href", `${BASE}/7/cast`);
  });

  it.each([
    ["gap", "Part of this session was not recorded."],
    ["interrupted", "The server stopped during this session."],
  ])("explains a %s recording", async (status, text) => {
    mockFetch({
      ...loggedIn,
      ...enterprise,
      [`GET ${BASE}/7`]: { json: rec({ status }) },
      [`GET ${BASE}/7/cast`]: () => new Response(CAST, { status: 200 }),
    });
    renderApp("/admin/recordings/7");
    expect(await screen.findByText(text)).toBeInTheDocument();
  });

  it("saves the size caps in MB", async () => {
    const calls = mockFetch({
      ...loggedIn,
      "GET /api/v1/edition": { json: { edition: "enterprise", features: ["audit_sinks", "session_recording"] } },
      "GET /api/v1/ee/audit/sinks": { json: [] },
      "GET /api/v1/ee/audit/retention": { json: { days: 90, default_days: 90 } },
      [`GET ${BASE}/settings`]: { json: { max_bytes: 52_428_800, transcript_max_bytes: 209_715_200 } },
      [`PUT ${BASE}/settings`]: { json: { max_bytes: 104_857_600, transcript_max_bytes: 209_715_200 } },
    });
    renderApp("/admin/audit-forwarding");
    const rec = await screen.findByLabelText("Recording cap (MB)");
    expect(rec).toHaveValue("50");
    expect(screen.getByLabelText("Transcript cap (MB)")).toHaveValue("200");
    await userEvent.clear(rec);
    await userEvent.type(rec, "100");
    await userEvent.click(screen.getByRole("button", { name: "Save caps" }));
    await waitFor(() =>
      expect(calls.find((c) => c.method === "PUT" && c.path === `${BASE}/settings`)?.body).toEqual({
        max_bytes: 104_857_600,
        transcript_max_bytes: 209_715_200,
      }),
    );
  });
});

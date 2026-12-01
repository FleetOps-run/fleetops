import { queryOptions } from "@tanstack/react-query";
import { ApiError, apiFetch } from "@/api/client";
import type { RecordingSettings, RecordingView } from "@/api/gen/types.gen";

export const RECORDINGS = "/api/v1/ee/recordings";

export const recordingKeys = { all: ["ee", "recordings"] as const };

/** One asciicast v2 event: seconds, kind (`o` output, `r` resize, `m` marker), data. */
export type CastEvent = [number, string, string];

export interface Cast {
  header: { version: number; width: number; height: number; timestamp?: number; title?: string; idle_time_limit?: number };
  events: CastEvent[];
}

export function parseCast(text: string): Cast {
  const [first, ...rest] = text.split("\n").filter((l) => l.trim() !== "");
  return {
    header: JSON.parse(first) as Cast["header"],
    events: rest.map((l) => JSON.parse(l) as CastEvent),
  };
}

/** Re-times `events` so no pause between two of them is longer than `limit` seconds. */
export function compressIdle(events: CastEvent[], limit: number): CastEvent[] {
  let prev = 0;
  let shift = 0;
  return events.map(([t, k, d]) => {
    const gap = t - prev;
    if (gap > limit) shift += gap - limit;
    prev = t;
    return [t - shift, k, d];
  });
}

/** The events at or before `t`. */
export function eventsUntil(events: CastEvent[], t: number): CastEvent[] {
  const out: CastEvent[] = [];
  for (const e of events) {
    if (e[0] > t) break;
    out.push(e);
  }
  return out;
}

/** What a recording's status means, for a status that isn't `complete`. */
export const STATUS_NOTE: Record<string, string> = {
  capped: "Recording stopped at the size limit.",
  gap: "Part of this session was not recorded.",
  interrupted: "The server stopped during this session.",
};

/** The recording of an audit entry's session; `null` when it wasn't recorded. */
export const recordingByAuditQuery = (auditId: number) =>
  queryOptions({
    queryKey: [...recordingKeys.all, "audit", auditId] as const,
    queryFn: async () => {
      try {
        return await apiFetch<RecordingView>(`${RECORDINGS}?audit_id=${auditId}`);
      } catch (e) {
        if (e instanceof ApiError && e.status === 404) return null;
        throw e;
      }
    },
    retry: false,
  });

export const recordingQuery = (id: number) =>
  queryOptions({
    queryKey: [...recordingKeys.all, id] as const,
    queryFn: () => apiFetch<RecordingView>(`${RECORDINGS}/${id}`),
  });

/** The recording itself, for the player (audited as a view). */
export const castQuery = (id: number) =>
  queryOptions({
    queryKey: [...recordingKeys.all, id, "cast"] as const,
    queryFn: async () => {
      const res = await fetch(new Request(new URL(`${RECORDINGS}/${id}/cast?for=replay`, window.location.origin), { credentials: "same-origin" }));
      const text = await res.text();
      if (!res.ok) {
        let body;
        try {
          body = JSON.parse(text) as { message?: string };
        } catch {
          body = undefined;
        }
        throw new ApiError(res.status, body);
      }
      return parseCast(text);
    },
    staleTime: Infinity,
  });

export const recordingSettingsQuery = queryOptions({
  queryKey: [...recordingKeys.all, "settings"] as const,
  queryFn: () => apiFetch<RecordingSettings>(`${RECORDINGS}/settings`),
});

export const putRecordingSettings = (b: RecordingSettings) =>
  apiFetch<RecordingSettings>(`${RECORDINGS}/settings`, { method: "PUT", body: JSON.stringify(b), contentType: "application/json" });

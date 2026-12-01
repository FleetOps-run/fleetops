import { useQuery } from "@tanstack/react-query";
import { useParams } from "@tanstack/react-router";
import { Download, TriangleAlert } from "lucide-react";
import { Page } from "@/components/Page";
import { errorMessage } from "@/lib/errors";
import { formatTime } from "@/lib/format";
import { castQuery, RECORDINGS, recordingQuery, STATUS_NOTE } from "./recordings";
import { ReplayPlayer } from "./ReplayPlayer";

/** Admin → a recorded shell session, replayed in the browser. */
export function RecordingPage() {
  const id = Number(useParams({ strict: false }).id);
  const rec = useQuery(recordingQuery(id));
  const cast = useQuery(castQuery(id));
  const r = rec.data;
  const note = r?.status ? STATUS_NOTE[r.status] : undefined;
  const length = r?.ended_at != null ? `${Math.max(0, r.ended_at - r.started_at)} s` : "still running";
  return (
    <Page
      title="Session recording"
      kicker="Enterprise"
      meta={r && `${r.username ?? "unknown user"} · ${r.target_type} ${r.target_id} · ${formatTime(r.started_at)} · ${length}`}
      actions={
        <a className="inline-flex items-center gap-1.5 text-sm underline-offset-4 hover:underline" href={`${RECORDINGS}/${id}/cast`}>
          <Download aria-hidden className="size-4" />
          Download .cast
        </a>
      }
    >
      {note && (
        <p role="note" className="flex items-center gap-2 rounded-md bg-state-wait/12 px-3 py-1.5 text-sm">
          <TriangleAlert aria-hidden className="size-4 shrink-0 text-state-wait" />
          {note}
        </p>
      )}
      {(rec.error || cast.error) && (
        <p role="alert" className="text-sm text-destructive">
          {errorMessage(rec.error ?? cast.error)}
        </p>
      )}
      {cast.data && <ReplayPlayer cast={cast.data} />}
    </Page>
  );
}

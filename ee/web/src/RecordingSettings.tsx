import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { MonitorPlay } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import { Panel } from "@/components/Panel";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { toastError } from "@/lib/errors";
import { putRecordingSettings, recordingKeys, recordingSettingsQuery } from "./recordings";

const MB = 1 << 20;

/** The per-session size caps for recordings and transcripts, in MB. */
export function RecordingSettings({ licensed }: { licensed: boolean }) {
  const settings = useQuery(recordingSettingsQuery);
  if (!settings.isSuccess) return null;
  return <Caps key={settings.dataUpdatedAt} max={settings.data.max_bytes} transcript={settings.data.transcript_max_bytes} licensed={licensed} />;
}

function Caps({ max, transcript, licensed }: { max: number; transcript: number; licensed: boolean }) {
  const qc = useQueryClient();
  const [rec, setRec] = useState(String(Math.round(max / MB)));
  const [text, setText] = useState(String(Math.round(transcript / MB)));
  const save = useMutation({
    mutationFn: () => putRecordingSettings({ max_bytes: Number(rec) * MB, transcript_max_bytes: Number(text) * MB }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: recordingKeys.all });
      toast.success("Caps saved");
    },
    onError: toastError,
  });
  return (
    <Panel title="Session recording" icon={MonitorPlay}>
      <div className="grid gap-3">
        <p className="text-sm text-ink-muted">
          Every container and pod shell is recorded for replay, and its text goes to sinks that send transcripts. Past a cap, that part stops
          for the rest of the session; the shell keeps working.
        </p>
        <div className="flex flex-wrap items-end gap-3">
          <div className="grid gap-1.5">
            <Label htmlFor="rec-max">Recording cap (MB)</Label>
            <Input id="rec-max" inputMode="numeric" className="max-w-32" value={rec} onChange={(e) => setRec(e.target.value)} disabled={!licensed} />
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="rec-text-max">Transcript cap (MB)</Label>
            <Input id="rec-text-max" inputMode="numeric" className="max-w-32" value={text} onChange={(e) => setText(e.target.value)} disabled={!licensed} />
          </div>
          {licensed && (
            <Button disabled={save.isPending || !rec || !text} onClick={() => save.mutate()}>
              Save caps
            </Button>
          )}
        </div>
      </div>
    </Panel>
  );
}

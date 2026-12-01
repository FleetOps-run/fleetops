import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { MonitorPlay } from "lucide-react";
import type { SlotProps } from "@/ee-contract";
import { recordingByAuditQuery } from "./recordings";

const SHELLS = new Set(["container.exec", "k8s.exec"]);

/** In an audit entry's panel: a link to the recording of that shell session, when there is one. */
export function ReplayButton({ entry }: SlotProps["audit.entry"]) {
  const shell = SHELLS.has(entry.action) && entry.result === "success";
  const rec = useQuery({ ...recordingByAuditQuery(entry.id), enabled: shell });
  if (!shell || !rec.data) return null;
  return (
    <Link
      to={`/admin/recordings/${rec.data.id}` as never}
      className="inline-flex items-center gap-1.5 text-sm font-medium underline-offset-4 hover:underline"
    >
      <MonitorPlay aria-hidden className="size-4" />
      Replay session
    </Link>
  );
}

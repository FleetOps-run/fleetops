import { Terminal } from "@xterm/xterm";
import "@xterm/xterm/css/xterm.css";
import { Pause, Play } from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Button } from "@/components/ui/button";
import { NativeSelect } from "@/components/ui/native-select";
import { compressIdle, type Cast, type CastEvent } from "./recordings";

const TICK_MS = 50;

function apply(term: Terminal, [, kind, data]: CastEvent) {
  if (kind === "o") term.write(data);
  else if (kind === "r") {
    const [cols, rows] = data.split("x").map(Number);
    if (cols > 0 && rows > 0) term.resize(cols, rows);
  }
}

function clock(t: number) {
  const s = Math.floor(t);
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
}

/** Plays an asciicast in a read-only terminal: play/pause, speed, and seek. Long pauses play as the header's idle limit. */
export function ReplayPlayer({ cast }: { cast: Cast }) {
  const events = useMemo(() => compressIdle(cast.events, cast.header.idle_time_limit ?? 2), [cast]);
  const duration = events.length ? events[events.length - 1][0] : 0;
  const box = useRef<HTMLDivElement>(null);
  const term = useRef<Terminal | null>(null);
  // Where playback is, and the next event to write.
  const pos = useRef(0);
  const next = useRef(0);
  const [shown, setShown] = useState(0);
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState(1);

  /** Writes the events up to `t` that are not written yet. */
  const advance = useCallback(
    (t: number) => {
      const tm = term.current;
      if (!tm) return;
      while (next.current < events.length && events[next.current][0] <= t) {
        apply(tm, events[next.current]);
        next.current += 1;
      }
    },
    [events],
  );

  const seek = useCallback(
    (t: number) => {
      const tm = term.current;
      if (!tm) return;
      tm.reset();
      tm.resize(cast.header.width, cast.header.height);
      next.current = 0;
      pos.current = t;
      advance(t);
      setShown(t);
    },
    [advance, cast.header.width, cast.header.height],
  );

  useEffect(() => {
    const el = box.current;
    if (!el) return;
    const tm = new Terminal({
      cols: cast.header.width,
      rows: cast.header.height,
      disableStdin: true,
      cursorBlink: false,
      fontSize: 13,
      fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
    });
    tm.open(el);
    term.current = tm;
    pos.current = 0;
    next.current = 0;
    return () => {
      term.current = null;
      tm.dispose();
    };
  }, [cast]);

  useEffect(() => {
    if (!playing) return;
    let last = performance.now();
    const id = setInterval(() => {
      const now = performance.now();
      const t = Math.min(duration, pos.current + ((now - last) / 1000) * speed);
      last = now;
      pos.current = t;
      advance(t);
      setShown(t);
      if (t >= duration) setPlaying(false);
    }, TICK_MS);
    return () => clearInterval(id);
  }, [playing, speed, duration, advance]);

  const toggle = () => {
    if (!playing && pos.current >= duration) seek(0);
    setPlaying(!playing);
  };

  return (
    <div className="grid gap-3">
      <div ref={box} aria-label="Recording" className="overflow-auto rounded-md bg-[#0c0c0d] p-2" />
      <div className="flex flex-wrap items-center gap-3">
        <Button size="sm" variant="outline" onClick={toggle} aria-label={playing ? "Pause" : "Play"}>
          {playing ? <Pause aria-hidden /> : <Play aria-hidden />}
        </Button>
        <input
          type="range"
          aria-label="Position"
          className="min-w-40 flex-1"
          min={0}
          max={duration}
          step={0.1}
          value={shown}
          onChange={(e) => seek(Number(e.target.value))}
        />
        <span className="font-mono text-xs tabular-nums text-ink-muted">
          {clock(shown)} / {clock(duration)}
        </span>
        <NativeSelect aria-label="Speed" className="w-20" value={speed} onChange={(e) => setSpeed(Number(e.target.value))}>
          <option value={1}>1×</option>
          <option value={2}>2×</option>
          <option value={4}>4×</option>
        </NativeSelect>
      </div>
    </div>
  );
}

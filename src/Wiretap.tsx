import { type ReactNode, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { Snapshot, Summary, TrafficRecord } from "./api";

const BLOCKED = String.raw`\[GhostPrompt\] Blocked dangerous command: [\w ]+`;
const escape = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** Wraps ghost tokens in cyan, real values in `realClass` and blocked commands in red. */
function highlight(text: string, record: TrafficRecord, realClass: string): ReactNode[] {
  const ghosts = new Set(record.hits.map((h) => h.ghost));
  const words = record.hits.flatMap((h) => [h.ghost, h.original]).filter(Boolean).sort((a, b) => b.length - a.length);
  // A capture group makes split() return the matches at the odd positions.
  return text.split(new RegExp(`(${[...words.map(escape), BLOCKED].join("|")})`)).map((part, i) => {
    if (i % 2 === 0) return part;
    const color = ghosts.has(part)
      ? "bg-masked/15 text-masked"
      : part.startsWith("[GhostPrompt]")
        ? "bg-danger/20 text-danger"
        : realClass;
    return (
      <mark key={i} className={`rounded-sm px-0.5 font-semibold ${color}`}>
        {part}
      </mark>
    );
  });
}

type View = { name: string; text: string; real: string };

function Pane({
  title,
  subtitle,
  accent,
  views,
  record,
  empty,
  follow,
}: {
  title: string;
  subtitle: string;
  accent: string;
  views: [View, View];
  record: TrafficRecord;
  empty: string;
  follow?: boolean;
}) {
  const [index, setIndex] = useState(0);
  const { text, real } = views[index];
  const content = useMemo(() => highlight(text, record, real), [text, record, real]);
  const scroller = useRef<HTMLPreElement>(null);
  // Once a reply has been watched live, its last chunk must scroll into view too.
  const live = useRef(false);
  if (follow) live.current = true;
  useLayoutEffect(() => {
    if (live.current && scroller.current) scroller.current.scrollTop = scroller.current.scrollHeight;
  }, [text]);

  return (
    <section aria-label={title} className="flex min-h-80 min-w-0 flex-col rounded-md border border-line bg-panel lg:min-h-0">
      <header className="flex flex-wrap items-center justify-between gap-2 border-b border-line px-4 py-2.5">
        <div>
          <h2 className={`text-[17px] font-semibold leading-tight ${accent}`}>{title}</h2>
          <p className="text-sm text-dim">{subtitle}</p>
        </div>
        <div className="flex rounded-md border border-line p-0.5">
          {views.map((v, i) => (
            <button
              key={v.name}
              type="button"
              aria-pressed={i === index}
              onClick={() => setIndex(i)}
              className={`h-8 rounded px-3 text-sm transition-colors duration-150 ${i === index ? "bg-raised text-ink" : "text-dim hover:text-ink"}`}
            >
              {v.name}
            </button>
          ))}
        </div>
      </header>
      <pre
        ref={scroller}
        tabIndex={0}
        className="min-h-0 flex-1 overflow-y-auto whitespace-pre-wrap p-4 font-mono text-[15px] leading-relaxed [overflow-wrap:anywhere]"
      >
        {text ? content : <span className="text-dim">{empty}</span>}
      </pre>
    </section>
  );
}

const time = (ms: number) => new Date(ms).toLocaleTimeString("en-GB");

function Row({ item, active, onPick }: { item: Summary; active: boolean; onPick: () => void }) {
  return (
    <li>
      <button
        type="button"
        aria-current={active}
        onClick={onPick}
        className={`w-full border-l-2 px-4 py-2.5 text-left transition-colors duration-150 ${active ? "border-masked bg-raised" : "border-transparent hover:bg-raised/60"}`}
      >
        <span className="block truncate font-medium">{item.host}</span>
        <span className="block truncate font-mono text-[13px] text-dim">
          {item.method} {item.path}
        </span>
        <span className="mt-0.5 flex flex-wrap gap-x-3 text-sm tabular-nums">
          <span className="text-dim">{time(item.time)}</span>
          {item.phase === "failed" ? (
            <span className="text-danger">failed</span>
          ) : (
            <span className="text-dim">{item.phase === "done" ? item.status || "sent" : item.phase}</span>
          )}
          {item.hits > 0 && (
            <span className={item.shielded ? "text-masked" : "text-danger"}>
              {item.hits} {item.shielded ? "masked" : "exposed"}
            </span>
          )}
          {item.alerts > 0 && <span className="text-danger">{item.alerts} alert</span>}
        </span>
      </button>
    </li>
  );
}

export function Wiretap({
  snapshot,
  record,
  onPick,
}: {
  snapshot: Snapshot;
  record: TrafficRecord | null;
  onPick: (id: number) => void;
}) {
  // Announce the finished exchange once instead of every streamed chunk.
  const [announcement, announce] = useState("");
  const phase = record?.phase;
  useEffect(() => {
    if (phase === "done") announce("Reply complete.");
    else announce("");
  }, [phase, record?.id]);

  if (!record) {
    return (
      <div className="grid flex-1 place-items-center rounded-md border border-dashed border-line p-8 text-center">
        <div>
          <p className="text-xl font-semibold">No traffic yet</p>
          <p className="mt-1 max-w-prose text-dim">
            Run the simulation, or send a prompt from an AI tool. Requests appear here as they pass.
          </p>
        </div>
      </div>
    );
  }

  const live = record.phase === "waiting" || record.phase === "streaming";
  return (
    <div className="grid min-h-0 flex-1 grid-cols-1 gap-3 lg:grid-cols-[260px_minmax(0,1fr)_minmax(0,1fr)] lg:grid-rows-[minmax(0,1fr)]">
      <p className="sr-only" role="status">
        {announcement}
      </p>
      <nav aria-label="Intercepted requests" className="max-h-60 overflow-y-auto rounded-md border border-line bg-panel lg:max-h-none">
        <ul className="divide-y divide-line/60">
          {snapshot.records.map((item) => (
            <Row key={item.id} item={item} active={item.id === record.id} onPick={() => onPick(item.id)} />
          ))}
        </ul>
      </nav>
      <Pane
        key={`out-${record.id}`}
        title="Outbound to cloud AI"
        subtitle={
          !record.shielded
            ? "Sent unmasked: the shield was off"
            : record.note
              ? "Sent without masking"
              : "Masked before it leaves this machine"
        }
        accent={!record.shielded ? "text-danger" : record.note ? "text-warn" : "text-masked"}
        record={record}
        empty={record.note ?? "Empty body"}
        views={[
          { name: "Sent", text: record.maskedSnippet, real: "bg-danger/20 text-danger" },
          { name: "Original", text: record.originalSnippet, real: "bg-warn/15 text-warn" },
        ]}
      />
      <Pane
        key={`in-${record.id}`}
        title="Inbound to local agent"
        subtitle={record.shielded ? "Real values restored on this machine" : "Passed through unchanged"}
        accent="text-restored"
        record={record}
        follow={live}
        empty={live ? "Waiting for the reply…" : (record.note ?? "The reply had no readable text")}
        views={[
          {
            name: "Restored",
            text: record.inboundClean,
            real: record.shielded ? "bg-restored/15 text-restored" : "bg-danger/20 text-danger",
          },
          { name: "Received", text: record.inboundRaw, real: "bg-danger/20 text-danger" },
        ]}
      />
    </div>
  );
}

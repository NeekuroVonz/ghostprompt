import type { Alert, Snapshot } from "./api";
import { Button } from "./ui";

const time = (ms: number) => new Date(ms).toLocaleTimeString("en-GB");
const sentence = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);

function status(a: Alert): [string, string] {
  if (a.blocked) return ["Blocked", "bg-danger/15 text-danger"];
  if (a.network) return ["Allowed", "bg-raised text-dim"];
  return ["Not blocked", "bg-warn/15 text-warn"];
}

export function AgentCalls({ snapshot, onPick }: { snapshot: Snapshot; onPick: (id: number) => void }) {
  if (!snapshot.alerts.length) {
    return (
      <div className="grid flex-1 place-items-center rounded-md border border-dashed border-line p-8 text-center">
        <div>
          <p className="text-xl font-semibold">No agent calls yet</p>
          <p className="mt-1 max-w-prose text-dim">
            When an AI asks your agent to connect to the internet or to run a dangerous command, it appears here.
          </p>
        </div>
      </div>
    );
  }
  return (
    <ul aria-label="Agent calls" className="divide-y divide-line/60 rounded-md border border-line bg-panel">
      {snapshot.alerts.map((a) => {
        const [label, color] = status(a);
        return (
          <li key={a.id} className="grid gap-x-6 gap-y-2 px-5 py-4 md:grid-cols-[7rem_minmax(0,1fr)_auto]">
            <div className="flex items-center gap-3 md:flex-col md:items-start md:gap-1.5">
              <span className={`rounded px-2 py-0.5 text-sm font-medium ${color}`}>{label}</span>
              <time className="text-sm text-dim tabular-nums">{time(a.time)}</time>
            </div>
            <div className="min-w-0">
              <p className="font-medium break-words">
                {sentence(a.network ? a.detail : `${a.rule}. ${a.detail && sentence(a.detail)}`)}
              </p>
              <code className="mt-1.5 line-clamp-3 font-mono text-[15px] break-all text-dim">{a.command}</code>
              <p className="mt-1.5 text-sm text-dim">Asked by a reply from {a.host}</p>
            </div>
            {snapshot.records.some((r) => r.id === a.record) && (
              <Button className="justify-self-start" onClick={() => onPick(a.record!)}>
                Show reply
              </Button>
            )}
          </li>
        );
      })}
    </ul>
  );
}

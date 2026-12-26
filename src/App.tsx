import { useState } from "react";
import { AgentCalls } from "./AgentCalls";
import { type Snapshot, useApps, useBackend } from "./api";
import { Rules } from "./Rules";
import { Button, Notice, Switch } from "./ui";
import { Wiretap } from "./Wiretap";

function Kpi({ label, value, detail, color = "" }: { label: string; value: number; detail: string; color?: string }) {
  return (
    <div className="bg-panel px-3.5 py-3 lg:px-5">
      <dt className="text-[15px] text-dim">{label}</dt>
      <dd className={`text-4xl font-semibold leading-tight tracking-tight tabular-nums ${color}`}>
        {value.toLocaleString("en-US")}
      </dd>
      <dd className="text-sm text-dim">{detail}</dd>
    </div>
  );
}

function Kpis({ s }: { s: Snapshot }) {
  return (
    <dl className="grid grid-cols-2 gap-px overflow-hidden rounded-md border border-line bg-line lg:grid-cols-4">
      <Kpi label="Secrets shielded" value={s.secretsShielded} detail={`${s.vaultSize} values in RAM`} color="text-masked" />
      <Kpi label="Requests inspected" value={s.requestsInspected} detail={`${s.config.domains.length} hosts intercepted`} />
      <Kpi
        label="Injections blocked"
        value={s.injectionsBlocked}
        detail={`${s.injectionsDetected} detected`}
        color={s.injectionsDetected ? "text-danger" : ""}
      />
      <Kpi
        label="Leaked bytes"
        value={s.leakedBytes}
        detail={s.leakedBytes ? "Sent while the shield was off" : "None sent with the shield off"}
        color={s.leakedBytes ? "text-danger" : "text-restored"}
      />
    </dl>
  );
}

export default function App() {
  const [picked, setPicked] = useState<number | null>(null);
  const [tab, setTab] = useState<"wiretap" | "calls" | "rules">("wiretap");
  const [dismissed, setDismissed] = useState(0);
  const [seenCrashes, setSeenCrashes] = useState(0);
  const [kept, setKept] = useState<string[]>([]);
  const [busy, setBusy] = useState<"demo" | "ca" | null>(null);
  const { snapshot: s, record, error, setError, run } = useBackend(picked);
  const apps = useApps(!!s?.shield);

  if (!s) return <p className="p-8 text-dim">{error ?? "Starting…"}</p>;

  const during = async (what: "demo" | "ca", work: Promise<unknown>) => {
    setBusy(what);
    await work;
    setBusy(null);
  };
  const demo = () => {
    setPicked(null);
    setTab("wiretap");
    during("demo", run("run_demo"));
  };
  const alert = s.alerts.find((a) => !a.network && a.id > dismissed);

  return (
    <div className="flex min-h-full flex-col gap-3 p-4 lg:h-full lg:min-h-0 lg:px-6">
      <header className="flex flex-wrap items-center gap-x-6 gap-y-3">
        <div className="flex items-center gap-4">
          <Switch on={s.shield} label="Shield" onChange={(on) => run("set_shield", { on })} disabled={!!s.proxyError && !s.shield} />
          <div>
            <h1 className="text-2xl font-semibold leading-tight tracking-tight">GhostPrompt</h1>
            <p className={`text-[15px] font-medium leading-tight ${s.shield ? "text-restored" : "text-danger"}`}>
              Shield {s.shield ? "on" : "off"}
            </p>
          </div>
        </div>
        <dl className="flex flex-wrap gap-x-6 gap-y-1 text-[15px] lg:ml-auto">
          <div className="flex gap-2">
            <dt className="text-dim">Local CA</dt>
            <dd className={s.caTrusted ? "text-restored" : "text-warn"}>{s.caTrusted ? "Trusted" : "Not trusted"}</dd>
          </div>
          <div className="flex gap-2">
            <dt className="text-dim">Proxy</dt>
            <dd className="font-mono">{s.proxyError ? "stopped" : `127.0.0.1:${s.port}`}</dd>
          </div>
        </dl>
        <div className="flex flex-wrap gap-2">
          <Button disabled={busy === "ca"} onClick={() => during("ca", run("set_ca_trust", { on: !s.caTrusted }))}>
            {s.caTrusted ? "Uninstall CA" : "Install CA"}
          </Button>
          <Button onClick={() => run("clear_vault")}>Clear RAM vault</Button>
        </div>
      </header>

      {s.proxyError && (
        <Notice tone="danger">
          {s.proxyError}
          {s.shield && " AI apps stay blocked. Restart GhostPrompt, or turn the shield off to connect without masking."}
        </Notice>
      )}
      {s.crashes > seenCrashes && (
        <Notice tone="danger" actions={<Button onClick={() => setSeenCrashes(s.crashes)}>Dismiss</Button>}>
          An internal error stopped a connection. The shield is still on. If an AI app keeps failing, restart GhostPrompt.
        </Notice>
      )}
      {error && (
        <Notice tone="danger" actions={<Button onClick={() => setError(null)}>Dismiss</Button>}>
          {error}
        </Notice>
      )}
      {!["windows", "macos"].includes(s.os) && (
        <Notice tone="warn">Development mode: system proxy and CA changes work on Windows and macOS only.</Notice>
      )}
      {s.shield && !s.caTrusted && (
        <Notice tone="warn">AI apps cannot connect until you install the CA or turn the shield off.</Notice>
      )}
      {s.shield &&
        apps
          .filter((app) => app.state === "unprotected")
          .map((app) => (
            <Notice key={app.name} tone="warn" actions={<Button onClick={() => setTab("rules")}>How to protect it</Button>}>
              <strong className="font-semibold">{app.name}</strong> is open without protection. Its agent ignores the
              system proxy, so its prompts leave unmasked.
            </Notice>
          ))}
      {s.caTrusted &&
        s.blocked
          .filter((host) => tab === "rules" || !kept.includes(host))
          .map((host) => (
            <Notice
              key={host}
              tone="warn"
              actions={
                <div className="flex flex-wrap gap-2">
                  {!kept.includes(host) && <Button onClick={() => setKept([...kept, host])}>Keep blocked</Button>}
                  <Button
                    onClick={() => {
                      setKept(kept.filter((h) => h !== host));
                      run("let_through", { host });
                    }}
                  >
                    Let through unmasked
                  </Button>
                </div>
              }
            >
              <strong className="font-semibold">{host}</strong> is blocked. An app refused the local certificate, so
              nothing was sent. If you let it through, everything that any app sends there leaves unmasked.
            </Notice>
          ))}
      {s.bypassed.map((host) => (
        <Notice key={host} tone="warn" actions={<Button onClick={() => run("inspect_again", { host })}>Mask again</Button>}>
          <strong className="font-semibold">{host}</strong> passes through without masking, because you allowed it.
        </Notice>
      ))}

      <Kpis s={s} />

      {alert && (
        <div role="alert" className="flex flex-wrap items-center gap-x-6 gap-y-3 rounded-md bg-danger px-5 py-3 text-canvas">
          <div className="min-w-0 flex-1 basis-72">
            <p className="text-xl font-bold leading-snug">
              {alert.blocked ? "Dangerous command blocked" : "Dangerous command detected"}: {alert.rule}
            </p>
            <code className="line-clamp-2 break-all font-mono text-[15px] font-medium">{alert.command}</code>
          </div>
          <button
            type="button"
            onClick={() => setDismissed(alert.id)}
            className="h-10 rounded-md bg-canvas px-4 text-[15px] font-medium text-ink transition duration-150 ease-out hover:bg-raised active:scale-[0.98]"
          >
            Dismiss alert
          </button>
        </div>
      )}

      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex gap-1" role="group" aria-label="View">
          {(["wiretap", "calls", "rules"] as const).map((name) => (
            <button
              key={name}
              type="button"
              aria-pressed={tab === name}
              onClick={() => setTab(name)}
              className={`h-10 whitespace-nowrap rounded-md px-2 text-[15px] font-medium sm:px-4 sm:text-[17px] transition-colors duration-150 ${tab === name ? "bg-raised text-ink" : "text-dim hover:text-ink"}`}
            >
              {{ wiretap: "Live wiretap", calls: "Agent calls", rules: "Rules and hosts" }[name]}
              {name === "calls" && s.alerts.length > 0 && (
                <span className="ml-2 text-[15px] text-dim tabular-nums max-sm:hidden">{s.alerts.length}</span>
              )}
            </button>
          ))}
        </div>
        <Button tone="primary" onClick={demo} disabled={busy === "demo" || !!s.proxyError}>
          {busy === "demo" ? "Simulation running…" : "Run demo simulation"}
        </Button>
      </div>

      <main className="flex min-h-0 flex-1 flex-col lg:overflow-y-auto">
        {tab === "wiretap" && <Wiretap snapshot={s} record={record} onPick={setPicked} />}
        {tab === "calls" && (
          <AgentCalls
            snapshot={s}
            onPick={(id) => {
              setPicked(id);
              setTab("wiretap");
            }}
          />
        )}
        {tab === "rules" && <Rules snapshot={s} apps={apps} run={run} />}
      </main>
    </div>
  );
}

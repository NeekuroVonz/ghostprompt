import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { useCallback, useEffect, useState } from "react";

// These mirror the serialized structs in src-tauri/src/state.rs.
export type Config = { domains: string[]; keywords: string[]; redactSecrets: boolean; blockInjections: boolean; hostsVersion: number };
export type Hit = { kind: "secret" | "ip" | "email" | "phone" | "table" | "host" | "id"; original: string; ghost: string };
export type Summary = {
  id: number;
  time: number;
  method: string;
  host: string;
  path: string;
  status: number;
  phase: "waiting" | "streaming" | "done" | "failed";
  shielded: boolean;
  hits: number;
  alerts: number;
};
export type TrafficRecord = Omit<Summary, "hits" | "alerts"> & {
  hits: Hit[];
  alerts: string[];
  note: string | null;
  originalSnippet: string;
  maskedSnippet: string;
  inboundRaw: string;
  inboundClean: string;
};
export type Alert = {
  id: number;
  time: number;
  record: number | null;
  host: string;
  rule: string;
  /** What the command does; empty when it does not connect to the outside. */
  detail: string;
  command: string;
  blocked: boolean;
  /** An ordinary network call rather than a danger. */
  network: boolean;
};
export type Snapshot = {
  shield: boolean;
  os: string;
  caTrusted: boolean;
  port: number;
  proxyError: string | null;
  config: Config;
  secretsShielded: number;
  requestsInspected: number;
  injectionsDetected: number;
  injectionsBlocked: number;
  leakedBytes: number;
  vaultSize: number;
  records: Summary[];
  alerts: Alert[];
  /** Hosts whose certificate was refused; nothing is sent until the user lets them through. */
  blocked: string[];
  bypassed: string[];
  crashes: number;
};

/** A desktop app whose helpers ignore the system proxy, so it has to be opened from here. */
export type AiApp = { name: string; state: "closed" | "protected" | "unprotected" };

export function useApps(shield: boolean) {
  const [apps, setApps] = useState<AiApp[]>([]);
  useEffect(() => {
    if (!shield) return;
    const load = () => invoke<AiApp[]>("ai_apps").then(setApps, () => {});
    load();
    const timer = window.setInterval(load, 4000);
    return () => window.clearInterval(timer);
  }, [shield]);
  return apps;
}

/** Live backend state. `picked` is the request to inspect; null follows the newest one. */
export function useBackend(picked: number | null) {
  const [snapshot, setSnapshot] = useState<Snapshot | null>(null);
  const [record, setRecord] = useState<TrafficRecord | null>(null);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    const next = await invoke<Snapshot>("get_state");
    const id = picked ?? next.records[0]?.id;
    setRecord(id === undefined ? null : await invoke<TrafficRecord | null>("get_record", { id }));
    setSnapshot(next);
  }, [picked]);

  useEffect(() => {
    // Streaming fires an event per chunk; one refresh per 80 ms is enough.
    let timer: number | undefined;
    const load = () => refresh().catch((e) => setError(String(e)));
    const unlisten = listen("changed", () => {
      timer ??= window.setTimeout(() => {
        timer = undefined;
        load();
      }, 80);
    });
    load();
    return () => {
      window.clearTimeout(timer);
      unlisten.then((stop) => stop());
    };
  }, [refresh]);

  /** Runs a command; a failure is shown to the user. Returns whether it worked. */
  const run = useCallback(
    async (command: string, args?: Record<string, unknown>) => {
      try {
        setError(null);
        await invoke(command, args);
        return true;
      } catch (e) {
        setError(String(e));
        return false;
      } finally {
        await refresh().catch(() => {});
      }
    },
    [refresh],
  );

  return { snapshot, record, error, setError, run };
}

export type Run = ReturnType<typeof useBackend>["run"];

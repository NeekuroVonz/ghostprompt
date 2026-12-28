import { type FormEvent, useState } from "react";
import type { AiApp, Config, Run, Snapshot } from "./api";
import { Button, Switch } from "./ui";

function ListEditor({
  title,
  help,
  placeholder,
  addLabel,
  items,
  onSave,
}: {
  title: string;
  help: string;
  placeholder: string;
  addLabel: string;
  items: string[];
  onSave: (items: string[]) => Promise<boolean>;
}) {
  const [draft, setDraft] = useState("");
  const add = async (e: FormEvent) => {
    e.preventDefault();
    if (draft.trim() && (await onSave([...items, draft.trim()]))) setDraft("");
  };
  return (
    <section className="rounded-md border border-line bg-panel p-5">
      <h2 className="text-xl font-semibold">{title}</h2>
      <p className="mt-1 max-w-prose text-dim">{help}</p>
      <form onSubmit={add} className="mt-4 flex gap-2">
        <input
          aria-label={addLabel}
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          placeholder={placeholder}
          spellCheck={false}
          autoCapitalize="off"
          className="h-10 min-w-0 flex-1 rounded-md border border-line bg-canvas px-3 font-mono text-[15px] placeholder:text-dim"
        />
        <Button type="submit" disabled={!draft.trim()}>
          {addLabel}
        </Button>
      </form>
      <ul className="mt-3 divide-y divide-line/60">
        {items.map((item) => (
          <li key={item} className="flex items-center justify-between gap-3 py-1.5">
            <span className="min-w-0 break-all font-mono text-[15px]">{item}</span>
            <button
              type="button"
              aria-label={`Remove ${item}`}
              onClick={() => onSave(items.filter((i) => i !== item))}
              className="h-9 rounded px-3 text-[15px] text-dim transition-colors duration-150 hover:bg-raised hover:text-danger"
            >
              Remove
            </button>
          </li>
        ))}
      </ul>
    </section>
  );
}

function Toggle({ title, help, on, onChange }: { title: string; help: string; on: boolean; onChange: (on: boolean) => void }) {
  return (
    <div className="flex items-start justify-between gap-6 rounded-md border border-line bg-panel p-5">
      <div>
        <h2 className="text-xl font-semibold">{title}</h2>
        <p className="mt-1 max-w-prose text-dim">{help}</p>
      </div>
      <Switch on={on} label={title} onChange={onChange} />
    </div>
  );
}

// Mirrors the patterns in src-tauri/src/vault.rs and sql.rs.
const AUTOMATIC = [
  ["API keys and tokens", "Known formats such as sk-, ghp_, AKIA, xai- and JWT, webhook addresses, and values named api_key, secret or token", "API_KEY=…"],
  ["Passwords", "In settings, connection strings and database URLs", "Password=…"],
  ["SQL table names", "Tables in queries and ORM code. Names like ship_orders are then masked in the whole chat", "FROM ship_orders"],
  ["Internal hosts", "Names with internal, intranet, corp, lan or local, and servers in connection strings", "db-1.corp"],
  ["Internal IP addresses", "10.x, 172.16 to 172.31 and 192.168.x", "10.24.8.15"],
  ["Email addresses", "Any address", "mai.tran@harborline.example"],
  ["Phone numbers", "Vietnamese mobile numbers and numbers that start with +", "0912 345 678"],
  ["ID and card numbers", "Bank cards, IBAN, US social security numbers and Vietnamese citizen IDs", "079123456789"],
];

const APP_STATE = {
  closed: ["Closed", "text-dim"],
  protected: ["Open and protected", "text-restored"],
  unprotected: ["Open without protection. Quit it first", "text-warn"],
};

export function Rules({ snapshot, apps, run }: { snapshot: Snapshot; apps: AiApp[]; run: Run }) {
  const save = (change: Partial<Config>) => run("save_config", { config: { ...snapshot.config, ...change } });
  const { domains, keywords, redactSecrets, blockInjections } = snapshot.config;
  const mac = snapshot.os === "macos";
  return (
    <div className="grid grid-cols-1 items-start gap-3 lg:grid-cols-2">
      {snapshot.shield && apps.length > 0 && (
        <section className="rounded-md border border-line bg-panel p-5 lg:col-span-2">
          <h2 className="text-xl font-semibold">Apps to open from here</h2>
          <p className="mt-1 max-w-prose text-dim">
            The coding agents in these apps ignore the system proxy. Quit the app, then open it here. It goes offline
            when you quit GhostPrompt, until you open it again.
          </p>
          <ul className="mt-3 divide-y divide-line/60">
            {apps.map(({ name, state }) => (
              <li key={name} className="flex flex-wrap items-center justify-between gap-x-6 gap-y-2 py-2.5">
                <div>
                  <p className="font-medium">{name}</p>
                  <p className={`text-[15px] ${APP_STATE[state][1]}`}>{APP_STATE[state][0]}</p>
                </div>
                <Button disabled={state !== "closed"} onClick={() => run("open_app", { name })}>
                  Open {name}
                </Button>
              </li>
            ))}
          </ul>
        </section>
      )}
      <section className="rounded-md border border-line bg-panel p-5 lg:col-span-2">
        <h2 className="text-xl font-semibold">Masked automatically</h2>
        <p className="mt-1 max-w-prose text-dim">These rules are always on while the shield is on. You do not need to add anything.</p>
        <ul className="mt-3 divide-y divide-line/60">
          {AUTOMATIC.map(([name, detail, example]) => (
            <li key={name} className="grid gap-x-6 py-2.5 md:grid-cols-[13rem_1fr_auto]">
              <span className="font-medium">{name}</span>
              <span className="text-dim">{detail}</span>
              <span className="break-all font-mono text-[15px] text-masked">{example}</span>
            </li>
          ))}
        </ul>
      </section>
      <Toggle
        title="One-way redact secrets"
        help="API keys and passwords stay as ghost tokens in chat text. Tool calls get the real value, so files the agent saves stay correct."
        on={redactSecrets}
        onChange={(redactSecrets) => save({ redactSecrets })}
      />
      <Toggle
        title="Active block mode"
        help="Dangerous commands, and commands that would send a real key out, are replaced with a harmless echo. When off, you only get an alert."
        on={blockInjections}
        onChange={(blockInjections) => save({ blockInjections })}
      />
      <ListEditor
        title="Extra keywords (optional)"
        help="Names the rules above cannot know, such as projects or customers. Upper and lower case both match."
        placeholder="Project Neptune"
        addLabel="Add keyword"
        items={keywords}
        onSave={(keywords) => save({ keywords })}
      />
      <ListEditor
        title="Intercepted hosts"
        help="Only these hosts go through GhostPrompt. All other traffic connects directly."
        placeholder="api.example.com or *.example.com"
        addLabel="Add host"
        items={domains}
        onSave={(domains) => save({ domains })}
      />
      <section className="rounded-md border border-line bg-panel p-5 lg:col-span-2">
        <h2 className="text-xl font-semibold">Command-line agents</h2>
        <p className="mt-1 max-w-prose text-dim">
          Node.js and Python ignore the system proxy setting. Run this in {mac ? "the terminal" : "PowerShell"} before you
          start the agent:
        </p>
        <code className="mt-3 block select-all break-all rounded-md border border-line bg-canvas p-3 font-mono text-[15px]">
          {mac ? "export HTTPS_PROXY=" : "$env:HTTPS_PROXY = "}"http://127.0.0.1:{snapshot.port}"
        </code>
      </section>
    </div>
  );
}

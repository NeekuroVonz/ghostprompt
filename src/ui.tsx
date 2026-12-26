import type { ButtonHTMLAttributes, ReactNode } from "react";

const TONES = {
  primary: "bg-masked text-canvas hover:bg-[#8af2fb]",
  quiet: "border border-line bg-panel text-ink hover:bg-raised",
};

export function Button({
  tone = "quiet",
  className = "",
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & { tone?: keyof typeof TONES }) {
  return (
    <button
      type="button"
      className={`h-10 shrink-0 whitespace-nowrap rounded-md px-4 text-[15px] font-medium transition duration-150 ease-out active:scale-[0.98] disabled:opacity-50 ${TONES[tone]} ${className}`}
      {...props}
    />
  );
}

export function Switch({
  on,
  label,
  onChange,
  disabled,
}: {
  on: boolean;
  label: string;
  onChange: (on: boolean) => void;
  disabled?: boolean;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={on}
      aria-label={label}
      disabled={disabled}
      onClick={() => onChange(!on)}
      className={`relative h-8 w-14 shrink-0 rounded-full border transition-colors duration-150 disabled:opacity-50 ${on ? "border-restored bg-restored" : "border-dim/60 bg-raised"}`}
    >
      <span
        className={`absolute left-1 top-[3px] size-6 rounded-full transition-transform duration-150 ease-out ${on ? "translate-x-[22px] bg-canvas" : "bg-dim"}`}
      />
    </button>
  );
}

export function Notice({ tone, children, actions }: { tone: "danger" | "warn"; children: ReactNode; actions?: ReactNode }) {
  return (
    <div
      role={tone === "danger" ? "alert" : "status"}
      className={`flex flex-wrap items-center gap-x-4 gap-y-2 rounded-md border px-4 py-2 ${tone === "danger" ? "border-danger/60 bg-danger/10" : "border-warn/40 bg-warn/5"}`}
    >
      <div className="min-w-0 flex-1 basis-64 break-words">{children}</div>
      {actions}
    </div>
  );
}

import { type ConnectionState, useBackendHealth } from "../hooks/useBackendHealth";

// The label carries the meaning; colour is only a secondary cue.
const APPEARANCE: Record<ConnectionState, { label: string; dot: string }> = {
  checking: { label: "Checking backend…", dot: "bg-slate-400" },
  connected: { label: "Backend connected", dot: "bg-emerald-500" },
  unreachable: { label: "Backend unreachable", dot: "bg-red-500" },
};

export function ConnectionStatus() {
  const { label, dot } = APPEARANCE[useBackendHealth()];

  return (
    <p
      role="status"
      className="flex items-center gap-2 rounded-full border border-slate-700 px-3 py-1 text-sm text-slate-200"
    >
      <span aria-hidden="true" className={`size-2 rounded-full ${dot}`} />
      {label}
    </p>
  );
}

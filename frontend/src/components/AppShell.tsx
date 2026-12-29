import type { ReactNode } from "react";

import { ConnectionStatus } from "./ConnectionStatus";

export function AppShell({ children }: { children: ReactNode }) {
  return (
    <div className="min-h-screen bg-slate-50 text-slate-900">
      <header className="bg-slate-900">
        <div className="mx-auto flex max-w-5xl flex-wrap items-center justify-between gap-3 px-6 py-4">
          <div>
            <p className="text-lg font-semibold text-white">Sentinel Gate</p>
            <p className="text-sm text-slate-400">Change control for AI agents</p>
          </div>
          <ConnectionStatus />
        </div>
      </header>
      <main className="mx-auto max-w-5xl px-6 py-10">{children}</main>
    </div>
  );
}

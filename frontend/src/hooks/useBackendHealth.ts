import { useEffect, useState } from "react";

import { checkHealth } from "../api/health";

export type ConnectionState = "checking" | "connected" | "unreachable";

const POLL_INTERVAL_MS = 10_000;

export function useBackendHealth(): ConnectionState {
  const [state, setState] = useState<ConnectionState>("checking");

  useEffect(() => {
    const controller = new AbortController();
    let timer: number | undefined;

    async function poll(): Promise<void> {
      let next: ConnectionState;
      try {
        await checkHealth(controller.signal);
        next = "connected";
      } catch {
        next = "unreachable";
      }
      if (controller.signal.aborted) return;
      setState(next);
      // Schedule after completion so slow requests never overlap.
      timer = window.setTimeout(() => void poll(), POLL_INTERVAL_MS);
    }

    void poll();
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, []);

  return state;
}

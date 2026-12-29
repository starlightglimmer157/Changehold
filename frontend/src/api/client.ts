// Requests use a same-origin path. In development the Vite server forwards it to
// the backend (see vite.config.ts).
const API_BASE_PATH = "/api";
const REQUEST_TIMEOUT_MS = 5000;

export async function getJson(path: string, signal: AbortSignal): Promise<unknown> {
  const response = await fetch(`${API_BASE_PATH}${path}`, {
    headers: { Accept: "application/json" },
    signal: AbortSignal.any([signal, AbortSignal.timeout(REQUEST_TIMEOUT_MS)]),
  });
  if (!response.ok) {
    throw new Error(`Request failed with status ${String(response.status)}`);
  }
  return response.json();
}

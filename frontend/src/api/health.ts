import { getJson } from "./client";

/** Resolves only if the response is a healthy Sentinel Gate backend; throws otherwise. */
export async function checkHealth(signal: AbortSignal): Promise<void> {
  const body = await getJson("/health", signal);
  const healthy =
    typeof body === "object" &&
    body !== null &&
    "status" in body &&
    body.status === "ok" &&
    "service" in body &&
    body.service === "sentinel-gate";
  if (!healthy) {
    throw new Error("Unexpected health response");
  }
}

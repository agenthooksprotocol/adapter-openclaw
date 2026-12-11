// Secrets the operator configures in `plugins.entries.agent-hooks-protocol.config.secrets`:
// a literal, or an OpenClaw-style reference to an environment variable or a file.
import { existsSync, readFileSync } from "node:fs";

export type SecretInput = string | { source: "env" | "file"; provider?: string; id: string };

export function resolveSecret(input: unknown, environment: Record<string, string | undefined>): string | undefined {
  if (typeof input === "string") return input || undefined;
  if (!input || typeof input !== "object") return undefined;
  const { source, id } = input as { source?: unknown; id?: unknown };
  if (typeof id !== "string" || !id) return undefined;
  if (source === "env") return environment[id] || undefined;
  if (source === "file") return existsSync(id) ? readFileSync(id, "utf8").trim() || undefined : undefined;
  return undefined;
}

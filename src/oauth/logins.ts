// MCP-aligned OAuth 2.1 sign-in for HTTP backends in hooks.json, backed directly
// by OpenClaw's shared plugin state (shared between the Gateway and `openclaw ahp`).
//
// Deliveries never start an interactive login or register a client. Only
// `openclaw ahp login` initiates a browser flow, and only its terminal prints the
// authorization URL. The browser returns to the Gateway's `/ahp/oauth/callback`
// route (or the user pastes the callback URL into `openclaw ahp complete <url>`).
import { createHash } from "node:crypto";
import type { AuthContext, AuthProviderResolver } from "agenthooksprotocol/client";
import {
  auth,
  OAuthError,
  type FetchLike,
  type OAuthClientInformation,
  type OAuthClientInformationFull,
  type OAuthClientMetadata,
  type OAuthClientProvider,
  type OAuthTokens,
} from "agenthooksprotocol/oauth";
import { resolveSecret } from "./secrets.js";
import { backendSettings, type BackendSettings } from "./settings.js";

export const CALLBACK_PATH = "/ahp/oauth/callback";
const DEFAULT_PORT = 18789;
const COMPLETION_MS = 60_000;

/** Minimal interface over OpenClaw's `PluginStateKeyedStore`. */
export interface KeyedStore<T> {
  lookup(key: string): Promise<T | undefined>;
  register(key: string, value: T, opts?: { ttlMs?: number }): Promise<void>;
  delete(key: string): Promise<boolean>;
  consume?(key: string): Promise<T | undefined>;
  entries?(): Promise<{ key: string; value: T }[]>;
}

/** Retained credentials per backend in OpenClaw plugin state. */
export interface StoredCredentials {
  tokens?: OAuthTokens;
  clientInformation?: OAuthClientInformation;
}

/** Short-lived pending login or completion outcome in OpenClaw plugin state. */
export type PendingEntry =
  | {
      kind: "pending";
      backendId: string;
      codeVerifier: string;
      clientInformation?: OAuthClientInformation;
      expiresAt: number;
    }
  | {
      kind: "completion";
      backendId: string;
      outcome: string;
    };

/** `plugins.entries.agent-hooks-protocol.config`: OpenClaw-specific settings. */
export interface PluginSettings {
  /** The Gateway as a browser reaches it, when not at 127.0.0.1 (a proxy, Tailscale). */
  publicUrl?: string;
  /** Values for `tokenRef` and `clientSecretRef`, by reference: a literal, or an
   * OpenClaw SecretRef to an environment variable or a file. */
  secrets?: Record<string, unknown>;
}

type Backend = Record<string, unknown> & { id: string };

export type Status =
  | { state: "authorized" }
  | { state: "client-credentials" }
  | { state: "bearer" }
  | { state: "needs-login"; scopes?: readonly string[] }
  | { state: "failing"; reason: string }
  | { state: "not-configured" };

export interface LoginHost {
  records: KeyedStore<StoredCredentials>;
  pending: KeyedStore<PendingEntry>;
  settings: PluginSettings;
  environment: Record<string, string | undefined>;
  /** The Gateway's port, as OpenClaw's own CLI resolves it: a sign-in returns there. */
  port: () => number;
  backends: () => Backend[];
  log: (text: string) => void;
  warn: (text: string) => void;
  /** Optional fetch override (used in unit tests). */
  fetchFn?: FetchLike;
}

/** The Gateway's port as OpenClaw's CLI resolves it: OPENCLAW_GATEWAY_PORT, then `gateway.port`. */
export function configuredPort(config: { gateway?: { port?: unknown } } | undefined, environment: Record<string, string | undefined>): number {
  const env = Number(environment.OPENCLAW_GATEWAY_PORT);
  if (Number.isInteger(env) && env > 0) return env;
  const port = config?.gateway?.port;
  return typeof port === "number" && port > 0 ? port : DEFAULT_PORT;
}

/** `publicUrl`: HTTPS, or HTTP on a loopback IP literal (RFC 8252: not `localhost`); no credentials, query or
 * fragment. A path prefix is kept: `https://host/gw` redirects to
 * `https://host/gw/ahp/oauth/callback`, for a proxy that strips it. */
export function publicBase(value: unknown): { base?: string; problem?: string } {
  if (value === undefined) return {};
  let url: URL;
  try { url = new URL(String(value)); } catch { return { problem: "publicUrl is not a URL; ignored" }; }
  const loopback = ["127.0.0.1", "[::1]"].includes(url.hostname);
  if (url.protocol !== "https:" && !(url.protocol === "http:" && loopback)) return { problem: "publicUrl is not https (or http on 127.0.0.1 or [::1]); ignored" };
  if (url.username || url.password || url.search || url.hash) return { problem: "publicUrl has credentials, a query or a fragment; ignored" };
  return { base: `${url.origin}${url.pathname.replace(/\/+$/, "")}` };
}

function object(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

const pendingKey = (state: string) => `pending:${state}`;
const completionKey = (state: string) => `done:${createHash("sha256").update(state).digest("hex")}`;
const errorCode = (error: unknown) => error instanceof OAuthError ? error.errorCode : error instanceof Error ? error.message : String(error);

export class Logins {
  readonly #host: LoginHost;
  readonly #settings = new Map<string, BackendSettings>();
  /** Backends the Gateway log has said need a sign-in: once, until signed in. */
  readonly #hinted = new Set<string>();
  readonly #checking = new Set<string>();
  readonly #publicBase: string | undefined;

  constructor(host: LoginHost) {
    this.#host = host;
    const { base, problem } = publicBase(host.settings.publicUrl);
    if (problem) host.warn(`Agent Hooks Protocol: ${problem}`);
    this.#publicBase = base;
  }

  /** Each login's redirect: the Gateway's route, at `publicUrl` or on its loopback port. */
  get redirectUri(): string {
    return this.#publicBase ? `${this.#publicBase}${CALLBACK_PATH}` : this.loopbackUri;
  }

  /** The Gateway's route on its loopback port, which `openclaw ahp` on its host can
   * reach even where the host cannot reach its own `publicUrl`. */
  get loopbackUri(): string {
    return `http://127.0.0.1:${this.#host.port()}${CALLBACK_PATH}`;
  }

  resolveReference(reference: string): string | undefined {
    return resolveSecret(this.#host.settings.secrets?.[reference], this.#host.environment);
  }

  backend(id: string): Backend | undefined {
    return this.#host.backends().find((backend) => backend.id === id);
  }

  /** Event endpoint URL for HTTP backends; undefined for stdio backends. */
  serverUrl(backend: Backend): string | undefined {
    const transport = backend.transport as { type?: string; url?: string } | undefined;
    return transport?.type === "http" && typeof transport.url === "string" ? transport.url : undefined;
  }

  #settingsFor(id: string): BackendSettings {
    let settings = this.#settings.get(id);
    if (settings) return settings;
    const parsed = backendSettings(this.backend(id) ?? { id });
    for (const problem of parsed.problems) this.#host.warn(`Agent Hooks Protocol: ${problem}`);
    this.#settings.set(id, (settings = parsed.settings));
    return settings;
  }

  #presetFor(backend: Backend): Record<string, unknown> | undefined {
    return object(backend.authentication) && backend.authentication.type === "oauth"
      ? backend.authentication
      : undefined;
  }

  #scopesFor(backend: Backend): string | undefined {
    const settings = this.#settingsFor(backend.id);
    const preset = this.#presetFor(backend);
    const scopes = settings.scopes ?? (Array.isArray(preset?.scopes) ? preset.scopes.filter((s): s is string => typeof s === "string") : undefined);
    return scopes?.length ? scopes.join(" ") : undefined;
  }

  #staticClientInfo(backend: Backend): OAuthClientInformation | undefined {
    const settings = this.#settingsFor(backend.id);
    const preset = this.#presetFor(backend);
    const clientId = settings.clientId ?? (typeof preset?.clientId === "string" ? preset.clientId : undefined);
    if (!clientId) return undefined;
    const secretRef = settings.clientSecretRef ?? (typeof preset?.clientSecretRef === "string" ? preset.clientSecretRef : undefined);
    if (secretRef === undefined) return { client_id: clientId };
    const clientSecret = this.resolveReference(secretRef);
    if (clientSecret === undefined) {
      throw new OAuthError("invalid_client", `Secret reference "${secretRef}" could not be resolved`);
    }
    return { client_id: clientId, client_secret: clientSecret };
  }

  #clientMetadata(backend: Backend, confidential: boolean, flow: "authorization_code_pkce" | "client_credentials"): OAuthClientMetadata {
    const settings = this.#settingsFor(backend.id);
    const scope = this.#scopesFor(backend);
    if (flow === "client_credentials") {
      return {
        grant_types: ["client_credentials"],
        token_endpoint_auth_method: confidential ? "client_secret_basic" : "none",
        client_name: settings.registration?.clientName ?? "OpenClaw (Agent Hooks Protocol)",
        software_id: "@agenthooksprotocol/adapter-openclaw",
        ...(scope ? { scope } : {}),
      };
    }
    return {
      redirect_uris: [this.redirectUri],
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: confidential ? "client_secret_basic" : "none",
      client_name: settings.registration?.clientName ?? "OpenClaw (Agent Hooks Protocol)",
      software_id: "@agenthooksprotocol/adapter-openclaw",
      ...(scope ? { scope } : {}),
    };
  }

  /** How a backend authenticates, before anything is asked of the network. */
  kind(backend: Backend): "bearer" | "client-credentials" | "login" | "none" | "stdio" {
    if (!this.serverUrl(backend)) return "stdio";
    const headers = (backend.transport as { headers?: Record<string, unknown> }).headers ?? {};
    const binding = backend.authentication as { type?: string; flow?: string } | undefined;
    if (binding?.type === "bearer" || Object.keys(headers).some((name) => name.toLowerCase() === "authorization")) return "bearer";
    const settings = this.#settingsFor(backend.id);
    if (binding?.type === "oauth" || settings.configured) {
      return (settings.flow ?? binding?.flow) === "client_credentials" ? "client-credentials" : "login";
    }
    return "none";
  }

  /**
   * Per-endpoint `OAuthClientProvider` resolver for `Hooks({ authProvider })`.
   *
   * For interactive backends that have not been signed in yet, returns `undefined`
   * so deliveries never trigger dynamic client registration or interactive redirects.
   */
  authProvider(): AuthProviderResolver {
    return async (context: AuthContext): Promise<OAuthClientProvider | undefined> => {
      if (!context.backendId) return undefined;
      const backend = this.backend(context.backendId);
      if (!backend) return undefined;
      const kind = this.kind(backend);
      if (kind === "client-credentials") {
        return this.#clientCredentialsProvider(backend);
      }
      if (kind !== "login") return undefined;
      const stored = await this.#host.records.lookup(backend.id);
      if (!stored?.tokens?.access_token) return undefined;
      return this.#deliveryProvider(backend);
    };
  }

  #clientCredentialsProvider(backend: Backend): OAuthClientProvider {
    const clientInfo = this.#staticClientInfo(backend);
    const scope = this.#scopesFor(backend);
    const records = this.#host.records;
    return {
      redirectUrl: undefined,
      clientMetadata: this.#clientMetadata(backend, Boolean(clientInfo?.client_secret), "client_credentials"),
      clientInformation: () => clientInfo,
      tokens: async () => (await records.lookup(backend.id))?.tokens,
      saveTokens: async (tokens: OAuthTokens) => {
        const current = await records.lookup(backend.id);
        await records.register(backend.id, { ...current, tokens });
      },
      redirectToAuthorization: () => {
        throw new OAuthError("unsupported_grant_type", "client_credentials does not support interactive redirects");
      },
      saveCodeVerifier: () => {},
      codeVerifier: () => "",
      invalidateCredentials: async (which) => {
        if (which === "all" || which === "tokens") {
          await records.delete(backend.id);
        }
      },
      prepareTokenRequest: (requestedScope?: string) => {
        const params = new URLSearchParams({ grant_type: "client_credentials" });
        const effective = requestedScope ?? scope;
        if (effective) params.set("scope", effective);
        return params;
      },
    };
  }

  /** Delivery-mode provider for an already-authorized interactive backend: supplies
   * stored tokens and refreshes them automatically, but never starts a new browser login. */
  #deliveryProvider(backend: Backend): OAuthClientProvider {
    const settings = this.#settingsFor(backend.id);
    const records = this.#host.records;
    return {
      redirectUrl: this.redirectUri,
      clientMetadata: this.#clientMetadata(backend, Boolean(settings.clientSecretRef), "authorization_code_pkce"),
      clientMetadataUrl: settings.clientMetadataDocument?.url,
      clientInformation: async () => this.#staticClientInfo(backend) ?? (await records.lookup(backend.id))?.clientInformation,
      saveClientInformation: async (clientInformation: OAuthClientInformationFull) => {
        const current = await records.lookup(backend.id);
        await records.register(backend.id, { ...current, clientInformation });
      },
      tokens: async () => (await records.lookup(backend.id))?.tokens,
      saveTokens: async (tokens: OAuthTokens) => {
        const current = await records.lookup(backend.id);
        await records.register(backend.id, { ...current, tokens });
      },
      saveCodeVerifier: () => {},
      codeVerifier: () => {
        throw new OAuthError("invalid_request", "Interactive login required");
      },
      redirectToAuthorization: () => {
        // Delivery never prints a link; let hint() prompt the operator on the next turn.
        this.#hinted.delete(backend.id);
      },
      invalidateCredentials: async (which) => {
        if (which === "all") {
          await records.delete(backend.id);
          return;
        }
        const current = await records.lookup(backend.id);
        if (!current) return;
        const next: StoredCredentials = { ...current };
        if (which === "tokens") delete next.tokens;
        if (which === "client") delete next.clientInformation;
        if (next.tokens || next.clientInformation) await records.register(backend.id, next);
        else await records.delete(backend.id);
      },
    };
  }

  /** Stored authentication status for a backend. Never starts a login. */
  async status(backend: Backend): Promise<Status> {
    const kind = this.kind(backend);
    if (kind === "stdio" || kind === "none") return { state: "not-configured" };
    if (kind === "bearer") return { state: "bearer" };
    if (kind === "client-credentials") return { state: "client-credentials" };
    const stored = await this.#host.records.lookup(backend.id);
    return stored?.tokens?.access_token ? { state: "authorized" } : { state: "needs-login" };
  }

  /** Start a backend's login via `auth()`. Returns `ready` when already authorized. */
  async login(backendId: string): Promise<{ type: "ready" } | { type: "pending"; url: string; expiresAt: number; state: string }> {
    const backend = this.backend(backendId);
    const url = backend && this.serverUrl(backend);
    if (!backend || !url) throw new Error(`${backendId} is not an HTTP backend in hooks.json`);

    const kind = this.kind(backend);
    if (kind === "client-credentials") {
      await auth(this.#clientCredentialsProvider(backend), {
        serverUrl: url,
        scope: this.#scopesFor(backend),
        fetchFn: this.#host.fetchFn,
      });
      this.#hinted.delete(backendId);
      return { type: "ready" };
    }

    const existing = await this.#host.records.lookup(backendId);
    if (existing?.tokens?.access_token) {
      this.#hinted.delete(backendId);
      return { type: "ready" };
    }

    const settings = this.#settingsFor(backendId);
    const preRegistered = this.#staticClientInfo(backend);
    const state = crypto.randomUUID();
    const expiresAt = Date.now() + settings.loginLifetimeMs;

    let registeredClient: OAuthClientInformation | undefined = preRegistered;
    let savedVerifier: string | undefined;
    let capturedUrl: URL | undefined;

    const provider: OAuthClientProvider = {
      redirectUrl: this.redirectUri,
      clientMetadata: this.#clientMetadata(backend, Boolean(preRegistered?.client_secret), "authorization_code_pkce"),
      clientMetadataUrl: settings.clientMetadataDocument?.url,
      state: () => state,
      clientInformation: () => registeredClient,
      saveClientInformation: (info: OAuthClientInformationFull) => {
        registeredClient = info;
      },
      tokens: () => undefined,
      saveTokens: async (tokens: OAuthTokens) => {
        await this.#host.records.register(backendId, {
          tokens,
          ...(registeredClient ? { clientInformation: registeredClient } : {}),
        });
      },
      saveCodeVerifier: (verifier: string) => {
        savedVerifier = verifier;
      },
      codeVerifier: () => {
        if (!savedVerifier) throw new OAuthError("invalid_request", "Missing PKCE code verifier");
        return savedVerifier;
      },
      redirectToAuthorization: async (authorizationUrl: URL) => {
        capturedUrl = authorizationUrl;
        await this.#host.pending.register(
          pendingKey(state),
          {
            kind: "pending",
            backendId,
            codeVerifier: savedVerifier ?? "",
            ...(registeredClient ? { clientInformation: registeredClient } : {}),
            expiresAt,
          },
          { ttlMs: settings.loginLifetimeMs },
        );
      },
    };

    const result = await auth(provider, {
      serverUrl: url,
      scope: this.#scopesFor(backend),
      fetchFn: this.#host.fetchFn,
    });
    if (result === "AUTHORIZED") {
      this.#hinted.delete(backendId);
      return { type: "ready" };
    }
    if (!capturedUrl) throw new OAuthError("server_error", "Authorization redirect URL was not produced");
    return { type: "pending", url: capturedUrl.href, expiresAt, state };
  }

  /** Complete a pending login from a Gateway callback or `openclaw ahp complete <url>`. */
  async complete(callback: string): Promise<string> {
    const parsed = new URL(callback);
    const state = parsed.searchParams.get("state");
    if (!state) throw new OAuthError("invalid_request", "Missing state parameter");

    const key = pendingKey(state);
    const entry = this.#host.pending.consume
      ? await this.#host.pending.consume(key)
      : await (async () => {
          const found = await this.#host.pending.lookup(key);
          if (found) await this.#host.pending.delete(key);
          return found;
        })();

    if (!entry || entry.kind !== "pending" || entry.expiresAt <= Date.now()) {
      throw new OAuthError("invalid_request", "This sign-in link has expired or was already used.");
    }
    const backend = this.backend(entry.backendId);
    const url = backend && this.serverUrl(backend);
    if (!backend || !url) {
      throw new OAuthError("invalid_request", "This sign-in link has expired or was already used.");
    }

    const ttlMs = Math.max(0, entry.expiresAt - Date.now()) + COMPLETION_MS;
    const recordOutcome = (outcome: string) =>
      this.#host.pending
        .register(completionKey(state), { kind: "completion", backendId: entry.backendId, outcome }, { ttlMs })
        .catch((error) => this.#host.warn(`Agent Hooks Protocol: ${entry.backendId}: could not record how its sign-in ended (${errorCode(error)})`));

    const oauthError = parsed.searchParams.get("error");
    if (oauthError) {
      await recordOutcome(oauthError);
      throw new OAuthError(oauthError, parsed.searchParams.get("error_description") ?? undefined);
    }

    const code = parsed.searchParams.get("code");
    if (!code) {
      await recordOutcome("invalid_request");
      throw new OAuthError("invalid_request", "Missing authorization code");
    }

    const settings = this.#settingsFor(entry.backendId);
    const provider: OAuthClientProvider = {
      redirectUrl: this.redirectUri,
      clientMetadata: this.#clientMetadata(backend, Boolean(entry.clientInformation?.client_secret), "authorization_code_pkce"),
      clientMetadataUrl: settings.clientMetadataDocument?.url,
      clientInformation: () => entry.clientInformation,
      tokens: () => undefined,
      saveTokens: async (tokens: OAuthTokens) => {
        await this.#host.records.register(entry.backendId, {
          tokens,
          ...(entry.clientInformation ? { clientInformation: entry.clientInformation } : {}),
        });
      },
      saveCodeVerifier: () => {},
      codeVerifier: () => entry.codeVerifier,
      redirectToAuthorization: () => {
        throw new OAuthError("invalid_request", "Unexpected redirect during authorization code exchange");
      },
    };

    try {
      await auth(provider, {
        serverUrl: url,
        authorizationCode: code,
        fetchFn: this.#host.fetchFn,
      });
    } catch (error) {
      await recordOutcome(errorCode(error));
      throw error;
    }

    await recordOutcome("completed");
    this.#hinted.delete(entry.backendId);
    return entry.backendId;
  }

  /** Poll whether a pending login has completed or failed in any process. */
  async finished(backend: Backend, login: { state: string }): Promise<{ state: "completed" | "pending" } | { state: "failed"; code: string }> {
    if ((await this.status(backend)).state === "authorized") return { state: "completed" };
    const recorded = await this.#host.pending.lookup(completionKey(login.state));
    if (recorded?.kind !== "completion" || recorded.backendId !== backend.id) return { state: "pending" };
    return recorded.outcome === "completed" ? { state: "completed" } : { state: "failed", code: recorded.outcome };
  }

  /** Every HTTP backend that needs an interactive sign-in. */
  async waiting(): Promise<Backend[]> {
    const backends: Backend[] = [];
    for (const backend of this.#host.backends()) {
      if (this.kind(backend) !== "login") continue;
      if ((await this.status(backend)).state === "needs-login") backends.push(backend);
    }
    return backends;
  }

  /** At the start of a turn, in the background: log once per backend that needs sign-in. */
  hint(): Promise<void> {
    const work: Promise<void>[] = [];
    for (const backend of this.#host.backends()) {
      if (this.kind(backend) !== "login") continue;
      if (this.#checking.has(backend.id)) continue;
      this.#checking.add(backend.id);
      work.push((async () => {
        const status = await this.status(backend);
        if (status.state === "needs-login") this.show(backend.id);
        else this.#hinted.delete(backend.id);
      })().finally(() => this.#checking.delete(backend.id)));
    }
    return Promise.all(work).then(() => {});
  }

  /** In the Gateway log: that a backend needs a sign-in, once until it is signed in. */
  show(backendId: string): void {
    if (this.#hinted.has(backendId)) return;
    this.#hinted.add(backendId);
    this.#host.warn(`Agent Hooks Protocol: sign-in needed for ${backendId}: run \`openclaw ahp login ${backendId}\` on the Gateway's host`);
  }

  /** Cancel a backend's pending logins and delete its stored tokens and client info. */
  async logout(backendId: string): Promise<{ signedOut: boolean; forgotScopes: boolean }> {
    const backend = this.backend(backendId);
    if (!backend || !this.serverUrl(backend)) throw new Error(`${backendId} is not an HTTP backend in hooks.json`);

    let removed = await this.#host.records.delete(backendId);
    if (this.#host.pending.entries) {
      const now = Date.now();
      for (const { key, value } of await this.#host.pending.entries()) {
        if (key.startsWith("pending:") && value.kind === "pending" && value.backendId === backendId) {
          if (value.expiresAt > now) removed = true;
          await this.#host.pending.delete(key);
        }
      }
    }
    this.#hinted.delete(backendId);
    return { signedOut: removed, forgotScopes: false };
  }
}

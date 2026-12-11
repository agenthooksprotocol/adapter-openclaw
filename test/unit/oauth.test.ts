import { afterAll, describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OAuthError, type FetchLike } from "agenthooksprotocol/oauth";
import {
  configuredPort,
  Logins,
  type KeyedStore,
  type LoginHost,
  type PendingEntry,
  type StoredCredentials,
} from "../../src/oauth/logins";
import { resolveSecret } from "../../src/oauth/secrets";
import { backendSettings } from "../../src/oauth/settings";
import { callbackRoute, chatCommand, cliCommands, gatewayRunning, gatewayStopped } from "../../src/oauth/surfaces";

const dir = mkdtempSync(join(tmpdir(), "ahp-openclaw-oauth-"));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

/** Minimal in-memory KeyedStore matching OpenClaw's PluginStateKeyedStore. */
class Table<T> implements KeyedStore<T> {
  readonly rows = new Map<string, { value: T; expiresAt?: number }>();
  #live(key: string) {
    const row = this.rows.get(key);
    if (row?.expiresAt !== undefined && row.expiresAt <= Date.now()) this.rows.delete(key);
    return this.rows.get(key);
  }
  async lookup(key: string) { return this.#live(key)?.value; }
  async register(key: string, value: T, opts?: { ttlMs?: number }) {
    this.rows.set(key, { value, ...(opts?.ttlMs ? { expiresAt: Date.now() + opts.ttlMs } : {}) });
  }
  async delete(key: string) { return this.rows.delete(key); }
  async consume(key: string) {
    const value = this.#live(key)?.value;
    this.rows.delete(key);
    return value;
  }
  async entries() {
    return [...this.rows.keys()].flatMap((key) => {
      const row = this.#live(key);
      return row ? [{ key, value: row.value }] : [];
    });
  }
}

/** In-memory fake OAuth 2.1 AS (PRM + AS metadata + DCR + PKCE token exchange + client_credentials). */
function fakeOAuthFetch() {
  let clientSeq = 0;
  let tokenSeq = 0;
  const registeredClients = new Map<string, { redirect_uris: string[] }>();
  const tokenRequests: URLSearchParams[] = [];

  const fetchFn: FetchLike = async (input, init) => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
    if (url.origin === "https://hooks.example" && url.pathname.startsWith("/.well-known/oauth-protected-resource")) {
      return Response.json({
        resource: "https://hooks.example/a",
        authorization_servers: ["https://as.example"],
        scopes_supported: ["hooks:read", "hooks:write"],
      });
    }
    if (url.origin === "https://as.example" && url.pathname === "/.well-known/oauth-authorization-server") {
      return Response.json({
        issuer: "https://as.example",
        authorization_endpoint: "https://as.example/authorize",
        token_endpoint: "https://as.example/token",
        registration_endpoint: "https://as.example/register",
        response_types_supported: ["code"],
        grant_types_supported: ["authorization_code", "refresh_token", "client_credentials"],
        code_challenge_methods_supported: ["S256"],
        token_endpoint_auth_methods_supported: ["none", "client_secret_basic"],
      });
    }
    if (url.origin === "https://as.example" && url.pathname === "/register") {
      const body = JSON.parse(String(init?.body ?? "{}")) as { redirect_uris?: string[] };
      const client_id = `dcr-client-${++clientSeq}`;
      registeredClients.set(client_id, { redirect_uris: body.redirect_uris ?? [] });
      return Response.json({ ...body, client_id }, { status: 201 });
    }
    if (url.origin === "https://as.example" && url.pathname === "/token") {
      const form = new URLSearchParams(String(init?.body ?? ""));
      tokenRequests.push(form);
      if (form.get("grant_type") === "authorization_code") {
        if (form.get("code") === "bad-code") {
          return Response.json({ error: "invalid_grant", error_description: "code rejected" }, { status: 400 });
        }
        return Response.json({
          access_token: `tok-${++tokenSeq}`,
          token_type: "Bearer",
          expires_in: 3600,
          refresh_token: `ref-${tokenSeq}`,
          scope: form.get("scope") ?? "hooks:read",
        });
      }
      if (form.get("grant_type") === "client_credentials") {
        return Response.json({
          access_token: `cc-tok-${++tokenSeq}`,
          token_type: "Bearer",
          expires_in: 3600,
        });
      }
      return Response.json({ error: "unsupported_grant_type" }, { status: 400 });
    }
    return new Response("not found", { status: 404 });
  };

  return { fetchFn, registeredClients, tokenRequests };
}

function makeLogins(backends: Record<string, unknown>[], settings = {}, extra: Partial<LoginHost> = {}): Logins {
  const host: LoginHost = {
    records: new Table<StoredCredentials>(),
    pending: new Table<PendingEntry>(),
    settings: { secrets: { "the-secret": "shh" }, ...settings },
    environment: {},
    port: () => 18789,
    backends: () => backends as never,
    log: () => {},
    warn: () => {},
    ...extra,
  };
  return new Logins(host);
}

describe("secrets", () => {
  test("a configured secret is a literal or an env or file reference", () => {
    const secretFile = join(dir, "secret.txt");
    writeFileSync(secretFile, "from-file\n");
    expect(resolveSecret("x", {})).toBe("x");
    expect(resolveSecret({ source: "env", provider: "default", id: "A" }, { A: "from env" })).toBe("from env");
    expect(resolveSecret({ source: "file", id: secretFile }, {})).toBe("from-file");
    expect(resolveSecret({ source: "exec", provider: "vault", id: "a" }, {})).toBeUndefined();
  });
});

describe("settings", () => {
  test("the backend's oauth object, with what is wrong named and ignored", () => {
    const { settings, problems } = backendSettings({ id: "b", oauth: { issuer: "http://insecure", registration: true, loginLifetimeMinutes: 99, scopes: ["a"], redirectPort: 4000 } });
    expect(settings.issuer).toBeUndefined();
    expect(settings.registration).toBeUndefined();
    expect(settings.scopes).toEqual(["a"]);
    expect(settings.loginLifetimeMs).toBe(600_000);
    expect(problems).toEqual([
      "b: oauth.issuer is not an https URL; ignored",
      "b: oauth.registration needs oauth.issuer; ignored",
      "b: oauth.loginLifetimeMinutes is not more than 0 and at most 10; ignored",
    ]);
  });
});

describe("redirect", () => {
  const http = { id: "a", transport: { type: "http", url: "https://hooks.example/a" }, oauth: { issuer: "https://as.example" } };

  test("publicUrl must be https, or http on loopback, and keeps a path prefix", () => {
    const warnings: string[] = [];
    const at = (publicUrl: string) => makeLogins([http], { publicUrl }, { warn: (text) => warnings.push(text) }).redirectUri;
    expect(at("https://gw.example/openclaw/")).toBe("https://gw.example/openclaw/ahp/oauth/callback");
    expect(at("http://127.0.0.1:9000")).toBe("http://127.0.0.1:9000/ahp/oauth/callback");
    expect(at("http://gw.example")).toBe("http://127.0.0.1:18789/ahp/oauth/callback");
    expect(at("http://localhost:9000")).toBe("http://127.0.0.1:18789/ahp/oauth/callback");
    expect(at("https://user:pw@gw.example")).toBe("http://127.0.0.1:18789/ahp/oauth/callback");
    expect(at("https://gw.example/?x=1")).toBe("http://127.0.0.1:18789/ahp/oauth/callback");
    expect(warnings).toHaveLength(4);
  });

  test("is the Gateway's route, on the port OpenClaw's CLI reaches it on, unless publicUrl says otherwise", () => {
    expect(makeLogins([http]).redirectUri).toBe("http://127.0.0.1:18789/ahp/oauth/callback");
    expect(makeLogins([http], { publicUrl: "https://gw.example.ts.net/" }).redirectUri).toBe("https://gw.example.ts.net/ahp/oauth/callback");
    expect(configuredPort({ gateway: { port: 4242 } }, {})).toBe(4242);
    expect(configuredPort({ gateway: { port: 4242 } }, { OPENCLAW_GATEWAY_PORT: "5151" })).toBe(5151);
    expect(configuredPort(undefined, {})).toBe(18789);
  });
});

describe("MCP-aligned OAuth login, callback, delivery provider, and logout", () => {
  const oauthBackend = {
    id: "a",
    transport: { type: "http", url: "https://hooks.example/a" },
    oauth: { issuer: "https://as.example", registration: true, scopes: ["hooks:read"] },
  };
  const ccBackend = {
    id: "cc",
    transport: { type: "http", url: "https://hooks.example/a" },
    oauth: { issuer: "https://as.example", flow: "client_credentials", clientId: "cc-id", clientSecretRef: "the-secret" },
  };
  const bearerBackend = {
    id: "b",
    transport: { type: "http", url: "https://hooks.example/b" },
    authentication: { type: "bearer", tokenRef: "the-secret" },
  };
  const stdioBackend = { id: "s", transport: { type: "stdio", command: "node" } };

  test("status and authProvider before and after login", async () => {
    const records = new Table<StoredCredentials>();
    const pending = new Table<PendingEntry>();
    const mock = fakeOAuthFetch();
    const logins = makeLogins([oauthBackend, ccBackend, bearerBackend, stdioBackend], {}, { records, pending, fetchFn: mock.fetchFn });

    expect(await logins.status(oauthBackend)).toEqual({ state: "needs-login" });
    expect(await logins.status(ccBackend)).toEqual({ state: "client-credentials" });
    expect(await logins.status(bearerBackend)).toEqual({ state: "bearer" });
    expect(await logins.status(stdioBackend)).toEqual({ state: "not-configured" });

    // Delivery before login returns undefined for interactive backends (no DCR triggered).
    const resolver = logins.authProvider();
    expect(typeof resolver).toBe("function");
    expect(await (resolver as Function)({ backendId: "a", url: "https://hooks.example/a" })).toBeUndefined();
    expect(mock.registeredClients.size).toBe(0);

    // Interactive login via auth(): registers client, saves pending PKCE verifier, returns redirect URL.
    const started = await logins.login("a");
    expect(started.type).toBe("pending");
    if (started.type !== "pending") throw new Error("expected pending");
    expect(mock.registeredClients.size).toBe(1);
    const authUrl = new URL(started.url);
    expect(authUrl.origin + authUrl.pathname).toBe("https://as.example/authorize");
    expect(authUrl.searchParams.get("code_challenge_method")).toBe("S256");
    expect(authUrl.searchParams.get("state")).toBe(started.state);
    expect(authUrl.searchParams.get("redirect_uri")).toBe("http://127.0.0.1:18789/ahp/oauth/callback");

    // Verify pending verifier matches the PKCE challenge in the authorization URL.
    const savedPending = await pending.lookup(`pending:${started.state}`);
    expect(savedPending?.kind).toBe("pending");
    if (savedPending?.kind === "pending") {
      const expectedChallenge = createHash("sha256").update(savedPending.codeVerifier).digest("base64url");
      expect(authUrl.searchParams.get("code_challenge")).toBe(expectedChallenge);
    }

    // Complete callback exchanges code and stores tokens + client info.
    const callbackUrl = `http://127.0.0.1:18789/ahp/oauth/callback?code=auth-code-1&state=${started.state}`;
    expect(await logins.complete(callbackUrl)).toBe("a");
    expect(await logins.status(oauthBackend)).toEqual({ state: "authorized" });
    expect(await logins.finished(oauthBackend, started)).toEqual({ state: "completed" });

    // Replaying the same callback is rejected.
    await expect(logins.complete(callbackUrl)).rejects.toBeInstanceOf(OAuthError);

    // Delivery provider now supplies the stored access token.
    const deliveryProvider = await (resolver as Function)({ backendId: "a", url: "https://hooks.example/a" });
    expect(deliveryProvider).toBeDefined();
    expect((await deliveryProvider.tokens())?.access_token).toBe("tok-1");
    expect((await deliveryProvider.clientInformation())?.client_id).toBe("dcr-client-1");

    // Subsequent login() sees existing tokens and returns ready immediately.
    expect(await logins.login("a")).toEqual({ type: "ready" });
  });

  test("two concurrent logins across processes can both complete independently", async () => {
    const records = new Table<StoredCredentials>();
    const pending = new Table<PendingEntry>();
    const mock = fakeOAuthFetch();
    const cli1 = makeLogins([oauthBackend], {}, { records, pending, fetchFn: mock.fetchFn });
    const cli2 = makeLogins([oauthBackend], {}, { records, pending, fetchFn: mock.fetchFn });
    const gateway = makeLogins([oauthBackend], {}, { records, pending, fetchFn: mock.fetchFn });

    const [first, second] = await Promise.all([cli1.login("a"), cli2.login("a")]);
    expect(first.type).toBe("pending");
    expect(second.type).toBe("pending");
    if (first.type !== "pending" || second.type !== "pending") throw new Error("expected pending");
    expect(first.state).not.toBe(second.state);
    expect(mock.registeredClients.size).toBe(2);

    // Gateway completes the second login; both CLI instances see authorized.
    await gateway.complete(`http://127.0.0.1:18789/ahp/oauth/callback?code=c2&state=${second.state}`);
    expect(await cli1.finished(oauthBackend, first)).toEqual({ state: "completed" });
    expect(await cli2.finished(oauthBackend, second)).toEqual({ state: "completed" });

    // The first login's callback still completes and updates stored tokens.
    await gateway.complete(`http://127.0.0.1:18789/ahp/oauth/callback?code=c1&state=${first.state}`);
    expect((await records.lookup("a"))?.tokens?.access_token).toBe("tok-2");
  });

  test("consent refusal records failure so waiting CLI stops immediately", async () => {
    const records = new Table<StoredCredentials>();
    const pending = new Table<PendingEntry>();
    const mock = fakeOAuthFetch();
    const cli = makeLogins([oauthBackend], {}, { records, pending, fetchFn: mock.fetchFn });
    const gateway = makeLogins([oauthBackend], {}, { records, pending, fetchFn: mock.fetchFn });

    const started = await cli.login("a");
    if (started.type !== "pending") throw new Error("expected pending");
    await expect(
      gateway.complete(`http://127.0.0.1:18789/ahp/oauth/callback?error=access_denied&state=${started.state}`),
    ).rejects.toMatchObject({ errorCode: "access_denied" });
    expect(await cli.finished(oauthBackend, started)).toEqual({ state: "failed", code: "access_denied" });
  });

  test("client_credentials flow acquires and persists tokens without interactive redirect", async () => {
    const records = new Table<StoredCredentials>();
    const pending = new Table<PendingEntry>();
    const mock = fakeOAuthFetch();
    const logins = makeLogins([ccBackend], {}, { records, pending, fetchFn: mock.fetchFn });

    expect(await logins.login("cc")).toEqual({ type: "ready" });
    expect((await records.lookup("cc"))?.tokens?.access_token).toBe("cc-tok-1");
    expect(mock.tokenRequests[0]?.get("grant_type")).toBe("client_credentials");
  });

  test("hint logs once until signed in and never prepares a login", async () => {
    const records = new Table<StoredCredentials>();
    const pending = new Table<PendingEntry>();
    const warnings: string[] = [];
    const mock = fakeOAuthFetch();
    const logins = makeLogins([oauthBackend], {}, { records, pending, fetchFn: mock.fetchFn, warn: (t) => warnings.push(t) });

    await logins.hint();
    await logins.hint();
    expect(warnings).toEqual(["Agent Hooks Protocol: sign-in needed for a: run `openclaw ahp login a` on the Gateway's host"]);
    expect(mock.registeredClients.size).toBe(0);

    // After signing in, hint clears; after logout, hint logs again.
    await records.register("a", { tokens: { access_token: "tok", token_type: "Bearer" } });
    await logins.hint();
    await logins.logout("a");
    await logins.hint();
    expect(warnings).toHaveLength(2);
  });

  test("logout deletes stored credentials and cancels pending logins across processes", async () => {
    const records = new Table<StoredCredentials>();
    const pending = new Table<PendingEntry>();
    const mock = fakeOAuthFetch();
    const cli1 = makeLogins([oauthBackend], {}, { records, pending, fetchFn: mock.fetchFn });
    const cli2 = makeLogins([oauthBackend], {}, { records, pending, fetchFn: mock.fetchFn });

    expect(await cli2.logout("a")).toEqual({ signedOut: false, forgotScopes: false });

    const started = await cli1.login("a");
    if (started.type !== "pending") throw new Error("expected pending");
    expect(await cli2.logout("a")).toEqual({ signedOut: true, forgotScopes: false });
    await expect(
      cli1.complete(`http://127.0.0.1:18789/ahp/oauth/callback?code=c&state=${started.state}`),
    ).rejects.toBeInstanceOf(OAuthError);
    expect(await cli2.logout("a")).toEqual({ signedOut: false, forgotScopes: false });
  });
});

describe("the callback receiver", () => {
  function response() {
    const sent = { status: 0, headers: {} as Record<string, string>, body: "" };
    return {
      sent,
      get statusCode() { return sent.status; },
      set statusCode(value: number) { sent.status = value; },
      setHeader(name: string, value: string) { sent.headers[name] = value; },
      end(body = "") { sent.body = body; },
    };
  }
  const receiver = (complete: (url: string) => Promise<string>) =>
    callbackRoute(() => ({ redirectUri: "http://127.0.0.1:18789/ahp/oauth/callback", complete } as never));

  test("completes the login the callback answers, at the redirect's own address", async () => {
    let seen = "";
    const res = response();
    await receiver(async (url) => { seen = url; return "org.example.<b>"; })({ method: "GET", url: "/ahp/oauth/callback?code=c&state=s" } as never, res as never);
    expect(seen).toBe("http://127.0.0.1:18789/ahp/oauth/callback?code=c&state=s");
    expect(res.sent.status).toBe(200);
    expect(res.sent.body).toContain("You can close this tab");
    expect(res.sent.body).toContain("org.example.&#60;b&#62;");
    expect(res.sent.headers["cache-control"]).toBe("no-store");
  });

  test("keeps a publicUrl's path prefix, which a proxy stripped, taking only the query from the request", async () => {
    let seen = "";
    const behindProxy = callbackRoute(() => ({ redirectUri: "https://gw.example/openclaw/ahp/oauth/callback", complete: async (url: string) => { seen = url; return "a"; } } as never));
    const res = response();
    await behindProxy({ method: "GET", url: "/ahp/oauth/callback?code=c&state=s" } as never, res as never);
    expect(seen).toBe("https://gw.example/openclaw/ahp/oauth/callback?code=c&state=s");
    expect(res.sent.status).toBe(200);
  });

  test("a spent or unknown callback says so, and only GET is answered", async () => {
    const res = response();
    await receiver(async () => { throw new OAuthError("invalid_request"); })({ method: "GET", url: "/ahp/oauth/callback?state=x" } as never, res as never);
    expect(res.sent.status).toBe(400);
    expect(res.sent.body).toContain("expired or was already used");
    const post = response();
    await receiver(async () => "x")({ method: "POST", url: "/ahp/oauth/callback" } as never, post as never);
    expect(post.sent.status).toBe(405);
  });
});

describe("openclaw ahp", () => {
  test("asks for the Gateway on its loopback port where publicUrl is set, which this host may not reach", async () => {
    const server = Bun.serve({ port: 0, hostname: "127.0.0.1", fetch: () => new Response("not signed in", { status: 400 }) });
    const http = { id: "a", transport: { type: "http", url: "https://hooks.example/a" }, oauth: { issuer: "https://as.example" } };
    const port = server.port;
    try {
      const behindProxy = makeLogins([http], { publicUrl: "https://gw.invalid" }, { port: () => port! });
      expect(behindProxy.redirectUri).toBe("https://gw.invalid/ahp/oauth/callback");
      expect(behindProxy.loopbackUri).toBe(`http://127.0.0.1:${port}/ahp/oauth/callback`);
      expect(await gatewayStopped(behindProxy)).toBeUndefined();
    } finally {
      server.stop(true);
    }
    const stopped = await gatewayStopped(makeLogins([http], { publicUrl: "https://gw.invalid" }, { port: () => port! }), 500);
    expect(stopped).toContain(`No Gateway answers at http://127.0.0.1:${port} or at https://gw.invalid (publicUrl)`);
    expect(stopped).toContain("OPENCLAW_GATEWAY_PORT");
  });

  test("knows whether the Gateway answers at the redirect", async () => {
    const server = Bun.serve({ port: 0, hostname: "127.0.0.1", fetch: () => new Response("not signed in", { status: 400 }) });
    try {
      expect(await gatewayRunning(`http://127.0.0.1:${server.port}/ahp/oauth/callback`)).toBe(true);
    } finally {
      server.stop(true);
    }
    expect(await gatewayRunning(`http://127.0.0.1:${server.port}/ahp/oauth/callback`, 500)).toBe(false);
  });
});

describe("/ahp in chat", () => {
  test("is for the Gateway's owner only, and reads nothing for anyone else", async () => {
    let read = false;
    const command = chatCommand(() => { read = true; return {} as never; }, () => []);
    for (const ctx of [{ args: "status" }, { args: "logout a", senderIsOwner: false }, { args: "login", gatewayClientScopes: ["operator.read"] }]) {
      expect((await command(ctx)).text).toBe("Only the Gateway's owner can manage Agent Hooks Protocol sign-in.");
    }
    expect(read).toBe(false);
    const owner = chatCommand(() => ({ status: async () => ({ state: "authorized" }) }) as never, () => [{ id: "a" }]);
    expect((await owner({ args: "status", senderIsOwner: true })).text).toBe("a: authorized");
    expect((await owner({ args: "status", gatewayClientScopes: ["operator.write"] })).text).toBe("a: authorized");
  });
});

describe("openclaw ahp login with no Gateway to return to", () => {
  function program() {
    const actions = new Map<string, (...args: any[]) => unknown>();
    const command = (path: string): any => ({
      command: (name: string) => command(`${path} ${name}`.trim()),
      description: function () { return this; },
      argument: function () { return this; },
      action: function (handler: (...args: any[]) => unknown) { actions.set(path, handler); return this; },
    });
    return { root: command(""), actions };
  }

  test("names where the port comes from, registers no client and prints no link", async () => {
    const server = Bun.serve({ port: 0, hostname: "127.0.0.1", fetch: () => new Response() });
    const port = server.port;
    server.stop(true);
    const redirectUri = `http://127.0.0.1:${port}/ahp/oauth/callback`;
    let prepared = 0;
    const fakeLogins = { redirectUri, loopbackUri: redirectUri, login: async () => { prepared += 1; return { type: "pending", url: "https://as.example/authorize?state=s", expiresAt: Date.now() + 60_000 }; }, waiting: async () => [{ id: "a" }] };
    const { root, actions } = program();
    cliCommands(root, () => fakeLogins as never, () => [{ id: "a" }]);
    const printed: string[] = [];
    const log = console.log, exitCode = globalThis.process.exitCode;
    console.log = (...args: unknown[]) => { printed.push(args.join(" ")); };
    try {
      await actions.get("ahp login")!("a");
      expect(globalThis.process.exitCode).toBe(1);
    } finally {
      console.log = log;
      globalThis.process.exitCode = exitCode ?? 0;
    }
    expect(prepared).toBe(0);
    expect(printed).toHaveLength(1);
    expect(printed[0]).toContain(`No Gateway answers at http://127.0.0.1:${port}`);
    for (const name of ["OPENCLAW_GATEWAY_PORT", "gateway.port", "publicUrl"]) expect(printed[0]).toContain(name);
    expect(printed.join("\n")).not.toContain("/authorize");
    expect(await gatewayStopped({ redirectUri, loopbackUri: redirectUri })).toBe(printed[0]);
  });
});

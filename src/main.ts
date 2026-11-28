import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import {
  apiUrl,
  BaoError,
  formatDuration,
  formatTtl,
  type Field,
  formatValue,
  fromFields,
  generatePassword,
  isBrowsable,
  isMissingMount,
  joinPath,
  kvDeletePath,
  kvPath,
  kvUndeletePath,
  kvVersionsPath,
  type KvVersion,
  type Link,
  loginFromTokenPath,
  mountFor,
  type Mount,
  normalizeAddress,
  parseKeys,
  parseLink,
  parseMetadata,
  parseMounts,
  parseReply,
  type Reply,
  readSecret,
  sameServer,
  type Secret,
  secretName,
  toFields,
  writeBody,
} from "./bao";

interface Session {
  address: string;
  namespace: string;
  token: string;
  /** True when the app got the token from a password login, so signing out revokes it. */
  issued: boolean;
  /**
   * The Keychain item needs Face ID, the app locks when it goes to the background,
   * and a token from a password login is renewed for as long as the server allows.
   */
  faceId?: boolean;
}

/** What the sign-in form fills in again after a session ends. */
interface LoginDetails {
  method?: LoginMethod;
  username?: string;
  mountPath?: string;
}

type LoginMethod = "token" | "userpass" | "ldap";

type Screen =
  | { kind: "mounts" }
  | { kind: "folder"; mount: Mount; path: string }
  /** A secret, or one of its KV v2 versions when version is set; key is highlighted. */
  | { kind: "secret"; mount: Mount; path: string; version?: number; key?: string }
  | { kind: "versions"; mount: Mount; path: string }
  | { kind: "metadata"; mount: Mount; path: string }
  | { kind: "engine"; mount: Mount }
  | { kind: "new-engine"; path?: string }
  | { kind: "policies" }
  /** A policy to read and edit, or a new one when name is missing. */
  | { kind: "policy"; name?: string }
  | { kind: "tools" }
  | { kind: "account" }
  /** Edits the secret at path, or creates a new one in the folder at path when secret is missing. */
  | { kind: "edit"; mount: Mount; path: string; secret?: Secret }
  /**
   * Asks before deleting the secret, or only the KV v2 version when version is set. link is
   * set when an openbao:// delete link opened it; the screen then says so and shows its note.
   */
  | { kind: "delete"; mount: Mount; path: string; secret: Secret; version?: number; link?: { note?: string } }
  /** An openbao:// link (docs/deep-links.md): opens a folder or secret, asks for values to save, or asks to delete. */
  | { kind: "link"; url: string };

const native = "__TAURI_INTERNALS__" in window;
const app = document.querySelector<HTMLDivElement>("#app")!;

let session: Session | null = null;
let stack: Screen[] = [];
/** A link that arrived while signed out or locked, opened once the session is there. */
let pendingLink: string | null = null;
/** "Face ID", "Touch ID" or "Optic ID" when the device can lock the session with it. */
const biometry = native ? await invoke<string | null>("biometry").catch(() => null) : null;
/** After this long in the background, a Face ID session asks for Face ID again. */
const LOCK_AFTER_MS = 60_000;

// ---------------------------------------------------------------- requests

async function send(
  method: string,
  address: string,
  path: string,
  options: { token?: string; namespace?: string; body?: unknown; query?: Record<string, string | number>; wrapTtl?: string } = {},
): Promise<Record<string, unknown>> {
  const url = apiUrl(address, path, options.query);
  const body = options.body === undefined ? undefined : JSON.stringify(options.body);
  let reply: Reply;
  try {
    if (native) {
      reply = await invoke<Reply>("bao_request", {
        method,
        url,
        token: options.token ?? null,
        namespace: options.namespace || null,
        body: body ?? null,
        wrapTtl: options.wrapTtl ?? null,
      });
    } else {
      const headers: Record<string, string> = { "X-Vault-Request": "true" };
      if (options.token) headers["X-Vault-Token"] = options.token;
      if (options.namespace) headers["X-Vault-Namespace"] = options.namespace;
      if (options.wrapTtl) headers["X-Vault-Wrap-TTL"] = options.wrapTtl;
      const response = await fetch(url, { method, headers, body });
      reply = { status: response.status, body: await response.text() };
    }
  } catch (error) {
    throw new BaoError(`Could not reach ${address}: ${String(error)}`, 0);
  }
  return parseReply(reply);
}

function call(method: string, path: string, options: { body?: unknown; query?: Record<string, string | number>; wrapTtl?: string } = {}) {
  if (!session) throw new BaoError("Not signed in.", 401);
  return send(method, session.address, path, { ...options, token: session.token, namespace: session.namespace });
}

/**
 * Renews a token as far as the server allows: OpenBao caps the increment at the token's
 * max TTL (such as the auth mount's or user's token_max_ttl), so one renewal reaches it.
 * A token that isn't renewable keeps its TTL.
 */
async function extend(value: Session) {
  if (!value.faceId || !value.issued) return;
  await send("POST", value.address, "auth/token/renew-self", {
    token: value.token,
    namespace: value.namespace,
    body: { increment: "8760h" },
  }).catch(() => {});
}

/**
 * With Face ID on, swaps a password login's token for one from the token role
 * auth/token/roles/openbao-ios when the server has one: a periodic token that each unlock
 * renews, so the session doesn't end at the login's max TTL. Without the role (or the
 * permission to use it), the login's token stays.
 */
async function keepAlive(value: Session): Promise<Session> {
  if (!value.faceId || !value.issued) return value;
  const options = { token: value.token, namespace: value.namespace };
  try {
    const self = (await send("GET", value.address, "auth/token/lookup-self", options)).data as { policies?: string[] };
    const reply = await send("POST", value.address, "auth/token/create/openbao-ios", {
      ...options,
      body: { policies: (self.policies ?? []).filter((policy) => policy !== "default"), display_name: "openbao-ios" },
    });
    const token = (reply.auth as { client_token?: string } | undefined)?.client_token;
    if (!token) return value;
    await send("POST", value.address, "auth/token/revoke-self", options).catch(() => {});
    return { ...value, token };
  } catch {
    return value;
  }
}

async function saveSession(value: Session | null) {
  session = value;
  if (native) {
    if (value) await invoke("save_session", { session: JSON.stringify(value), faceId: value.faceId ?? false });
    else await invoke("clear_session");
  } else if (value) {
    sessionStorage.setItem("session", JSON.stringify(value));
  } else {
    sessionStorage.removeItem("session");
  }
}

async function loadSession(): Promise<Session | null> {
  const text = native ? await invoke<string | null>("load_session") : sessionStorage.getItem("session");
  if (!text) return null;
  try {
    return JSON.parse(text) as Session;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------- rendering

function h<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  props: Partial<HTMLElementTagNameMap[K]> & { dataset?: Record<string, string> } = {},
  ...children: (Node | string | null | undefined | false)[]
): HTMLElementTagNameMap[K] {
  const element = document.createElement(tag);
  const { dataset, ...rest } = props;
  Object.assign(element, rest);
  if (dataset) Object.assign(element.dataset, dataset);
  for (const child of children) {
    if (child === null || child === undefined || child === false) continue;
    element.append(child);
  }
  return element;
}

function message(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function errorBox(text: string) {
  return h("p", { className: "error", role: "alert" }, text);
}

function header(title: string, subtitle?: string, onBack?: () => void) {
  return h(
    "header",
    { className: "bar" },
    onBack ? h("button", { className: "back", onclick: onBack, ariaLabel: "Back" }, "‹ Back") : h("span"),
    h("div", { className: "titles" }, h("h1", {}, title), subtitle ? h("p", { className: "sub" }, subtitle) : null),
    session
      ? h("button", { className: "link", onclick: () => void signOut() }, "Sign out")
      : h("span"),
  );
}

function loading() {
  return h("p", { className: "muted center" }, "Loading…");
}

function show(...nodes: Node[]) {
  app.replaceChildren(...nodes);
  window.scrollTo(0, 0);
}

// ---------------------------------------------------------------- sign in

function renderLogin(error = "", given?: Partial<Session> & LoginDetails) {
  const previous: Partial<Session> & LoginDetails = given ?? JSON.parse(localStorage.getItem("login") ?? "{}");
  let method: LoginMethod = previous.method ?? "token";
  const address = h("input", {
    type: "url",
    name: "address",
    placeholder: "https://bao.example.com:8200",
    value: previous?.address ?? localStorage.getItem("address") ?? "",
    autocapitalize: "off",
    spellcheck: false,
    required: true,
  });
  address.setAttribute("autocorrect", "off");
  const namespace = h("input", {
    name: "namespace",
    placeholder: "Optional",
    value: previous?.namespace ?? localStorage.getItem("namespace") ?? "",
    autocapitalize: "off",
    spellcheck: false,
  });
  const mountPath = h("input", {
    name: "mount",
    autocomplete: "off",
    autocapitalize: "off",
    spellcheck: false,
    value: previous?.mountPath ?? "",
  });
  const username = h("input", {
    name: "username",
    autocomplete: "username",
    autocapitalize: "off",
    spellcheck: false,
    value: previous?.username ?? "",
  });
  const secret = h("input", { type: "password", name: "secret", autocomplete: "current-password" });
  const secretLabel = h("span", {}, "Token");
  const userFields = h(
    "div",
    { className: "fields" },
    // The mount path comes first: iOS AutoFill puts the username into the text field right before the password.
    h("label", {}, h("span", {}, "Auth mount path"), mountPath),
    h("label", {}, h("span", {}, "Username"), username),
  );

  const tabs = h("div", { className: "segmented", role: "tablist" });
  const methods: [LoginMethod, string][] = [
    ["token", "Token"],
    ["userpass", "Userpass"],
    ["ldap", "LDAP"],
  ];
  const sync = () => {
    for (const button of tabs.querySelectorAll("button")) {
      button.ariaSelected = String(button.dataset.method === method);
    }
    userFields.hidden = method === "token";
    secretLabel.textContent = method === "token" ? "Token" : "Password";
    secret.autocomplete = method === "token" ? "off" : "current-password";
    if (method !== "token" && (mountPath.value === "" || mountPath.value === "userpass" || mountPath.value === "ldap")) {
      mountPath.value = method;
    }
  };
  for (const [value, label] of methods) {
    tabs.append(
      h("button", {
        type: "button",
        role: "tab",
        dataset: { method: value },
        textContent: label,
        onclick: () => {
          method = value;
          sync();
        },
      }),
    );
  }
  sync();

  const faceId = h("input", { type: "checkbox", name: "face-id", checked: localStorage.getItem("faceId") !== "false" });
  faceId.setAttribute("switch", "");
  const submit = h("button", { type: "submit", className: "primary" }, "Sign in");
  const form = h(
    "form",
    { className: "card", noValidate: true },
    h("label", {}, h("span", {}, "Server address"), address),
    h("label", {}, h("span", {}, "Namespace"), namespace),
    h("div", { className: "field-title" }, "Sign in with"),
    tabs,
    userFields,
    h("label", {}, secretLabel, secret),
    biometry
      ? h(
          "label",
          { className: "toggle" },
          h(
            "span",
            { className: "text" },
            h("span", { className: "title" }, `Stay signed in with ${biometry}`),
            h("span", { className: "detail" }, `Keeps the session as long as the server allows and asks for ${biometry} when you open the app.`),
          ),
          faceId,
        )
      : null,
    error ? errorBox(error) : null,
    submit,
  );
  form.onsubmit = async (event) => {
    event.preventDefault();
    const base = normalizeAddress(address.value);
    if (!base) return renderLogin("Enter the server address.", { method });
    if (!secret.value) {
      secret.focus();
      return;
    }
    submit.disabled = true;
    submit.textContent = "Signing in…";
    const ns = namespace.value.trim();
    const form = { address: base, namespace: ns, method, username: username.value.trim(), mountPath: mountPath.value.trim() };
    try {
      let token = secret.value.trim();
      if (method !== "token") {
        const mount = form.mountPath || method;
        const reply = await send("POST", base, joinPath("auth", mount, "login", form.username), {
          namespace: ns,
          body: { password: secret.value },
        }).catch(async (error: unknown) => {
          // OpenBao answers a login at a path without an auth mount with a bare 403.
          if (!(error instanceof BaoError) || error.status !== 403) throw error;
          const listed = await send("GET", base, "sys/internal/ui/mounts", { namespace: ns }).catch(() => ({}));
          const auth = (listed as { data?: { auth?: Record<string, { type?: string }> } }).data?.auth ?? {};
          const paths = Object.entries(auth)
            .filter(([, value]) => value.type === method)
            .map(([path]) => path.replace(/\/$/, ""));
          if (paths.includes(mount.replace(/^\/+|\/+$/g, ""))) throw error;
          throw new BaoError(
            paths.length > 0
              ? `There is no ${method} auth mount at "${mount}". This server has: ${paths.join(", ")}.`
              : `There is no ${method} auth mount at "${mount}" (or the server doesn't list its auth mounts).`,
            403,
          );
        });
        const auth = reply.auth as { client_token?: string; mfa_requirement?: MfaRequirement | null } | undefined;
        if (auth?.mfa_requirement) {
          const issued = await askForCode(base, ns, auth.mfa_requirement);
          if (issued === null) return renderLogin("", form);
          token = issued;
        } else if (auth?.client_token) {
          token = auth.client_token;
        } else {
          throw new Error("The server did not return a token.");
        }
      }
      await send("GET", base, "auth/token/lookup-self", { token, namespace: ns });
      const signedIn = await keepAlive({ address: base, namespace: ns, token, issued: method !== "token", faceId: biometry !== null && faceId.checked });
      await extend(signedIn);
      localStorage.setItem("address", base);
      localStorage.setItem("namespace", ns);
      localStorage.setItem("login", JSON.stringify({ method, username: form.username, mountPath: form.mountPath } satisfies LoginDetails));
      if (biometry) localStorage.setItem("faceId", String(faceId.checked));
      await saveSession(signedIn);
      stack = [{ kind: "mounts" }];
      takeLink();
      void render();
    } catch (error) {
      renderLogin(message(error), form);
    }
  };

  show(
    h(
      "main",
      { className: "login" },
      h("div", { className: "brand" }, h("img", { src: "/icon.svg", alt: "", width: 72, height: 72 }), h("h1", {}, "OpenBao")),
      h("p", { className: "muted center" }, "Connect to your OpenBao or Vault server to browse and read secrets."),
      h("p", { className: "card plain link-hint", hidden: !pendingLink }, "Sign in to open the link you tapped."),
      form,
    ),
  );
}

interface MfaRequirement {
  mfa_request_id: string;
  mfa_constraints?: Record<string, { any?: { id: string; type?: string; uses_passcode?: boolean }[] }>;
}

/**
 * OpenBao login MFA (such as TOTP enforced on userpass): the login answers with an
 * mfa_requirement and an empty token; sys/mfa/validate with a code returns the real token.
 * Resolves to the token, or null when the person cancels.
 */
function askForCode(address: string, namespace: string, requirement: MfaRequirement): Promise<string | null> {
  const methods = Object.values(requirement.mfa_constraints ?? {})
    .map((constraint) => constraint.any?.find((method) => method.uses_passcode !== false) ?? constraint.any?.[0])
    .filter((method) => method !== undefined);
  const kind = methods.some((method) => method.type === "totp") ? "authenticator app" : "second factor";

  return new Promise((resolve) => {
    const code = h("input", {
      name: "code",
      inputMode: "numeric",
      autocomplete: "one-time-code",
      pattern: "[0-9]*",
      maxLength: 10,
      placeholder: "123456",
    });
    const status = h("div");
    const submit = h("button", { type: "submit", className: "primary" }, "Verify");
    const cancel = h("button", { type: "button", className: "secondary", onclick: () => resolve(null) }, "Cancel");
    const form = h(
      "form",
      { className: "card", noValidate: true },
      h("label", {}, h("span", {}, `Code from your ${kind}`), code),
      status,
      submit,
      cancel,
    );
    form.onsubmit = async (event) => {
      event.preventDefault();
      const value = code.value.replace(/\s+/g, "");
      if (!value) return code.focus();
      submit.disabled = true;
      submit.textContent = "Verifying…";
      status.replaceChildren();
      try {
        const payload = Object.fromEntries(methods.map((method) => [method.id, method.uses_passcode === false ? [] : [value]]));
        const reply = await send("POST", address, "sys/mfa/validate", {
          namespace,
          body: { mfa_request_id: requirement.mfa_request_id, mfa_payload: payload },
        });
        const token = (reply.auth as { client_token?: string } | undefined)?.client_token;
        if (!token) throw new Error("The server did not return a token.");
        resolve(token);
      } catch (error) {
        const text = message(error);
        status.replaceChildren(
          errorBox(/MFA credentials not supplied or incorrect|validation failed/i.test(text) ? "That code is wrong or has expired. Try the current one." : text),
        );
        submit.disabled = false;
        submit.textContent = "Verify";
        code.value = "";
        code.focus();
      }
    };
    show(
      h(
        "main",
        { className: "login" },
        h("div", { className: "brand" }, h("img", { src: "/icon.svg", alt: "", width: 72, height: 72 }), h("h1", {}, "Two-step sign-in")),
        h("p", { className: "muted center" }, `Enter the code from your ${kind} for ${address.replace(/^https?:\/\//, "")}.`),
        form,
      ),
    );
    code.focus();
  });
}

async function signOut() {
  const current = session;
  await saveSession(null);
  stack = [];
  cover.hidden = true;
  renderLogin();
  if (current?.issued) {
    // A pasted token stays valid; one the app got from a password login is revoked.
    send("POST", current.address, "auth/token/revoke-self", { token: current.token, namespace: current.namespace }).catch(
      () => {},
    );
  }
}

// ---------------------------------------------------------------- screens

function push(screen: Screen) {
  stack.push(screen);
  void render();
}

function back() {
  stack.pop();
  void render();
}

async function render() {
  const screen = stack.at(-1);
  if (!session || !screen) return renderLogin();
  try {
    if (screen.kind === "mounts") await renderMounts();
    else if (screen.kind === "folder") await renderFolder(screen.mount, screen.path);
    else if (screen.kind === "secret") await renderSecret(screen.mount, screen.path, screen.version, screen.key);
    else if (screen.kind === "versions") await renderVersions(screen.mount, screen.path);
    else if (screen.kind === "metadata") await renderMetadata(screen.mount, screen.path);
    else if (screen.kind === "engine") await renderEngine(screen.mount);
    else if (screen.kind === "new-engine") renderNewEngine(screen.path);
    else if (screen.kind === "policies") await renderPolicies();
    else if (screen.kind === "policy") await renderPolicy(screen.name);
    else if (screen.kind === "tools") renderTools();
    else if (screen.kind === "account") await renderAccount();
    else if (screen.kind === "link") await renderLink(screen.url);
    else if (screen.kind === "edit") renderEditor(screen.mount, screen.path, screen.secret);
    else renderDelete(screen.mount, screen.path, screen.secret, screen.version, screen.link);
  } catch (error) {
    // OpenBao answers an expired or revoked token with a plain 403, like a missing policy;
    // only a failing lookup-self tells them apart.
    if (error instanceof BaoError && (error.status === 401 || error.status === 403)) {
      const valid = await call("GET", "auth/token/lookup-self").then(
        () => true,
        (lookup: unknown) => !(lookup instanceof BaoError && (lookup.status === 401 || lookup.status === 403)),
      );
      if (!valid) {
        await saveSession(null);
        return renderLogin("Your session ended. Sign in again.");
      }
    }
    show(
      header("Error", undefined, stack.length > 1 ? back : undefined),
      h(
        "main",
        {},
        errorBox(message(error)),
        h("button", { className: "secondary", onclick: () => void render() }, "Try again"),
      ),
    );
  }
}

async function renderMounts() {
  const host = session!.address.replace(/^https?:\/\//, "");
  show(header("Secrets", host), h("main", {}, loading()));

  const [lookup, mountsResult] = await Promise.all([
    call("GET", "auth/token/lookup-self"),
    call("GET", "sys/internal/ui/mounts").then(
      (json) => ({ ok: true as const, mounts: parseMounts(json) }),
      (error: unknown) => ({ ok: false as const, error: message(error) }),
    ),
  ]);
  const info = (lookup.data ?? {}) as { display_name?: string; policies?: string[]; ttl?: number; expire_time?: string | null };
  const until = info.expire_time && (info.ttl ?? 0) > 0
    ? ` (until ${new Date(info.expire_time).toLocaleString([], { weekday: "short", hour: "2-digit", minute: "2-digit" })})`
    : "";

  const list = h("ul", { className: "list" });
  if (mountsResult.ok) {
    for (const mount of mountsResult.mounts) {
      const browsable = isBrowsable(mount);
      list.append(
        row(browsable ? "🗄" : "⚙︎", mount.path, mount.description || engineName(mount), () =>
          push(browsable ? { kind: "folder", mount, path: "" } : { kind: "engine", mount }),
        ),
      );
    }
  }
  const more = h(
    "ul",
    { className: "list" },
    row("🪪", "Token & account", "Renew, create tokens, change password", () => push({ kind: "account" })),
    row("📜", "Policies", "Read and edit ACL policies", () => push({ kind: "policies" })),
    row("🧰", "Tools", "Wrap, unwrap, random, hash", () => push({ kind: "tools" })),
  );

  const manualPath = h("input", { placeholder: "secret/", autocapitalize: "off", spellcheck: false });
  const manualVersion = h(
    "select",
    {},
    h("option", { value: "2", textContent: "KV v2" }),
    h("option", { value: "1", textContent: "KV v1" }),
  );
  const manual = h(
    "form",
    { className: "card inline" },
    h("div", { className: "field-title" }, "Open a mount by path"),
    h("div", { className: "row-fields" }, manualPath, manualVersion, h("button", { type: "submit", className: "secondary" }, "Open")),
  );
  manual.onsubmit = (event) => {
    event.preventDefault();
    const path = manualPath.value.trim().replace(/^\/+|\/+$/g, "");
    if (!path) return;
    push({
      kind: "folder",
      mount: { path: `${path}/`, version: Number(manualVersion.value) as KvVersion, description: "" },
      path: "",
    });
  };

  show(
    header("Secrets", host),
    h(
      "main",
      {},
      h(
        "section",
        { className: "card token" },
        h("div", { className: "token-name" }, info.display_name || "token"),
        h("div", { className: "muted" }, `Policies: ${(info.policies ?? []).join(", ") || "none"}`),
        h("div", { className: "muted" }, `Token: ${typeof info.ttl === "number" ? formatTtl(info.ttl) + until : "unknown"}`),
        session!.faceId ? h("div", { className: "muted" }, `Locked with ${biometry ?? "Face ID"}`) : null,
      ),
      h("h2", {}, "Secret engines"),
      mountsResult.ok
        ? mountsResult.mounts.length > 0
          ? filterable(list)
          : h("p", { className: "muted" }, "This token can't see any secret engines.")
        : errorBox(`Could not list mounts: ${mountsResult.error}`),
      h("button", { className: "secondary wide", onclick: () => push({ kind: "new-engine" }) }, "Enable a secret engine"),
      manual,
      h("h2", {}, "More"),
      more,
    ),
  );
}

/** "KV version 2", "Cubbyhole", or the engine type. */
function engineName(mount: Mount): string {
  if (mount.type === "cubbyhole") return "Cubbyhole (private to this token)";
  if (mount.type === undefined || mount.type === "kv" || mount.type === "generic") return `KV version ${mount.version}`;
  return mount.type;
}

/** Adds a search field above a long list that hides rows not matching what is typed. */
function filterable(list: HTMLUListElement, minimum = 8): Node {
  if (list.children.length < minimum) return list;
  const search = h("input", { type: "search", placeholder: "Filter", autocapitalize: "off", spellcheck: false, className: "filter" });
  search.setAttribute("autocorrect", "off");
  search.oninput = () => {
    const query = search.value.trim().toLowerCase();
    for (const item of list.children) {
      (item as HTMLElement).hidden = query !== "" && !item.textContent!.toLowerCase().includes(query);
    }
  };
  return h("div", { className: "stack" }, search, list);
}

/**
 * A button that asks again before it acts: the first tap changes it to the confirm label,
 * the second runs the action. Used for actions that can't be undone.
 */
function confirmButton(label: string, confirmLabel: string, className: string, action: (button: HTMLButtonElement) => Promise<void>) {
  const button = h("button", { type: "button", className }, label);
  let armed = false;
  button.onclick = async () => {
    if (!armed) {
      armed = true;
      button.textContent = confirmLabel;
      setTimeout(() => {
        if (armed && !button.disabled) {
          armed = false;
          button.textContent = label;
        }
      }, 4000);
      return;
    }
    armed = false;
    button.disabled = true;
    try {
      await action(button);
    } finally {
      button.disabled = false;
      button.textContent = label;
    }
  };
  return button;
}

/** Runs a form action, showing its error in status and restoring the button. */
async function attempt(button: HTMLButtonElement, busy: string, status: HTMLElement, action: () => Promise<void>) {
  const label = button.textContent;
  button.disabled = true;
  button.textContent = busy;
  status.replaceChildren();
  try {
    await action();
  } catch (error) {
    status.replaceChildren(errorBox(message(error)));
  } finally {
    button.disabled = false;
    button.textContent = label;
  }
}

function textInput(props: Partial<Omit<HTMLInputElement, "dataset">> = {}) {
  const input = h("input", { autocomplete: "off", autocapitalize: "off", spellcheck: false, ...props });
  input.setAttribute("autocorrect", "off");
  return input;
}

function field(label: string, control: HTMLElement, hint?: string) {
  return h("label", {}, h("span", {}, label), control, hint ? h("span", { className: "hint" }, hint) : null);
}

function row(icon: string, title: string, detail: string, onclick: () => void) {
  return h(
    "li",
    {},
    h(
      "button",
      { className: "row", onclick },
      h("span", { className: "icon", ariaHidden: "true" }, icon),
      h("span", { className: "text" }, h("span", { className: "title" }, title), detail ? h("span", { className: "detail" }, detail) : null),
      h("span", { className: "chevron", ariaHidden: "true" }, "›"),
    ),
  );
}

async function renderFolder(mount: Mount, path: string) {
  const title = path ? path.replace(/\/$/, "").split("/").at(-1)! + "/" : mount.path;
  const subtitle = joinPath(mount.path, path);
  show(header(title, subtitle, back), h("main", {}, loading()));

  let keys: string[];
  try {
    keys = parseKeys(await call("GET", kvPath(mount, path, "list"), { query: { list: "true" } }));
  } catch (error) {
    if (isMissingMount(error)) return renderMissingMount(mount, title, subtitle);
    // Without access to a path, OpenBao answers 403 whether or not the mount exists.
    if (error instanceof BaoError && error.status === 403 && path === "") {
      throw new BaoError(`You don't have access to ${mount.path}, or nothing is mounted there.`, 403);
    }
    if (error instanceof BaoError && error.status === 404) keys = [];
    else throw error;
  }

  const list = h("ul", { className: "list" });
  for (const key of keys) {
    const folder = key.endsWith("/");
    list.append(
      row(folder ? "📁" : "🔑", key, "", () =>
        push({ kind: folder ? "folder" : "secret", mount, path: joinPath(path, key) }),
      ),
    );
  }
  show(
    header(title, subtitle, back),
    h(
      "main",
      {},
      keys.length > 0 ? filterable(list) : h("p", { className: "muted center" }, "No secrets here."),
      h("button", { className: "secondary wide", onclick: () => push({ kind: "edit", mount, path }) }, "New secret"),
      path === "" ? h("button", { className: "secondary wide", onclick: () => push({ kind: "engine", mount }) }, "Engine settings") : null,
    ),
  );
}

/** The server has nothing mounted at mount.path: say so, and offer to create a KV mount there. */
function renderMissingMount(mount: Mount, title: string, subtitle: string) {
  const name = mount.path.replace(/\/$/, "");
  const status = h("div");
  const label = `Create KV v${mount.version} mount ${mount.path}`;
  const create = h("button", { className: "primary wide" }, label);
  // An in-page confirmation: WKWebView doesn't reliably show window.confirm.
  const confirmBox = h(
    "section",
    { className: "card confirm-mount", hidden: true },
    h("p", { className: "plain" }, `Create a new KV version ${mount.version} secret engine at ${mount.path} on ${session!.address.replace(/^https?:\/\//, "")}?`),
  );
  const yes = h("button", { className: "primary" }, "Yes, create it");
  const no = h("button", { className: "secondary", onclick: () => ((confirmBox.hidden = true), (create.hidden = false)) }, "Cancel");
  confirmBox.append(yes, no);
  create.onclick = () => {
    create.hidden = true;
    confirmBox.hidden = false;
  };
  yes.onclick = async () => {
    confirmBox.hidden = true;
    create.hidden = false;
    create.disabled = true;
    create.textContent = "Creating…";
    status.replaceChildren();
    try {
      await call("POST", joinPath("sys/mounts", name), {
        body: { type: "kv", options: { version: String(mount.version) } },
      });
      void render();
    } catch (error) {
      const text = message(error);
      status.replaceChildren(
        errorBox(/permission denied/i.test(text) ? "Your token isn't allowed to create mounts (it needs update on sys/mounts)." : text),
      );
      create.disabled = false;
      create.textContent = label;
    }
  };
  show(
    header(title, subtitle, back),
    h(
      "main",
      {},
      h(
        "section",
        { className: "card" },
        h("div", { className: "token-name" }, `${mount.path} doesn't exist`),
        h(
          "p",
          { className: "muted plain" },
          `This server has no secret engine mounted at ${mount.path}, so there's nothing to list and no place to save secrets yet. Check the path for typos, or create a new key/value mount here.`,
        ),
      ),
      create,
      confirmBox,
      status,
    ),
  );
}

async function renderSecret(mount: Mount, path: string, version?: number, focus?: string) {
  const name = path.split("/").at(-1)!;
  const title = version !== undefined ? `${name} · v${version}` : name;
  const subtitle = joinPath(mount.path, path);
  show(header(title, subtitle, back), h("main", {}, loading()));

  const secret = await readSecret(
    call("GET", kvPath(mount, path, "read"), version !== undefined ? { query: { version } } : {}),
    mount.version,
  );
  const entries = Object.entries(secret.values ?? {});

  const list = h("ul", { className: "list values" });
  for (const [key, value] of entries) {
    const text = formatValue(value);
    const output = h("code", { className: "value masked" }, "••••••••");
    let visible = false;
    const toggle = h("button", { className: "link", type: "button" }, "Show");
    toggle.onclick = () => {
      visible = !visible;
      output.textContent = visible ? text : "••••••••";
      output.classList.toggle("masked", !visible);
      toggle.textContent = visible ? "Hide" : "Show";
    };
    const copy = h("button", { className: "link", type: "button" }, "Copy");
    copy.onclick = async () => {
      await copyText(text);
      copy.textContent = "Copied";
      setTimeout(() => (copy.textContent = "Copy"), 1500);
    };
    list.append(
      h(
        "li",
        { className: key === focus ? "value-row focused" : "value-row" },
        h("div", { className: "value-head" }, h("span", { className: "title" }, key), h("span", { className: "actions" }, toggle, copy)),
        output,
      ),
    );
  }

  const status = h("div");
  const actions: Node[] = [];
  const v = secret.version;
  if (mount.version === 2 && secret.deleted && !secret.destroyed && v !== undefined) {
    const button = h("button", { className: "primary wide" }, `Restore version ${v}`);
    button.onclick = () =>
      void attempt(button, "Restoring…", status, async () => {
        await call("POST", kvUndeletePath(mount, path), { body: { versions: [v] } });
        void render();
      });
    actions.push(button);
  }

  if (version === undefined) {
    actions.push(
      h(
        "button",
        { className: "secondary wide", onclick: () => push({ kind: "edit", mount, path, secret }) },
        secret.deleted ? "Write a new version" : "Edit",
      ),
    );
    if (!secret.deleted) actions.push(shareButton(secret.values ?? {}, status));
    if (mount.version === 2) {
      actions.push(
        h("button", { className: "secondary wide", onclick: () => push({ kind: "versions", mount, path }) }, "Version history"),
        h("button", { className: "secondary wide", onclick: () => push({ kind: "metadata", mount, path }) }, "Secret settings"),
      );
    }
    actions.push(h("button", { className: "destructive-soft wide", onclick: () => push({ kind: "delete", mount, path, secret }) }, "Delete…"));
  } else if (!secret.deleted && v !== undefined) {
    // An older KV v2 version: make it current again, share it, or delete just this version.
    const current = h("button", { className: "primary wide" }, `Make version ${v} the current one`);
    current.onclick = () =>
      void attempt(current, "Saving…", status, async () => {
        const metadata = parseMetadata(await call("GET", kvPath(mount, path, "list")));
        await call("POST", kvPath(mount, path, "write"), { body: writeBody(mount, secret.values ?? {}, metadata.currentVersion) });
        // Back to the secret, which now shows the new current version.
        stack.splice(-2, 2);
        void render();
      });
    const remove = h("button", { className: "destructive-soft wide" }, `Delete version ${v}`);
    remove.onclick = () =>
      void attempt(remove, "Deleting…", status, async () => {
        await call("POST", kvVersionsPath(mount, path, "delete"), { body: { versions: [v] } });
        void render();
      });
    actions.push(current, shareButton(secret.values ?? {}, status), remove);
  }
  if (mount.version === 2 && version !== undefined && v !== undefined && !secret.destroyed) {
    actions.push(
      confirmButton(`Destroy version ${v}`, `Tap again to destroy version ${v} for good`, "destructive wide", async () => {
        try {
          await call("POST", kvVersionsPath(mount, path, "destroy"), { body: { versions: [v] } });
          void render();
        } catch (error) {
          status.replaceChildren(errorBox(message(error)));
        }
      }),
    );
  }

  const meta = [
    v !== undefined ? `Version ${v}` : null,
    secret.createdTime ? `Updated ${new Date(secret.createdTime).toLocaleString()}` : null,
  ].filter(Boolean);

  show(
    header(title, subtitle, back),
    h(
      "main",
      {},
      meta.length > 0 ? h("p", { className: "muted" }, meta.join(" · ")) : null,
      secret.destroyed
        ? h("p", { className: "muted center" }, `Version ${v} is destroyed; its data is gone.`)
        : secret.deleted
          ? h("p", { className: "muted center" }, version === undefined ? "The latest version of this secret is deleted." : `Version ${v} is deleted.`)
          : entries.length > 0
            ? list
            : h("p", { className: "muted center" }, "This secret has no keys."),
      ...actions,
      status,
    ),
  );
  if (focus !== undefined) {
    if (secret.values && !Object.hasOwn(secret.values, focus)) status.replaceChildren(errorBox(`This secret has no key “${focus}”.`));
    list.querySelector(".focused")?.scrollIntoView({ block: "center" });
  }
}

/**
 * Shares data through response wrapping: the server keeps a copy behind a single-use
 * token that expires, which can be sent to someone who unwraps it once (Tools › Unwrap).
 */
function shareButton(values: Record<string, unknown>, status: HTMLElement) {
  const box = h("section", { className: "card wide" });
  const ttl = h(
    "select",
    {},
    h("option", { value: "15m", textContent: "15 minutes" }),
    h("option", { value: "1h", textContent: "1 hour", selected: true }),
    h("option", { value: "24h", textContent: "1 day" }),
    h("option", { value: "168h", textContent: "7 days" }),
  );
  const create = h("button", { type: "button", className: "primary" }, "Create wrapping token");
  const result = h("div", { className: "stack" });
  create.onclick = () =>
    void attempt(create, "Wrapping…", status, async () => {
      const reply = await call("POST", "sys/wrapping/wrap", { body: values, wrapTtl: ttl.value });
      const info = reply.wrap_info as { token?: string; expiration?: string } | undefined;
      if (!info?.token) throw new Error("The server did not return a wrapping token.");
      result.replaceChildren(
        secretOutput("Wrapping token", info.token, info.expiration ? `Works once, until ${new Date(info.expiration).toLocaleString()}.` : "Works once."),
      );
    });
  box.append(
    h("div", { className: "token-name" }, "Share with a wrapping token"),
    h(
      "p",
      { className: "muted plain" },
      "Creates a single-use token for a copy of these values. Whoever unwraps it first (Tools › Unwrap, or bao unwrap) gets them; after that, or when it expires, it's useless.",
    ),
    field("Expires after", ttl),
    create,
    result,
  );
  const open = h("button", { className: "secondary wide" }, "Share…");
  open.onclick = () => open.replaceWith(box);
  return open;
}

/** Shows a value the server returned once, such as a new token, with Copy. */
function secretOutput(label: string, value: string, note?: string) {
  const copy = h("button", { className: "link", type: "button" }, "Copy");
  copy.onclick = async () => {
    await copyText(value);
    copy.textContent = "Copied";
    setTimeout(() => (copy.textContent = "Copy"), 1500);
  };
  return h(
    "div",
    { className: "output" },
    h("div", { className: "value-head" }, h("span", { className: "title" }, label), copy),
    h("code", { className: "value" }, value),
    note ? h("span", { className: "hint" }, note) : null,
  );
}

async function renderVersions(mount: Mount, path: string) {
  const name = path.split("/").at(-1)!;
  const subtitle = joinPath(mount.path, path);
  show(header("History", subtitle, back), h("main", {}, loading()));
  const metadata = parseMetadata(await call("GET", kvPath(mount, path, "list")));
  const list = h("ul", { className: "list" });
  for (const info of metadata.versions) {
    const current = info.version === metadata.currentVersion;
    const state = info.destroyed ? "destroyed" : info.deleted ? "deleted" : current ? "current" : "";
    const when = info.createdTime ? new Date(info.createdTime).toLocaleString() : "";
    list.append(
      row(info.destroyed ? "✖︎" : info.deleted ? "🗑" : "🔑", `Version ${info.version}`, [when, state].filter(Boolean).join(" · "), () =>
        // The current version opens like the secret itself, so the history doesn't nest.
        current ? back() : push({ kind: "secret", mount, path, version: info.version }),
      ),
    );
  }
  const count = metadata.versions.length;
  show(
    header("History", subtitle, back),
    h(
      "main",
      {},
      h(
        "p",
        { className: "muted" },
        `${name} has ${count} version${count === 1 ? "" : "s"}${metadata.maxVersions ? `; it keeps the newest ${metadata.maxVersions}` : ""}.`,
      ),
      filterable(list, 12),
    ),
  );
}

/** KV v2 settings of one secret: how many versions to keep, check-and-set, auto-delete and custom metadata. */
async function renderMetadata(mount: Mount, path: string) {
  const subtitle = joinPath(mount.path, path);
  show(header("Secret settings", subtitle, back), h("main", {}, loading()));
  const metadata = parseMetadata(await call("GET", kvPath(mount, path, "list")));

  const maxVersions = textInput({ inputMode: "numeric", value: String(metadata.maxVersions), placeholder: "0" });
  const deleteAfter = textInput({
    value: formatDuration(metadata.deleteVersionAfter) === "Never" ? "" : metadata.deleteVersionAfter,
    placeholder: "Never, or such as 720h",
  });
  const cas = h("input", { type: "checkbox", checked: metadata.casRequired });
  cas.setAttribute("switch", "");
  const rows = h("ul", { className: "list editor" });
  const addRow = (key: string, value: string) => {
    const k = textInput({ className: "key", placeholder: "key", value: key });
    const val = textInput({ placeholder: "value", value });
    const remove = h("button", { type: "button", className: "link danger" }, "Remove");
    const item = h("li", { className: "field-row" }, h("div", { className: "value-head" }, k, remove), val);
    remove.onclick = () => item.remove();
    (item as HTMLLIElement & { pair: () => [string, string] }).pair = () => [k.value.trim(), val.value];
    rows.append(item);
    return k;
  };
  for (const [key, value] of Object.entries(metadata.customMetadata)) addRow(key, value);

  const status = h("div");
  const save = h("button", { type: "submit", className: "primary" }, "Save");
  const form = h(
    "form",
    { className: "stack", noValidate: true },
    h(
      "section",
      { className: "card" },
      field("Versions to keep", maxVersions, "0 uses the engine's setting."),
      field("Delete versions after", deleteAfter, "A duration such as 720h. Empty never deletes."),
      h(
        "label",
        { className: "toggle" },
        h(
          "span",
          { className: "text" },
          h("span", { className: "title" }, "Require check-and-set"),
          h("span", { className: "detail" }, "Writes must name the version they replace."),
        ),
        cas,
      ),
    ),
    h("h2", {}, "Custom metadata"),
    rows,
    h("button", { type: "button", className: "secondary", onclick: () => addRow("", "").focus() }, "Add metadata"),
    status,
    save,
  );
  form.onsubmit = (event) => {
    event.preventDefault();
    void attempt(save, "Saving…", status, async () => {
      const max = Number(maxVersions.value.trim() || "0");
      if (!Number.isInteger(max) || max < 0) throw new Error("Versions to keep must be a whole number.");
      const custom: Record<string, string> = {};
      for (const item of rows.children) {
        const [key, value] = (item as HTMLLIElement & { pair: () => [string, string] }).pair();
        if (key === "" && value === "") continue;
        if (key === "") throw new Error("Every metadata value needs a key.");
        custom[key] = value;
      }
      await call("POST", kvPath(mount, path, "list"), {
        body: { max_versions: max, cas_required: cas.checked, delete_version_after: deleteAfter.value.trim() || "0s", custom_metadata: custom },
      });
      back();
    });
  };
  show(header("Secret settings", subtitle, back), h("main", {}, form));
}

/**
 * Asks before deleting, and says plainly what can and can't be undone. With version (KV v2),
 * it deletes or destroys only that version. Nothing is deleted until the person taps a button,
 * also when a link opened this screen.
 */
function renderDelete(mount: Mount, path: string, secret: Secret, version?: number, link?: { note?: string }) {
  const name = path.split("/").at(-1)!;
  const full = joinPath(mount.path, path);
  const status = h("div");

  const run = async (button: HTMLButtonElement, label: string, scope: "latest" | "all") => {
    button.disabled = true;
    button.textContent = "Deleting…";
    status.replaceChildren();
    try {
      // A soft delete names the version the button shows, so one written meanwhile stays.
      const only = version ?? (scope === "latest" ? secret.version : undefined);
      if (mount.version === 2 && only !== undefined) {
        await call("POST", kvVersionsPath(mount, path, scope === "latest" ? "delete" : "destroy"), { body: { versions: [only] } });
      } else {
        await call("DELETE", kvDeletePath(mount, path, scope));
      }
      // Back to the secret (or version) for a recoverable delete, so Restore is right there.
      stack.pop();
      if (scope === "all" && version === undefined) {
        // The secret is gone; so is every folder it alone was in. Land in the nearest one left.
        stack.pop();
        const folder = await nearestFolder(mount, path);
        while (stack.at(-1)?.kind === "folder") {
          const top = stack.at(-1) as Extract<Screen, { kind: "folder" }>;
          if (top.mount.path !== mount.path || top.path === folder || !top.path.startsWith(folder)) break;
          stack.pop();
        }
        const top = stack.at(-1);
        if (top?.kind !== "folder" || top.mount.path !== mount.path || top.path !== folder) stack.push({ kind: "folder", mount, path: folder });
      }
      void render();
    } catch (error) {
      status.replaceChildren(errorBox(message(error)));
      button.disabled = false;
      button.textContent = label;
    }
  };

  const sections: Node[] = [];
  if (link) {
    // A link can only open this screen; say where it points before anything is tapped.
    const facts = h(
      "dl",
      { className: "facts" },
      h("dt", {}, "Server"),
      h("dd", {}, session!.address.replace(/^https?:\/\//, "")),
      session!.namespace ? h("dt", {}, "Namespace") : null,
      session!.namespace ? h("dd", {}, session!.namespace) : null,
      h("dt", {}, "Secret"),
      h("dd", {}, h("code", {}, full)),
      version !== undefined ? h("dt", {}, "Version") : null,
      version !== undefined ? h("dd", {}, String(version)) : null,
      h("dt", {}, "Engine"),
      h("dd", {}, `KV version ${mount.version} at ${mount.path}`),
    );
    sections.push(
      h(
        "section",
        { className: "card" },
        h("div", { className: "token-name" }, "A link asks you to delete this"),
        facts,
        h("p", { className: "plain notice" }, "Nothing is deleted until you tap a delete button below. Go back if you didn't expect this."),
      ),
    );
    if (link.note) {
      sections.push(
        h("section", { className: "card" }, h("div", { className: "field-title" }, "Note in the link (not checked by the app)"), h("p", { className: "plain" }, link.note)),
      );
    }
  }
  if (mount.version === 2 && !secret.deleted) {
    const heading = version !== undefined ? `Delete version ${version}` : "Delete the latest version";
    const label = version ?? secret.version;
    const soft = h("button", { type: "button", className: "destructive" }, label !== undefined ? `Delete version ${label}` : heading);
    soft.onclick = () => void run(soft, soft.textContent!, "latest");
    sections.push(
      h(
        "section",
        { className: "card" },
        h("div", { className: "token-name" }, heading),
        h(
          "p",
          { className: "muted plain" },
          version !== undefined
            ? "Hides this version so apps can't read it. The other versions and the history stay, and you can restore it from the version's screen."
            : "Hides the newest version so apps can't read it. Older versions and the history stay, and you can restore it from this secret's screen.",
        ),
        soft,
      ),
    );
  }

  const permanent = version !== undefined ? `Destroy version ${version} permanently` : mount.version === 1 ? "Delete permanently" : "Delete all versions permanently";
  const confirm = h("input", { name: "confirm", placeholder: name, autocomplete: "off", autocapitalize: "off", spellcheck: false });
  confirm.setAttribute("autocorrect", "off");
  const hard = h("button", { type: "button", className: "destructive", disabled: true }, permanent);
  confirm.oninput = () => (hard.disabled = confirm.value.trim() !== name);
  hard.onclick = () => void run(hard, permanent, "all");
  sections.push(
    h(
      "section",
      { className: "card" },
      h("div", { className: "token-name" }, permanent),
      h(
        "p",
        { className: "muted plain" },
        version !== undefined
          ? "Destroys this version's data. The other versions stay, but this one can't be restored."
          : mount.version === 1
            ? "KV v1 keeps no history: the secret is gone for good and can't be restored."
            : "Destroys every version and the secret's history. This can't be undone.",
      ),
      h("label", {}, h("span", {}, `Type “${name}” to confirm`), confirm),
      hard,
    ),
  );

  show(
    header(version !== undefined ? `Delete ${name} · v${version}` : `Delete ${name}`, full, back),
    h(
      "main",
      { className: "stack" },
      h("p", { className: "muted" }, version !== undefined ? `You're about to delete version ${version} of ${full}.` : `You're about to delete ${full}.`),
      ...sections,
      status,
    ),
  );
}

/** The deepest folder above path that still lists something, or the mount's root. */
async function nearestFolder(mount: Mount, path: string): Promise<string> {
  let folder = path.slice(0, path.lastIndexOf("/") + 1);
  while (folder !== "") {
    try {
      await call("GET", kvPath(mount, folder, "list"), { query: { list: "true" } });
      return folder;
    } catch (error) {
      // Only a 404 means the folder is empty; on anything else, stay there and let it show.
      if (!(error instanceof BaoError && error.status === 404) || isMissingMount(error)) return folder;
    }
    folder = folder.slice(0, folder.slice(0, -1).lastIndexOf("/") + 1);
  }
  return folder;
}

function renderEditor(mount: Mount, path: string, secret?: Secret) {
  const creating = secret === undefined;
  const folder = creating ? path : "";
  const title = creating ? "New secret" : `Edit ${path.split("/").at(-1)}`;
  const subtitle = joinPath(mount.path, creating ? folder : path);

  const name = h("input", { name: "name", placeholder: "db-password", autocomplete: "off", autocapitalize: "off", spellcheck: false });
  name.setAttribute("autocorrect", "off");
  const rows = h("ul", { className: "list editor" });

  const addRow = (field: Field) => {
    const key = h("input", { className: "key", placeholder: "key", value: field.key, autocomplete: "off", autocapitalize: "off", spellcheck: false });
    key.setAttribute("autocorrect", "off");
    const value = h("textarea", { className: "value", placeholder: field.json ? "JSON value" : "value", value: field.text, rows: 1, spellcheck: false, autocapitalize: "off" });
    value.setAttribute("autocorrect", "off");
    const grow = () => {
      value.style.height = "auto";
      value.style.height = `${value.scrollHeight}px`;
    };
    value.oninput = grow;
    const remove = h("button", { type: "button", className: "link danger" }, "Remove");
    const generate = h("button", { type: "button", className: "link" }, "Generate");
    generate.onclick = () => {
      value.value = generatePassword();
      grow();
    };
    const item = h(
      "li",
      { className: "field-row" },
      h("div", { className: "value-head" }, key, h("span", { className: "actions" }, field.json ? null : generate, remove)),
      value,
      field.json ? h("span", { className: "detail" }, "JSON") : null,
    );
    remove.onclick = () => item.remove();
    (item as HTMLLIElement & { field: () => Field }).field = () => ({ key: key.value, text: value.value, json: field.json });
    rows.append(item);
    requestAnimationFrame(grow);
    return key;
  };
  const fields = creating ? [] : toFields(secret.values ?? {});
  for (const field of fields.length > 0 ? fields : [{ key: "", text: "", json: false }]) addRow(field);

  const status = h("div");
  const save = h("button", { type: "submit", className: "primary" }, creating ? "Create" : "Save");
  const form = h(
    "form",
    { className: "stack", noValidate: true },
    creating ? h("label", { className: "card" }, h("span", {}, `Name (in ${subtitle.endsWith("/") ? subtitle : `${subtitle}/`})`), name) : null,
    rows,
    h("button", { type: "button", className: "secondary", onclick: () => addRow({ key: "", text: "", json: false }).focus() }, "Add key"),
    status,
    save,
  );
  form.onsubmit = async (event) => {
    event.preventDefault();
    status.replaceChildren();
    try {
      const target = creating ? joinPath(folder, secretName(name.value)) : path;
      const values = fromFields([...rows.children].map((item) => (item as HTMLLIElement & { field: () => Field }).field()));
      save.disabled = true;
      save.textContent = "Saving…";
      if (creating && mount.version === 1) {
        // KV v1 has no check-and-set, so look first rather than overwrite an existing secret.
        const exists = await call("GET", kvPath(mount, target, "read")).then(
          () => true,
          (error: unknown) => {
            if (error instanceof BaoError && error.status === 404) return false;
            throw error;
          },
        );
        if (exists) throw new Error(`There already is a secret at ${joinPath(mount.path, target)}.`);
      }
      await call("POST", kvPath(mount, target, "write"), {
        body: writeBody(mount, values, creating ? 0 : (secret.version ?? 0)),
      }).catch((error: unknown) => {
        if (creating && error instanceof BaoError && /check-and-set|Someone changed/i.test(error.message)) {
          throw new Error(`There already is a secret at ${joinPath(mount.path, target)}.`);
        }
        throw error;
      });
      stack.pop();
      if (creating) stack.push({ kind: "secret", mount, path: target });
      void render();
    } catch (error) {
      status.replaceChildren(errorBox(message(error)));
      save.disabled = false;
      save.textContent = creating ? "Create" : "Save";
    }
  };

  show(
    header(title, subtitle, back),
    h(
      "main",
      {},
      !creating && mount.version === 2 ? h("p", { className: "muted" }, `Saving writes version ${(secret.version ?? 0) + 1}. Older versions stay available on the server.`) : null,
      !creating && mount.version === 1 ? h("p", { className: "muted" }, "KV v1 keeps no history: saving replaces the secret.") : null,
      form,
    ),
  );
  if (creating) name.focus();
}

// ---------------------------------------------------------------- links

/** Takes an openbao:// link from iOS; it waits for sign-in or Face ID when needed. */
function openLink(url: string) {
  pendingLink = url;
  if (takeLink()) void render();
  // iOS can hand over the link after the sign-in screen is already showing.
  else document.querySelector<HTMLElement>(".link-hint")?.removeAttribute("hidden");
}

/** Puts a waiting link on top of the stack once the app is signed in and unlocked; the caller renders. */
function takeLink(): boolean {
  if (!pendingLink || !session || !cover.hidden) return false;
  if (stack.length === 0) stack = [{ kind: "mounts" }];
  stack.push({ kind: "link", url: pendingLink });
  pendingLink = null;
  return true;
}

/** Finds the KV mount and the path inside it that a link points to. */
async function resolveLink(link: Link): Promise<{ mount: Mount; path: string }> {
  const s = session!;
  if (link.server && !sameServer(link.server, s.address)) {
    throw new Error(`This link is for ${link.server}, but you're signed in to ${s.address.replace(/^https?:\/\//, "")}. Sign out and sign in to that server to use it.`);
  }
  if (link.namespace !== undefined && link.namespace !== s.namespace.replace(/^\/+|\/+$/g, "")) {
    throw new Error(`This link is for the namespace "${link.namespace}", but you're signed in to ${s.namespace ? `"${s.namespace}"` : "the root namespace"}.`);
  }
  if (link.mount && link.version) {
    return { mount: { path: link.mount, version: link.version, description: "" }, path: link.path };
  }
  const full = link.mount ? joinPath(link.mount, link.path) : link.path;
  let mount: Mount | undefined;
  // sys/internal/ui/mounts/<path> names the mount a path is in, for any token with access to the path.
  try {
    const data = (await call("GET", joinPath("sys/internal/ui/mounts", full))).data as
      | { path?: string; type?: string; description?: string; options?: { version?: string } | null }
      | undefined;
    if (data?.path) {
      mount = { path: data.path, type: data.type, version: data.options?.version === "2" ? 2 : 1, description: data.description ?? "" };
    }
  } catch {
    // Fall back to the mount list below.
  }
  if (!mount) {
    // A failing list (expired token, no network) keeps its status, so render() can tell an
    // ended session apart and the message says what failed instead of blaming the link.
    const mounts = await call("GET", "sys/internal/ui/mounts").then(parseMounts, (error: unknown) => {
      throw new BaoError(
        `Can't tell which key/value mount ${full} is in: ${message(error)} The link can name it with mount= and kv=.`,
        error instanceof BaoError ? error.status : 0,
      );
    });
    mount = mountFor(mounts.filter(isBrowsable), full);
  }
  if (!mount || (link.mount && mount.path !== link.mount)) {
    throw new Error(`Can't tell which key/value mount ${full} is in. The link can name it with mount= and kv=.`);
  }
  if (!isBrowsable(mount)) throw new Error(`${mount.path} is a ${mount.type} engine, not a key/value mount.`);
  if (link.version) mount.version = link.version;
  return { mount, path: full.slice(mount.path.length) };
}

async function renderLink(url: string) {
  show(header("Link", undefined, back), h("main", {}, loading()));
  const link = parseLink(url);
  const { mount, path } = await resolveLink(link);
  if (link.action === "write") return renderLinkWrite(link, mount, path);
  if (link.action === "delete") return renderLinkDelete(link, mount, path);
  // An open link becomes the folder or secret screen it points to.
  stack[stack.length - 1] =
    path === "" || path.endsWith("/") ? { kind: "folder", mount, path } : { kind: "secret", mount, path, key: link.key };
  return render();
}

/**
 * A delete link opens the same confirmation as Delete… on a secret, or on one version, with
 * the secret (or version) screen and its folder underneath, so Back and a finished delete
 * land where they would in the app. It never deletes by itself.
 */
async function renderLinkDelete(link: Extract<Link, { action: "delete" }>, mount: Mount, path: string) {
  const full = joinPath(mount.path, path);
  const version = link.secretVersion;
  if (version !== undefined && mount.version === 1) throw new Error(`${mount.path} is KV version 1, which has no versions. Leave version out of the link.`);
  let secret: Secret;
  try {
    secret = await readSecret(call("GET", kvPath(mount, path, "read"), version !== undefined ? { query: { version } } : {}), mount.version);
  } catch (error) {
    if (!isMissingMount(error) && error instanceof BaoError && error.status === 404) {
      throw new Error(version !== undefined ? `There is no version ${version} of ${full}. Nothing was deleted.` : `There is nothing at ${full}. Nothing was deleted.`);
    }
    throw error;
  }
  if (version !== undefined && secret.version !== version) throw new Error(`There is no version ${version} of ${full}. Nothing was deleted.`);
  if (secret.destroyed) throw new Error(`Version ${version ?? secret.version} of ${full} is already destroyed. Nothing was deleted.`);
  const folder = path.includes("/") ? path.slice(0, path.lastIndexOf("/") + 1) : "";
  stack.splice(
    -1,
    1,
    { kind: "folder", mount, path: folder },
    { kind: "secret", mount, path, version },
    { kind: "delete", mount, path, secret, version, link: { note: link.note } },
  );
  return render();
}

/**
 * A write link's form: says where the values go and whether that creates a secret or
 * updates one, asks for the keys the link names, and saves only when the person taps the
 * button. An update keeps the secret's other keys, and KV v2 uses check-and-set, so a
 * version written meanwhile isn't overwritten.
 */
async function renderLinkWrite(link: Extract<Link, { action: "write" }>, mount: Mount, path: string) {
  const full = joinPath(mount.path, path);
  const name = path.split("/").at(-1)!;
  const title = "Save from link";
  show(header(title, full, back), h("main", {}, loading()));

  let existing: Secret | null = null;
  try {
    existing = await readSecret(call("GET", kvPath(mount, path, "read")), mount.version);
  } catch (error) {
    if (isMissingMount(error) || !(error instanceof BaoError && error.status === 404)) throw error;
  }
  const current = existing?.values ?? {};
  const kept = Object.keys(current).filter((key) => !link.fields.some((field) => field.key === key));
  const host = session!.address.replace(/^https?:\/\//, "");

  const facts = h(
    "dl",
    { className: "facts" },
    h("dt", {}, "Server"),
    h("dd", {}, host),
    session!.namespace ? h("dt", {}, "Namespace") : null,
    session!.namespace ? h("dd", {}, session!.namespace) : null,
    h("dt", {}, "Secret"),
    h("dd", {}, h("code", {}, full)),
    h("dt", {}, "Engine"),
    h("dd", {}, `KV version ${mount.version} at ${mount.path}`),
  );
  const v = existing?.version;
  const state = !existing
    ? "There is no secret here yet: saving creates it."
    : mount.version === 1
      ? "This secret exists. KV v1 keeps no history: saving replaces it."
      : existing.deleted
        ? `This secret exists; its latest version (${v}) is deleted. Saving writes version ${(v ?? 0) + 1}.`
        : `This secret exists (version ${v}). Saving writes version ${(v ?? 0) + 1}; older versions stay on the server.`;
  const blocked =
    link.mode === "create" && existing
      ? `The link only creates new secrets, and ${full} already exists. Nothing was changed.`
      : link.mode === "update" && !existing
        ? `The link only updates an existing secret, and there is nothing at ${full}. Check the path; nothing was changed.`
        : null;
  const summary = h(
    "section",
    { className: "card" },
    h("div", { className: "token-name" }, blocked ? name : existing ? `Update ${name}` : `Create ${name}`),
    facts,
    blocked ? null : h("p", { className: existing ? "plain notice" : "plain" }, state),
    existing && kept.length > 0 && !blocked ? h("p", { className: "muted plain" }, `Keys that stay as they are: ${kept.join(", ")}.`) : null,
  );
  const note = link.note
    ? h("section", { className: "card" }, h("div", { className: "field-title" }, "Note in the link (not checked by the app)"), h("p", { className: "plain" }, link.note))
    : null;

  if (blocked) {
    show(
      header(title, full, back),
      h(
        "main",
        { className: "stack" },
        h("p", { className: "muted plain" }, "A link asked to save a secret."),
        summary,
        errorBox(blocked),
        existing ? h("button", { className: "secondary wide", onclick: () => ((stack[stack.length - 1] = { kind: "secret", mount, path }), void render()) }, "Open the existing secret") : null,
      ),
    );
    return;
  }

  const rows = h("ul", { className: "list editor" });
  const inputs: { key: string; value: HTMLTextAreaElement; typed: boolean }[] = [];
  for (const field of link.fields) {
    const value = h("textarea", { className: "value", rows: 1, spellcheck: false, autocapitalize: "off", placeholder: "value" });
    value.setAttribute("autocorrect", "off");
    const grow = () => {
      value.style.height = "auto";
      value.style.height = `${value.scrollHeight}px`;
    };
    value.oninput = grow;
    const generate = h("button", { type: "button", className: "link" }, field.generate ? "Regenerate" : "Generate");
    generate.onclick = () => {
      value.value = generatePassword(field.generate ?? 32);
      grow();
    };
    if (field.generate) value.value = generatePassword(field.generate);
    else if (field.value !== undefined) value.value = field.value;
    const hints = [
      field.generate ? `Generated on this device (${field.generate} characters).` : null,
      field.value !== undefined ? "Prefilled by the link; check it." : null,
      field.value === undefined && !field.generate ? "Type or paste this value." : null,
      Object.hasOwn(current, field.key) ? "Replaces the current value." : existing ? "A new key in this secret." : null,
    ].filter(Boolean);
    rows.append(
      h(
        "li",
        { className: "field-row" },
        h("div", { className: "value-head" }, h("span", { className: "title" }, field.key), h("span", { className: "actions" }, generate)),
        value,
        hints.length > 0 ? h("span", { className: "detail" }, hints.join(" ")) : null,
      ),
    );
    requestAnimationFrame(grow);
    inputs.push({ key: field.key, value, typed: field.value === undefined && !field.generate });
  }

  const status = h("div");
  const label = existing ? `Update ${full}` : `Create ${full}`;
  const save = h("button", { type: "submit", className: "primary" }, label);
  const form = h(
    "form",
    { className: "stack", noValidate: true },
    h("h2", {}, "Values to save"),
    rows,
    status,
    save,
    h("button", { type: "button", className: "secondary", onclick: back }, "Cancel"),
  );
  form.onsubmit = (event) => {
    event.preventDefault();
    void attempt(save, "Saving…", status, async () => {
      const empty = inputs.find((input) => input.typed && input.value.value === "");
      if (empty) {
        empty.value.focus();
        throw new Error(`Enter a value for "${empty.key}".`);
      }
      const values: Record<string, unknown> = { ...current };
      for (const input of inputs) values[input.key] = input.value.value;
      if (!existing && mount.version === 1) {
        // KV v1 has no check-and-set, so look again right before writing rather than overwrite.
        const appeared = await call("GET", kvPath(mount, path, "read")).then(
          () => true,
          (error: unknown) => !(error instanceof BaoError && error.status === 404),
        );
        if (appeared) throw new Error(`Someone created ${full} meanwhile. Go back and open the link again.`);
      }
      await call("POST", kvPath(mount, path, "write"), { body: writeBody(mount, values, existing?.version ?? 0) }).catch((error: unknown) => {
        if (error instanceof BaoError && /check-and-set|Someone changed/i.test(error.message)) {
          throw new Error(`${full} changed since the link opened. Go back and open the link again.`);
        }
        throw error;
      });
      stack[stack.length - 1] = { kind: "secret", mount, path };
      void render();
    });
  };

  show(
    header(title, full, back),
    h("main", { className: "stack" }, h("p", { className: "muted plain" }, "A link asks you to save a secret. Check where it goes before you save."), summary, note, form),
  );
}

// ---------------------------------------------------------------- secret engines

/** A secret engine's settings: description, lease TTLs, KV v2 defaults, and disabling it. */
async function renderEngine(mount: Mount) {
  const name = mount.path.replace(/\/$/, "");
  show(header(mount.path, engineName(mount), back), h("main", {}, loading()));
  const kv2 = isBrowsable(mount) && mount.type !== "cubbyhole" && mount.version === 2;
  const [tune, config] = await Promise.all([
    call("GET", joinPath("sys/mounts", name, "tune")).then(
      (json) => (json.data ?? json) as { description?: string; default_lease_ttl?: number; max_lease_ttl?: number },
      () => null,
    ),
    kv2
      ? call("GET", joinPath(mount.path, "config")).then(
          (json) => (json.data ?? {}) as { max_versions?: number; cas_required?: boolean; delete_version_after?: string },
          () => null,
        )
      : Promise.resolve(null),
  ]);

  const status = h("div");
  const description = textInput({ value: tune?.description ?? mount.description });
  const save = h("button", { type: "submit", className: "primary" }, "Save");
  const general = h(
    "form",
    { className: "card", noValidate: true },
    h("div", { className: "muted" }, `Type: ${mount.type ?? "kv"}${mount.accessor ? ` · ${mount.accessor}` : ""}`),
    tune
      ? h(
          "div",
          { className: "muted" },
          `Lease TTL: ${tune.default_lease_ttl ? formatTtl(tune.default_lease_ttl) : "system default"}, max ${tune.max_lease_ttl ? formatTtl(tune.max_lease_ttl) : "system default"}`,
        )
      : null,
    field("Description", description),
    save,
  );
  general.onsubmit = (event) => {
    event.preventDefault();
    void attempt(save, "Saving…", status, async () => {
      await call("POST", joinPath("sys/mounts", name, "tune"), { body: { description: description.value.trim() } });
      mount.description = description.value.trim();
      back();
    });
  };

  let kvForm: HTMLFormElement | null = null;
  if (kv2 && config) {
    const maxVersions = textInput({ inputMode: "numeric", value: String(config.max_versions ?? 0) });
    const deleteAfter = textInput({
      value: formatDuration(config.delete_version_after ?? "0s") === "Never" ? "" : (config.delete_version_after ?? ""),
      placeholder: "Never, or such as 720h",
    });
    const cas = h("input", { type: "checkbox", checked: config.cas_required === true });
    cas.setAttribute("switch", "");
    const saveKv = h("button", { type: "submit", className: "primary" }, "Save KV settings");
    kvForm = h(
      "form",
      { className: "card", noValidate: true },
      field("Versions to keep per secret", maxVersions, "0 keeps 10."),
      field("Delete versions after", deleteAfter, "A duration such as 720h. Empty never deletes."),
      h(
        "label",
        { className: "toggle" },
        h("span", { className: "text" }, h("span", { className: "title" }, "Require check-and-set"), h("span", { className: "detail" }, "For every secret in this engine.")),
        cas,
      ),
      saveKv,
    );
    kvForm.onsubmit = (event) => {
      event.preventDefault();
      void attempt(saveKv, "Saving…", status, async () => {
        const max = Number(maxVersions.value.trim() || "0");
        if (!Number.isInteger(max) || max < 0) throw new Error("Versions to keep must be a whole number.");
        await call("POST", joinPath(mount.path, "config"), {
          body: { max_versions: max, cas_required: cas.checked, delete_version_after: deleteAfter.value.trim() || "0s" },
        });
        status.replaceChildren(h("p", { className: "muted" }, "Saved."));
      });
    };
  }

  // Disabling deletes every secret in the engine, so it needs the path typed.
  const confirm = textInput({ placeholder: name });
  const disable = h("button", { type: "button", className: "destructive", disabled: true }, "Disable engine");
  confirm.oninput = () => (disable.disabled = confirm.value.trim() !== name);
  disable.onclick = () =>
    void attempt(disable, "Disabling…", status, async () => {
      await call("DELETE", joinPath("sys/mounts", name));
      stack = [{ kind: "mounts" }];
      void render();
    });
  const danger =
    mount.type === "cubbyhole"
      ? null
      : h(
          "section",
          { className: "card" },
          h("div", { className: "token-name" }, "Disable this engine"),
          h("p", { className: "muted plain" }, `Removes ${mount.path} and deletes everything stored in it, for good.`),
          field(`Type “${name}” to confirm`, confirm),
          disable,
        );

  show(
    header(mount.path, engineName(mount), back),
    h(
      "main",
      { className: "stack" },
      isBrowsable(mount) ? null : h("p", { className: "muted" }, `The app can't open ${mount.type} engines yet, but you can change their settings here.`),
      general,
      kvForm ? h("h2", {}, "KV version 2") : null,
      kvForm,
      status,
      danger,
    ),
  );
}

const ENGINE_TYPES: [string, string][] = [
  ["kv2", "KV version 2"],
  ["kv1", "KV version 1"],
  ["transit", "Transit (encryption as a service)"],
  ["totp", "TOTP"],
  ["pki", "PKI (certificates)"],
  ["ssh", "SSH"],
  ["database", "Database"],
  ["other", "Other type…"],
];

function renderNewEngine(initialPath = "") {
  const type = h("select", {}, ...ENGINE_TYPES.map(([value, label]) => h("option", { value, textContent: label })));
  const other = textInput({ placeholder: "such as rabbitmq" });
  const otherField = field("Engine type", other);
  const path = textInput({ placeholder: "secret", value: initialPath });
  const description = textInput({ placeholder: "Optional" });
  const maxVersions = textInput({ inputMode: "numeric", placeholder: "10" });
  const maxField = field("Versions to keep per secret", maxVersions, "Empty keeps 10.");
  const sync = () => {
    otherField.hidden = type.value !== "other";
    maxField.hidden = type.value !== "kv2";
    if (!path.value || ENGINE_TYPES.some(([value]) => path.dataset.auto === value)) {
      path.value = type.value === "kv2" || type.value === "kv1" || type.value === "other" ? "" : type.value;
      path.dataset.auto = type.value;
    }
  };
  type.onchange = sync;
  path.oninput = () => delete path.dataset.auto;
  sync();

  const status = h("div");
  const create = h("button", { type: "submit", className: "primary" }, "Enable");
  const form = h(
    "form",
    { className: "card", noValidate: true },
    field("Type", type),
    otherField,
    field("Path", path, "Where it is mounted, such as team/secrets."),
    field("Description", description),
    maxField,
    status,
    create,
  );
  form.onsubmit = (event) => {
    event.preventDefault();
    void attempt(create, "Enabling…", status, async () => {
      const at = path.value.trim().replace(/^\/+|\/+$/g, "");
      if (!at) throw new Error("Enter a path.");
      const kv = type.value === "kv2" || type.value === "kv1";
      const engine = kv ? "kv" : type.value === "other" ? other.value.trim() : type.value;
      if (!engine) throw new Error("Enter the engine type.");
      await call("POST", joinPath("sys/mounts", at), {
        body: { type: engine, description: description.value.trim(), ...(kv ? { options: { version: type.value === "kv2" ? "2" : "1" } } : {}) },
      }).catch((error: unknown) => {
        if (/permission denied/i.test(message(error))) throw new Error("Your token isn't allowed to enable engines (it needs update on sys/mounts).");
        throw error;
      });
      const max = maxVersions.value.trim();
      if (type.value === "kv2" && max) {
        await call("POST", joinPath(at, "config"), { body: { max_versions: Number(max) } }).catch(() => {});
      }
      const mount: Mount = { path: `${at}/`, version: type.value === "kv2" ? 2 : 1, description: description.value.trim(), type: engine };
      stack.pop();
      push(isBrowsable(mount) ? { kind: "folder", mount, path: "" } : { kind: "engine", mount });
    });
  };
  show(header("Enable engine", session!.address.replace(/^https?:\/\//, ""), back), h("main", {}, form));
}

// ---------------------------------------------------------------- policies

async function renderPolicies() {
  show(header("Policies", undefined, back), h("main", {}, loading()));
  const keys = parseKeys(await call("GET", "sys/policies/acl", { query: { list: "true" } }));
  const list = h("ul", { className: "list" });
  for (const name of keys) list.append(row("📜", name, name === "root" ? "Can do everything; can't be changed" : "", () => push({ kind: "policy", name })));
  show(
    header("Policies", undefined, back),
    h(
      "main",
      {},
      keys.length > 0 ? filterable(list) : h("p", { className: "muted center" }, "No policies."),
      h("button", { className: "secondary wide", onclick: () => push({ kind: "policy" }) }, "New policy"),
    ),
  );
}

const POLICY_TEMPLATE = `path "secret/data/example/*" {
  capabilities = ["create", "read", "update", "delete", "list"]
}
`;

async function renderPolicy(name?: string) {
  const creating = name === undefined;
  const title = creating ? "New policy" : name;
  show(header(title, "ACL policy", back), h("main", {}, loading()));
  const text = creating ? POLICY_TEMPLATE : String(((await call("GET", joinPath("sys/policies/acl", name))).data as { policy?: string })?.policy ?? "");

  const nameInput = textInput({ placeholder: "team-read" });
  const editor = h("textarea", { className: "policy", value: text, spellcheck: false, autocapitalize: "off", rows: 14 });
  editor.setAttribute("autocorrect", "off");
  const readOnly = name === "root";
  editor.readOnly = readOnly;
  const status = h("div");
  const save = h("button", { type: "submit", className: "primary" }, creating ? "Create" : "Save");
  const form = h(
    "form",
    { className: "stack", noValidate: true },
    creating ? h("label", { className: "card" }, h("span", {}, "Name"), nameInput) : null,
    editor,
    status,
    readOnly ? null : save,
  );
  form.onsubmit = (event) => {
    event.preventDefault();
    void attempt(save, "Saving…", status, async () => {
      const target = creating ? nameInput.value.trim().toLowerCase() : name;
      if (!target) throw new Error("Enter a name for the policy.");
      if (creating) {
        const exists = await call("GET", joinPath("sys/policies/acl", target)).then(
          () => true,
          (error: unknown) => {
            if (error instanceof BaoError && error.status === 404) return false;
            throw error;
          },
        );
        if (exists) throw new Error(`There already is a policy named ${target}.`);
      }
      await call("PUT", joinPath("sys/policies/acl", target), { body: { policy: editor.value } });
      // A new policy opens as itself; a saved edit goes back to the list.
      stack.pop();
      if (creating) stack.push({ kind: "policy", name: target });
      void render();
    });
  };

  const remove =
    creating || name === "root" || name === "default"
      ? null
      : confirmButton(`Delete ${name}`, `Tap again to delete ${name}`, "destructive-soft wide", async () => {
          try {
            await call("DELETE", joinPath("sys/policies/acl", name));
            back();
          } catch (error) {
            status.replaceChildren(errorBox(message(error)));
          }
        });

  show(
    header(title, "ACL policy", back),
    h(
      "main",
      {},
      readOnly ? h("p", { className: "muted" }, "The root policy can do everything and can't be changed.") : null,
      name === "default" ? h("p", { className: "muted" }, "Every token gets the default policy. It can be edited but not deleted.") : null,
      form,
      remove,
    ),
  );
}

// ---------------------------------------------------------------- tools

function renderTools() {

  // Unwrap: read what someone shared with a wrapping token. The token itself is the credential.
  const unwrapToken = textInput({ placeholder: "Wrapping token" });
  const unwrapResult = h("div", { className: "stack" });
  const unwrap = h("button", { type: "submit", className: "primary" }, "Unwrap");
  const lookup = h("button", { type: "button", className: "secondary" }, "Look up without using it");
  const unwrapFormStatus = h("div");
  const unwrapForm = h(
    "form",
    { className: "card", noValidate: true },
    h("div", { className: "token-name" }, "Unwrap"),
    h("p", { className: "muted plain" }, "Reads the data behind a wrapping token. A token works once; Look up shows where it came from without using it."),
    unwrapToken,
    unwrap,
    lookup,
    unwrapFormStatus,
    unwrapResult,
  );
  unwrapForm.onsubmit = (event) => {
    event.preventDefault();
    void attempt(unwrap, "Unwrapping…", unwrapFormStatus, async () => {
      const token = unwrapToken.value.trim();
      if (!token) throw new Error("Paste a wrapping token.");
      const reply = await send("POST", session!.address, "sys/wrapping/unwrap", { token, namespace: session!.namespace });
      const data = (reply.data ?? (reply.auth as { client_token?: string } | undefined)) as Record<string, unknown> | undefined;
      unwrapResult.replaceChildren(...Object.entries(data ?? {}).map(([key, value]) => secretOutput(key, formatValue(value))));
      if (!data || Object.keys(data).length === 0) unwrapResult.replaceChildren(h("p", { className: "muted plain" }, "The token held no data."));
    });
  };
  lookup.onclick = () =>
    void attempt(lookup, "Looking up…", unwrapFormStatus, async () => {
      const token = unwrapToken.value.trim();
      if (!token) throw new Error("Paste a wrapping token.");
      const info = (await call("POST", "sys/wrapping/lookup", { body: { token } })).data as
        | { creation_path?: string; creation_time?: string; creation_ttl?: number }
        | undefined;
      unwrapResult.replaceChildren(
        h(
          "p",
          { className: "muted plain" },
          `Created by ${info?.creation_path || "unknown"} at ${info?.creation_time ? new Date(info.creation_time).toLocaleString() : "unknown"}, valid for ${formatTtl(info?.creation_ttl ?? 0)}.`,
        ),
      );
    });

  // Wrap: share any key/value data without storing it in a KV engine.
  const wrapKey = textInput({ placeholder: "key", value: "value" });
  const wrapValue = h("textarea", { placeholder: "What to share", rows: 3, spellcheck: false, autocapitalize: "off" });
  const wrapTtl = h(
    "select",
    {},
    h("option", { value: "15m", textContent: "15 minutes" }),
    h("option", { value: "1h", textContent: "1 hour", selected: true }),
    h("option", { value: "24h", textContent: "1 day" }),
    h("option", { value: "168h", textContent: "7 days" }),
  );
  const wrapResult = h("div", { className: "stack" });
  const wrap = h("button", { type: "submit", className: "primary" }, "Wrap");
  const wrapFormStatus = h("div");
  const wrapForm = h(
    "form",
    { className: "card", noValidate: true },
    h("div", { className: "token-name" }, "Wrap"),
    h("p", { className: "muted plain" }, "Turns a value into a single-use token you can send to someone."),
    field("Key", wrapKey),
    field("Value", wrapValue),
    field("Expires after", wrapTtl),
    wrap,
    wrapFormStatus,
    wrapResult,
  );
  wrapForm.onsubmit = (event) => {
    event.preventDefault();
    void attempt(wrap, "Wrapping…", wrapFormStatus, async () => {
      if (!wrapKey.value.trim()) throw new Error("Enter a key.");
      const reply = await call("POST", "sys/wrapping/wrap", { body: { [wrapKey.value.trim()]: wrapValue.value }, wrapTtl: wrapTtl.value });
      const info = reply.wrap_info as { token?: string; expiration?: string } | undefined;
      if (!info?.token) throw new Error("The server did not return a wrapping token.");
      wrapResult.replaceChildren(secretOutput("Wrapping token", info.token, info.expiration ? `Works once, until ${new Date(info.expiration).toLocaleString()}.` : undefined));
    });
  };

  // Random bytes from the server's entropy source, and a local password generator.
  const bytes = textInput({ inputMode: "numeric", value: "32" });
  const format = h("select", {}, h("option", { value: "base64", textContent: "Base64" }), h("option", { value: "hex", textContent: "Hex" }));
  const randomResult = h("div", { className: "stack" });
  const random = h("button", { type: "submit", className: "primary" }, "Generate random bytes");
  const password = h("button", { type: "button", className: "secondary" }, "Generate a password");
  const randomFormStatus = h("div");
  const randomForm = h(
    "form",
    { className: "card", noValidate: true },
    h("div", { className: "token-name" }, "Random"),
    h("div", { className: "row-fields" }, bytes, format),
    random,
    password,
    randomFormStatus,
    randomResult,
  );
  randomForm.onsubmit = (event) => {
    event.preventDefault();
    void attempt(random, "Generating…", randomFormStatus, async () => {
      const count = Number(bytes.value.trim());
      if (!Number.isInteger(count) || count < 1 || count > 1024) throw new Error("Choose between 1 and 1024 bytes.");
      const reply = await call("POST", joinPath("sys/tools/random", String(count)), { body: { format: format.value } });
      randomResult.replaceChildren(secretOutput("Random bytes", String((reply.data as { random_bytes?: string })?.random_bytes ?? "")));
    });
  };
  password.onclick = () => randomResult.replaceChildren(secretOutput("Password", generatePassword(), "Made on this device, 32 characters."));

  // Hash: SHA-2 digests through the server.
  const hashInput = h("textarea", { placeholder: "Text to hash", rows: 2, spellcheck: false, autocapitalize: "off" });
  const algorithm = h(
    "select",
    {},
    ...["sha2-256", "sha2-384", "sha2-512", "sha3-256"].map((value) => h("option", { value, textContent: value.toUpperCase() })),
  );
  const hashFormat = h("select", {}, h("option", { value: "hex", textContent: "Hex" }), h("option", { value: "base64", textContent: "Base64" }));
  const hashResult = h("div", { className: "stack" });
  const hash = h("button", { type: "submit", className: "primary" }, "Hash");
  const hashFormStatus = h("div");
  const hashForm = h(
    "form",
    { className: "card", noValidate: true },
    h("div", { className: "token-name" }, "Hash"),
    hashInput,
    h("div", { className: "row-fields" }, algorithm, hashFormat),
    hash,
    hashFormStatus,
    hashResult,
  );
  hashForm.onsubmit = (event) => {
    event.preventDefault();
    void attempt(hash, "Hashing…", hashFormStatus, async () => {
      const input = btoa(String.fromCharCode(...new TextEncoder().encode(hashInput.value)));
      const reply = await call("POST", joinPath("sys/tools/hash", algorithm.value), { body: { input, format: hashFormat.value } });
      hashResult.replaceChildren(secretOutput("Digest", String((reply.data as { sum?: string })?.sum ?? "")));
    });
  };

  show(header("Tools", undefined, back), h("main", { className: "stack" }, unwrapForm, wrapForm, randomForm, hashForm));
}

// ---------------------------------------------------------------- token and account

async function renderAccount() {
  show(header("Token & account", undefined, back), h("main", {}, loading()));
  const [lookup, mounts] = await Promise.all([
    call("GET", "auth/token/lookup-self"),
    call("GET", "sys/internal/ui/mounts").catch(() => ({}) as Record<string, unknown>),
  ]);
  const info = (lookup.data ?? {}) as {
    display_name?: string;
    accessor?: string;
    policies?: string[];
    ttl?: number;
    renewable?: boolean;
    type?: string;
    path?: string;
    entity_id?: string;
    issue_time?: string;
    expire_time?: string | null;
    num_uses?: number;
    meta?: Record<string, string> | null;
  };
  const auth = ((mounts as { data?: { auth?: Record<string, { type?: string }> } }).data?.auth ?? {}) as Record<string, { type?: string }>;
  const login = loginFromTokenPath(info.path ?? "");
  const userpass = login && auth[`${login.mount}/`]?.type === "userpass" ? login : null;
  const status = h("div");

  const details = h(
    "section",
    { className: "card token" },
    h("div", { className: "token-name" }, info.display_name || "token"),
    ...[
      ["Policies", (info.policies ?? []).join(", ") || "none"],
      ["Expires", typeof info.ttl === "number" ? `${formatTtl(info.ttl)}${info.expire_time ? ` (${new Date(info.expire_time).toLocaleString()})` : ""}` : "unknown"],
      ["Renewable", info.renewable ? "yes" : "no"],
      ["Type", info.type ?? "service"],
      ["Created by", info.path ?? ""],
      ["Issued", info.issue_time ? new Date(info.issue_time).toLocaleString() : ""],
      ["Uses left", info.num_uses ? String(info.num_uses) : ""],
      ["Accessor", info.accessor ?? ""],
      ["Entity", info.entity_id ?? ""],
    ]
      .filter(([, value]) => value !== "")
      .map(([label, value]) => h("div", { className: "muted" }, `${label}: ${value}`)),
  );

  const renew = h("button", { type: "button", className: "secondary wide" }, "Renew token");
  renew.disabled = !info.renewable;
  renew.onclick = () =>
    void attempt(renew, "Renewing…", status, async () => {
      await call("POST", "auth/token/renew-self", { body: { increment: "8760h" } });
      void render();
    });

  const copyAccessor = info.accessor
    ? h(
        "button",
        {
          type: "button",
          className: "secondary wide",
          onclick: () => void copyText(info.accessor!),
        },
        "Copy accessor",
      )
    : null;

  // Child tokens: what `bao token create` does, limited to this token's own policies.
  const policies = h("div", { className: "chips" });
  for (const policy of info.policies ?? []) {
    if (policy === "root") continue;
    const box = h("input", { type: "checkbox", value: policy, checked: policy !== "default" });
    policies.append(h("label", { className: "chip" }, box, h("span", {}, policy)));
  }
  const ttl = textInput({ placeholder: "such as 24h; empty uses the default" });
  const displayName = textInput({ placeholder: "Optional" });
  const uses = textInput({ inputMode: "numeric", placeholder: "Unlimited" });
  const created = h("div", { className: "stack" });
  const createStatus = h("div");
  const create = h("button", { type: "submit", className: "primary" }, "Create token");
  const createForm = h(
    "form",
    { className: "card", noValidate: true },
    h("div", { className: "token-name" }, "Create a token"),
    h("p", { className: "muted plain" }, "A child token of yours, such as for a script. It ends when yours is revoked."),
    policies.children.length > 0 ? h("div", { className: "field-title" }, "Policies") : null,
    policies.children.length > 0 ? policies : null,
    field("Name", displayName),
    field("Expires after", ttl),
    field("Number of uses", uses),
    create,
    createStatus,
    created,
  );
  createForm.onsubmit = (event) => {
    event.preventDefault();
    void attempt(create, "Creating…", createStatus, async () => {
      const chosen = [...policies.querySelectorAll<HTMLInputElement>("input:checked")].map((box) => box.value);
      const count = uses.value.trim() ? Number(uses.value.trim()) : 0;
      if (!Number.isInteger(count) || count < 0) throw new Error("Number of uses must be a whole number.");
      // Without policies a child would get all of this token's, so none chosen means only default.
      const body: Record<string, unknown> = { num_uses: count, policies: chosen.length > 0 ? chosen : ["default"] };
      if (ttl.value.trim()) body.ttl = ttl.value.trim();
      if (displayName.value.trim()) body.display_name = displayName.value.trim();
      const reply = await call("POST", "auth/token/create", { body });
      const token = (reply.auth as { client_token?: string; lease_duration?: number } | undefined) ?? {};
      if (!token.client_token) throw new Error("The server did not return a token.");
      created.replaceChildren(secretOutput("New token", token.client_token, `Shown only now. Valid for ${formatTtl(token.lease_duration ?? 0)}.`));
    });
  };

  // Changing the own password, for a userpass login. The policy must allow it.
  let passwordForm: HTMLFormElement | null = null;
  if (userpass) {
    const password = h("input", { type: "password", autocomplete: "new-password", name: "new-password" });
    const again = h("input", { type: "password", autocomplete: "new-password", name: "new-password-again" });
    const change = h("button", { type: "submit", className: "primary" }, "Change password");
    const passwordStatus = h("div");
    passwordForm = h(
      "form",
      { className: "card", noValidate: true },
      h("div", { className: "token-name" }, "Change password"),
      h("p", { className: "muted plain" }, `For ${userpass.username} on auth/${userpass.mount}.`),
      field("New password", password),
      field("Repeat it", again),
      passwordStatus,
      change,
    );
    passwordForm.onsubmit = (event) => {
      event.preventDefault();
      void attempt(change, "Changing…", passwordStatus, async () => {
        if (password.value.length < 8) throw new Error("Use at least 8 characters.");
        if (password.value !== again.value) throw new Error("The passwords don't match.");
        await call("POST", joinPath("auth", userpass.mount, "users", userpass.username, "password"), { body: { password: password.value } }).catch(
          (error: unknown) => {
            if (/permission denied/i.test(message(error))) {
              throw new Error(`Your policies don't allow changing your password (update on auth/${userpass.mount}/users/${userpass.username}/password).`);
            }
            throw error;
          },
        );
        password.value = again.value = "";
        passwordStatus.replaceChildren(h("p", { className: "muted" }, "Password changed."));
      });
    };
  }

  show(
    header("Token & account", undefined, back),
    h(
      "main",
      { className: "stack" },
      details,
      renew,
      copyAccessor,
      status,
      passwordForm,
      createForm,
      h("button", { type: "button", className: "destructive-soft wide", onclick: () => void signOut() }, "Sign out"),
    ),
  );
}

async function copyText(text: string) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const area = h("textarea", { value: text });
    document.body.append(area);
    area.select();
    document.execCommand("copy");
    area.remove();
  }
}

// ---------------------------------------------------------------- lock

/**
 * Covers the app while it is in the background (so the app switcher doesn't show secrets)
 * and while a Face ID session is locked. The screen underneath stays, so an edit isn't lost.
 */
const cover = h("div", { className: "cover", hidden: true });
document.body.append(cover);
let hiddenAt = 0;

function showCover(locked: boolean, error = "") {
  const brand = h("div", { className: "brand" }, h("img", { src: "/icon.svg", alt: "", width: 72, height: 72 }), h("h1", {}, "OpenBao"));
  cover.replaceChildren(
    h(
      "main",
      { className: "login" },
      brand,
      locked
        ? h(
            "div",
            { className: "stack" },
            h("p", { className: "muted center" }, "Your session is locked."),
            error ? errorBox(error) : null,
            h("button", { className: "primary", onclick: () => void unlock() }, `Unlock with ${biometry ?? "Face ID"}`),
            h("button", { className: "secondary", onclick: () => void signOut() }, "Sign out"),
          )
        : null,
    ),
  );
  cover.hidden = false;
}

/** Reads the session from the Keychain, which asks for Face ID when the session needs it. */
async function unlock() {
  let loaded: Session | null;
  try {
    loaded = await loadSession();
  } catch (error) {
    return showCover(true, message(error) === "canceled" ? "" : message(error));
  }
  cover.hidden = true;
  if (!loaded) {
    // The Keychain item is gone, such as after the passcode was removed.
    const ended = session !== null;
    session = null;
    stack = [];
    return renderLogin(ended ? "Your session ended. Sign in again." : "");
  }
  const resumed = session?.token === loaded.token && stack.length > 0;
  session = loaded;
  await extend(loaded);
  if (!resumed) {
    stack = [{ kind: "mounts" }];
    takeLink();
    void render();
  } else if (takeLink()) {
    void render();
  }
}

document.addEventListener("visibilitychange", () => {
  if (!session?.faceId) return;
  if (document.hidden) {
    // A locked cover stays locked.
    if (!cover.hidden) return;
    hiddenAt = Date.now();
    showCover(false);
  } else if (!cover.hidden && cover.querySelector("button") === null) {
    // Back within the minute: no Face ID needed.
    if (Date.now() - hiddenAt < LOCK_AFTER_MS) {
      cover.hidden = true;
      if (takeLink()) void render();
    } else void unlock();
  }
});

// ---------------------------------------------------------------- start

if (native) {
  // Rust keeps the links iOS opened the app with until the web view takes them, so one that
  // started the app isn't lost before this listener exists.
  const take = async () => {
    for (const url of await invoke<string[]>("take_links")) openLink(url);
  };
  await listen("links", () => void take());
  await take();
} else {
  // In a browser (bun run dev), ?link=openbao://… stands in for tapping a link.
  pendingLink = new URLSearchParams(location.search).get("link");
}
showCover(false);
void unlock();

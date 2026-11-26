import { invoke } from "@tauri-apps/api/core";
import {
  apiUrl,
  BaoError,
  formatTtl,
  type Field,
  formatValue,
  fromFields,
  isMissingMount,
  joinPath,
  kvDeletePath,
  kvPath,
  kvUndeletePath,
  type KvVersion,
  type Mount,
  normalizeAddress,
  parseKeys,
  parseMounts,
  parseReply,
  type Reply,
  readSecret,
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
  | { kind: "secret"; mount: Mount; path: string }
  /** Edits the secret at path, or creates a new one in the folder at path when secret is missing. */
  | { kind: "edit"; mount: Mount; path: string; secret?: Secret }
  | { kind: "delete"; mount: Mount; path: string; secret: Secret };

const native = "__TAURI_INTERNALS__" in window;
const app = document.querySelector<HTMLDivElement>("#app")!;

let session: Session | null = null;
let stack: Screen[] = [];
/** "Face ID", "Touch ID" or "Optic ID" when the device can lock the session with it. */
const biometry = native ? await invoke<string | null>("biometry").catch(() => null) : null;
/** After this long in the background, a Face ID session asks for Face ID again. */
const LOCK_AFTER_MS = 60_000;

// ---------------------------------------------------------------- requests

async function send(
  method: string,
  address: string,
  path: string,
  options: { token?: string; namespace?: string; body?: unknown; list?: boolean } = {},
): Promise<Record<string, unknown>> {
  const url = apiUrl(address, path, options.list);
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
      });
    } else {
      const headers: Record<string, string> = { "X-Vault-Request": "true" };
      if (options.token) headers["X-Vault-Token"] = options.token;
      if (options.namespace) headers["X-Vault-Namespace"] = options.namespace;
      const response = await fetch(url, { method, headers, body });
      reply = { status: response.status, body: await response.text() };
    }
  } catch (error) {
    throw new BaoError(`Could not reach ${address}: ${String(error)}`, 0);
  }
  return parseReply(reply);
}

function call(method: string, path: string, options: { body?: unknown; list?: boolean } = {}) {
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
      const signedIn: Session = { address: base, namespace: ns, token, issued: method !== "token", faceId: biometry !== null && faceId.checked };
      await send("GET", base, "auth/token/lookup-self", { token, namespace: ns });
      await extend(signedIn);
      localStorage.setItem("address", base);
      localStorage.setItem("namespace", ns);
      localStorage.setItem("login", JSON.stringify({ method, username: form.username, mountPath: form.mountPath } satisfies LoginDetails));
      if (biometry) localStorage.setItem("faceId", String(faceId.checked));
      await saveSession(signedIn);
      stack = [{ kind: "mounts" }];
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
    else if (screen.kind === "secret") await renderSecret(screen.mount, screen.path);
    else if (screen.kind === "edit") renderEditor(screen.mount, screen.path, screen.secret);
    else renderDelete(screen.mount, screen.path, screen.secret);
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
      list.append(
        row("🗄", mount.path, mount.description || `KV version ${mount.version}`, () =>
          push({ kind: "folder", mount, path: "" }),
        ),
      );
    }
  }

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
      h("h2", {}, "Key/value mounts"),
      mountsResult.ok
        ? mountsResult.mounts.length > 0
          ? list
          : h("p", { className: "muted" }, "This token can't see any KV mounts.")
        : errorBox(`Could not list mounts: ${mountsResult.error}`),
      manual,
    ),
  );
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
    keys = parseKeys(await call("GET", kvPath(mount, path, "list"), { list: true }));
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
      keys.length > 0 ? list : h("p", { className: "muted center" }, "No secrets here."),
      h("button", { className: "secondary wide", onclick: () => push({ kind: "edit", mount, path }) }, "New secret"),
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

async function renderSecret(mount: Mount, path: string) {
  const title = path.split("/").at(-1)!;
  const subtitle = joinPath(mount.path, path);
  show(header(title, subtitle, back), h("main", {}, loading()));

  const secret = await readSecret(call("GET", kvPath(mount, path, "read")), mount.version);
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
        { className: "value-row" },
        h("div", { className: "value-head" }, h("span", { className: "title" }, key), h("span", { className: "actions" }, toggle, copy)),
        output,
      ),
    );
  }

  const restoreStatus = h("div");
  let restore: HTMLButtonElement | null = null;
  if (mount.version === 2 && secret.deleted && secret.version !== undefined) {
    const version = secret.version;
    const button = h("button", { className: "primary wide" }, `Restore version ${version}`);
    button.onclick = async () => {
      button.disabled = true;
      restoreStatus.replaceChildren();
      try {
        await call("POST", kvUndeletePath(mount, path), { body: { versions: [version] } });
        void render();
      } catch (error) {
        restoreStatus.replaceChildren(errorBox(message(error)));
        button.disabled = false;
      }
    };
    restore = button;
  }

  const meta = [
    secret.version !== undefined ? `Version ${secret.version}` : null,
    secret.createdTime ? `Updated ${new Date(secret.createdTime).toLocaleString()}` : null,
  ].filter(Boolean);

  show(
    header(title, subtitle, back),
    h(
      "main",
      {},
      meta.length > 0 ? h("p", { className: "muted" }, meta.join(" · ")) : null,
      secret.deleted
        ? h("p", { className: "muted center" }, "The latest version of this secret is deleted.")
        : entries.length > 0
          ? list
          : h("p", { className: "muted center" }, "This secret has no keys."),
      restore,
      h(
        "button",
        { className: "secondary wide", onclick: () => push({ kind: "edit", mount, path, secret }) },
        secret.deleted ? "Write a new version" : "Edit",
      ),
      h("button", { className: "destructive-soft wide", onclick: () => push({ kind: "delete", mount, path, secret }) }, "Delete…"),
      restoreStatus,
    ),
  );
}

/** Asks before deleting, and says plainly what can and can't be undone. */
function renderDelete(mount: Mount, path: string, secret: Secret) {
  const name = path.split("/").at(-1)!;
  const full = joinPath(mount.path, path);
  const status = h("div");

  const run = async (button: HTMLButtonElement, label: string, scope: "latest" | "all") => {
    button.disabled = true;
    button.textContent = "Deleting…";
    status.replaceChildren();
    try {
      await call("DELETE", kvDeletePath(mount, path, scope));
      // Back to the secret for a recoverable delete, so Restore is right there; to the folder otherwise.
      stack.pop();
      if (scope === "all") stack.pop();
      void render();
    } catch (error) {
      status.replaceChildren(errorBox(message(error)));
      button.disabled = false;
      button.textContent = label;
    }
  };

  const sections: Node[] = [];
  if (mount.version === 2 && !secret.deleted) {
    const label = secret.version !== undefined ? `Delete version ${secret.version}` : "Delete the latest version";
    const soft = h("button", { type: "button", className: "destructive" }, label);
    soft.onclick = () => void run(soft, label, "latest");
    sections.push(
      h(
        "section",
        { className: "card" },
        h("div", { className: "token-name" }, "Delete the latest version"),
        h(
          "p",
          { className: "muted plain" },
          "Hides the newest version so apps can't read it. Older versions and the history stay, and you can restore it from this secret's screen.",
        ),
        soft,
      ),
    );
  }

  const permanent = mount.version === 1 ? "Delete permanently" : "Delete all versions permanently";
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
        mount.version === 1
          ? "KV v1 keeps no history: the secret is gone for good and can't be restored."
          : "Destroys every version and the secret's history. This can't be undone.",
      ),
      h("label", {}, h("span", {}, `Type “${name}” to confirm`), confirm),
      hard,
    ),
  );

  show(
    header(`Delete ${name}`, full, back),
    h("main", { className: "stack" }, h("p", { className: "muted" }, `You're about to delete ${full}.`), ...sections, status),
  );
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
    const item = h(
      "li",
      { className: "field-row" },
      h("div", { className: "value-head" }, key, remove),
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
    if (Date.now() - hiddenAt < LOCK_AFTER_MS) cover.hidden = true;
    else void unlock();
  }
});

// ---------------------------------------------------------------- start

showCover(false);
void unlock();

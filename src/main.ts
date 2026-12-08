import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import {
  apiUrl,
  BaoError,
  formatDuration,
  formatTtl,
  formatWhen,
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
import { icon, type IconName } from "./icons";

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

type Tool = "unwrap" | "wrap" | "random" | "hash";

type Screen =
  | { kind: "mounts" }
  | { kind: "folder"; mount: Mount; path: string }
  /** A secret, or one of its KV v2 versions when version is set; key is highlighted. */
  | { kind: "secret"; mount: Mount; path: string; version?: number; key?: string }
  | { kind: "versions"; mount: Mount; path: string }
  | { kind: "metadata"; mount: Mount; path: string }
  | { kind: "engine"; mount: Mount }
  | { kind: "disable-engine"; mount: Mount }
  | { kind: "new-engine"; path?: string }
  | { kind: "policies" }
  /** A policy to read and edit, or a new one when name is missing. */
  | { kind: "policy"; name?: string }
  | { kind: "tools" }
  | { kind: "tool"; tool: Tool }
  | { kind: "account" }
  | { kind: "new-token" }
  | { kind: "password"; mount: string; username: string }
  /** Edits the secret at path, or creates a new one in the folder at path when secret is missing. */
  | { kind: "edit"; mount: Mount; path: string; secret?: Secret }
  /**
   * Asks before deleting the secret, or only the KV v2 version when version is set. link is
   * set when an openbao:// delete link opened it; the screen then says so and shows its note.
   */
  | { kind: "delete"; mount: Mount; path: string; secret: Secret; version?: number; link?: { note?: string } }
  /** An openbao:// link (docs/deep-links.md): opens a folder or secret, asks for values to save, or asks to delete. */
  | { kind: "link"; url: string };

type Tab = "secrets" | "policies" | "tools" | "account";

const TABS: [Tab, string, IconName][] = [
  ["secrets", "Secrets", "secrets"],
  ["policies", "Policies", "policy"],
  ["tools", "Tools", "tools"],
  ["account", "Account", "account"],
];

const native = "__TAURI_INTERNALS__" in window;
const app = document.querySelector<HTMLDivElement>("#app")!;

let session: Session | null = null;
/** The open tab's navigation stack. Each tab keeps its own; the others wait in stacks. */
let stack: Screen[] = [];
let tab: Tab = "secrets";
let stacks: Partial<Record<Tab, Screen[]>> = {};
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

type Child = Node | string | null | undefined | false;

function h<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  props: Partial<HTMLElementTagNameMap[K]> & { dataset?: Record<string, string> } = {},
  ...children: Child[]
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

/** Server errors arrive as fragments such as "invalid username or password"; show them as sentences. */
function sentence(text: string): string {
  const trimmed = text.trim();
  if (trimmed === "") return trimmed;
  const capital = trimmed[0]!.toUpperCase() + trimmed.slice(1);
  return /[.!?)]$/.test(capital) ? capital : `${capital}.`;
}

function capitalize(text: string): string {
  return text ? text[0]!.toUpperCase() + text.slice(1) : text;
}

function hostOf(address: string): string {
  return address.replace(/^https?:\/\//, "");
}

function lastSegment(path: string): string {
  return path.replace(/\/$/, "").split("/").at(-1)!;
}

/** A tinted box with an icon: warn (amber) for states to notice, danger (red) for errors, info. */
function banner(kind: "warn" | "danger" | "info", title: string, detail?: Child, ...extra: Child[]) {
  return h(
    "div",
    { className: `banner ${kind}`, ...(kind === "danger" ? { role: "alert" } : {}) },
    icon(kind === "info" ? "info" : "warning"),
    h("div", { className: "text" }, title ? h("strong", {}, title) : null, detail ? h("span", {}, detail) : null, ...extra),
  );
}

function errorBox(text: string) {
  return banner("danger", "", sentence(text));
}

function loading() {
  return h("p", { className: "loading" }, "Loading…");
}

function navButton(label: string, onclick: () => void, bold = false) {
  return h("button", { type: "button", className: bold ? "nav-button bold" : "nav-button", onclick }, label);
}

/** A round button in the navigation bar, such as + or …. filled marks the screen's main action. */
function navIcon(name: IconName, label: string, onclick: () => void, filled = false) {
  return h(
    "button",
    { type: "button", className: filled ? "nav-icon filled" : "nav-icon", ariaLabel: label, onclick },
    h("span", {}, icon(name, 20)),
  );
}

/** What a screen is called in the Back button of the screen above it. */
function screenTitle(screen: Screen): string {
  switch (screen.kind) {
    case "mounts":
      return "Secrets";
    case "folder":
      return screen.path ? lastSegment(screen.path) : screen.mount.path.replace(/\/$/, "");
    case "secret":
      return lastSegment(screen.path);
    case "versions":
      return "History";
    case "metadata":
      return "Settings";
    case "engine":
      return screen.mount.path.replace(/\/$/, "");
    case "disable-engine":
      return "Disable";
    case "new-engine":
      return "Enable engine";
    case "policies":
      return "Policies";
    case "policy":
      return screen.name ?? "New policy";
    case "tools":
      return "Tools";
    case "tool":
      return capitalize(screen.tool);
    case "account":
      return "Account";
    case "new-token":
      return "New token";
    case "password":
      return "Password";
    case "edit":
      return "Edit";
    case "delete":
      return "Delete";
    case "link":
      return "Link";
  }
}

interface PageOptions {
  title: string;
  /** A line under the large title. */
  sub?: Child | Child[];
  crumbs?: Child;
  badges?: Child[];
  /** Buttons at the right of the navigation bar: the screen's main action. */
  actions?: Child[];
  /** A modal page: Cancel instead of Back, the title in the bar, no tab bar. */
  modal?: { onCancel: () => void; label?: string; sub?: string };
  /** Pinned to the bottom of the screen, above the home indicator. */
  dock?: Node;
}

/** Shows a screen: the navigation bar, a large title, the content, and the tab bar. */
function showPage(options: PageOptions, ...content: Child[]) {
  const left = h("div", { className: "bar-left" });
  if (options.modal) {
    left.append(navButton(options.modal.label ?? "Cancel", options.modal.onCancel));
  } else if (stack.length > 1) {
    const parent = screenTitle(stack.at(-2)!);
    left.append(
      h(
        "button",
        { type: "button", className: "nav-button back", ariaLabel: `Back to ${parent}`, onclick: back },
        icon("back"),
        h("span", { className: "label" }, parent),
      ),
    );
  }
  const bar = h(
    "header",
    { className: options.modal ? "bar modal" : "bar" },
    h(
      "div",
      { className: "bar-row" },
      left,
      h("div", { className: "bar-title" }, options.title, options.modal?.sub ? h("span", { className: "bar-sub" }, options.modal.sub) : null),
      h("div", { className: "bar-right" }, ...(options.actions ?? [])),
    ),
  );
  const sub = options.sub === undefined ? [] : Array.isArray(options.sub) ? options.sub : [options.sub];
  const titleBlock = options.modal
    ? null
    : h(
        "div",
        { className: "title-block" },
        h("h1", { className: "large-title" }, options.title),
        options.crumbs ?? null,
        sub.some(Boolean) ? h("div", { className: "title-sub" }, ...sub) : null,
        options.badges?.some(Boolean) ? h("div", { className: "badges" }, ...options.badges) : null,
      );
  show({ tabs: !options.modal, dock: options.dock }, bar, h("main", {}, titleBlock, ...content));
}

function show(layout: { tabs?: boolean; dock?: Node }, ...nodes: Node[]) {
  for (const overlay of document.querySelectorAll(".overlay")) overlay.remove();
  const tabs = layout.tabs && session ? tabBar() : null;
  document.body.classList.toggle("has-tabs", tabs !== null);
  document.body.classList.toggle("has-dock", layout.dock !== undefined);
  app.replaceChildren(...nodes, ...(tabs ? [tabs] : []), ...(layout.dock ? [h("div", { className: "dock" }, layout.dock)] : []));
  window.scrollTo(0, 0);
  updateBar();
}

/** The bar shows the title and a hairline once the large title has scrolled away. */
function updateBar() {
  document.querySelector(".bar:not(.modal)")?.classList.toggle("scrolled", window.scrollY > 40);
}
window.addEventListener("scroll", updateBar, { passive: true });

function tabBar() {
  const nav = h("nav", { className: "tabs", role: "tablist" });
  for (const [id, label, name] of TABS) {
    nav.append(
      h("button", { type: "button", role: "tab", ariaSelected: String(id === tab), onclick: () => switchTab(id) }, icon(name, 24), h("span", {}, label)),
    );
  }
  return nav;
}

function badge(text: string, kind: "" | "accent" | "warn" | "danger" = "", small = false) {
  return h("span", { className: ["badge", kind, small ? "small" : ""].filter(Boolean).join(" ") }, text);
}

interface RowOptions {
  icon?: IconName;
  /** A coloured square behind the icon, as for engines. */
  tile?: "accent" | "grey";
  leading?: Node;
  detail?: Child;
  trailing?: Child;
  chevron?: boolean;
  danger?: boolean;
  accent?: boolean;
  disabled?: boolean;
  strike?: boolean;
  onclick?: () => void;
}

/** A row of a grouped list; tappable when it has onclick. */
function row(title: Child, options: RowOptions = {}): HTMLLIElement {
  const lead =
    options.leading ??
    (options.icon
      ? h(
          "span",
          { className: options.tile ? `row-icon tile${options.tile === "grey" ? " grey" : ""}` : "row-icon" },
          icon(options.icon, options.tile ? 20 : 22),
        )
      : null);
  const chevron = options.chevron ?? (options.onclick !== undefined && !options.danger);
  const parts: Child[] = [
    lead,
    h(
      "span",
      { className: "text" },
      h("span", { className: options.strike ? "title strike" : "title" }, title),
      options.detail ? h("span", { className: "detail" }, options.detail) : null,
    ),
    options.trailing ? h("span", { className: "trailing" }, options.trailing) : null,
    chevron ? h("span", { className: "chevron" }, icon("chevron", 18)) : null,
  ];
  const className = ["row", options.danger ? "danger" : "", options.accent ? "accent" : ""].filter(Boolean).join(" ");
  return h(
    "li",
    {},
    options.onclick
      ? h("button", { type: "button", className, onclick: options.onclick, disabled: options.disabled ?? false }, ...parts)
      : h("div", { className }, ...parts),
  );
}

function list(items: Child[], icons = true) {
  return h("ul", { className: icons ? "list with-icons" : "list" }, ...items);
}

/** A grouped list with an optional heading above and a footnote below. */
function group(heading: string | null, content: Node, footnote?: Child) {
  return h("div", { className: "group" }, heading ? h("h2", {}, heading) : null, content, footnote ? h("p", { className: "footnote" }, footnote) : null);
}

/** A form row: a label and its control side by side, or stacked for long values. */
function fieldRow(label: string, control: HTMLElement, stacked = false) {
  return h("li", {}, h("label", { className: stacked ? "field stacked" : "field" }, h("span", { className: "label" }, label), control));
}

function switchRow(title: string, detail: string, input: HTMLInputElement, name?: IconName) {
  input.setAttribute("switch", "");
  return h(
    "li",
    {},
    h(
      "label",
      { className: "row switch-row" },
      name ? h("span", { className: "row-icon" }, icon(name)) : null,
      h("span", { className: "text" }, h("span", { className: "title" }, title), detail ? h("span", { className: "detail" }, detail) : null),
      input,
    ),
  );
}

/** A search field that hides the rows of the given groups that don't match, and empty groups. */
function filterBox(groups: HTMLElement[]) {
  const items = groups.flatMap((item) => [...item.querySelectorAll("li")]);
  const search = h("input", {
    type: "search",
    placeholder: `Filter ${items.length} item${items.length === 1 ? "" : "s"}`,
    autocapitalize: "off",
    spellcheck: false,
    ariaLabel: "Filter",
  });
  search.setAttribute("autocorrect", "off");
  search.oninput = () => {
    const query = search.value.trim().toLowerCase();
    for (const item of items) item.hidden = query !== "" && !item.textContent!.toLowerCase().includes(query);
    for (const item of groups) item.hidden = query !== "" && ![...item.querySelectorAll("li")].some((li) => !li.hidden);
  };
  return h("label", { className: "search" }, icon("search", 18), search);
}

/** Runs an action, showing its error in status. With a busy label, the button says it meanwhile. */
async function attempt(button: HTMLButtonElement, busy: string | null, status: HTMLElement, action: () => Promise<void>) {
  const label = button.textContent;
  button.disabled = true;
  if (busy !== null) button.textContent = busy;
  status.replaceChildren();
  try {
    await action();
  } catch (error) {
    status.replaceChildren(errorBox(message(error)));
    status.scrollIntoView({ block: "nearest" });
  } finally {
    button.disabled = false;
    if (busy !== null) button.textContent = label;
  }
}

function textInput(props: Partial<Omit<HTMLInputElement, "dataset">> = {}) {
  const input = h("input", { autocomplete: "off", autocapitalize: "off", spellcheck: false, ...props });
  input.setAttribute("autocorrect", "off");
  return input;
}

function textArea(props: Partial<Omit<HTMLTextAreaElement, "dataset">> = {}) {
  const area = h("textarea", { rows: 1, spellcheck: false, autocapitalize: "off", ...props });
  area.setAttribute("autocorrect", "off");
  const grow = () => {
    area.style.height = "auto";
    area.style.height = `${area.scrollHeight}px`;
  };
  area.addEventListener("input", grow);
  requestAnimationFrame(grow);
  return { area, grow };
}

function select(options: [string, string][], selected?: string) {
  return h("select", {}, ...options.map(([value, label]) => h("option", { value, textContent: label, selected: value === selected })));
}

const TTL_OPTIONS: [string, string][] = [
  ["15m", "15 minutes"],
  ["1h", "1 hour"],
  ["24h", "1 day"],
  ["168h", "7 days"],
];

/** A round 44 pt button with an icon, such as reveal or copy next to a value. */
function circle(name: IconName, label: string, onclick: () => void) {
  return h("button", { type: "button", className: "circle", ariaLabel: label, onclick }, h("span", {}, icon(name, 20)));
}

async function copyValue(text: string, what: string) {
  await copyText(text);
  toast(`Copied ${what}`);
}

/** A value the server returned once, such as a new token, with Copy (and Share, for tokens to send). */
function secretOutput(label: string, value: string, note?: string, shareable = false) {
  return h(
    "div",
    { className: "output" },
    h(
      "div",
      { className: "head" },
      h("span", { className: "title" }, label),
      shareable && typeof navigator.share === "function"
        ? circle("share", `Share ${label.toLowerCase()}`, () => void navigator.share({ text: value }).catch(() => {}))
        : null,
      circle("copy", `Copy ${label.toLowerCase()}`, () => void copyValue(value, label.toLowerCase())),
    ),
    h("code", { className: "value" }, value),
    note ? h("span", { className: "hint" }, note) : null,
  );
}

let toastTimer = 0;

/** A short note at the bottom, such as "Copied password", with an optional action such as Undo. */
function toast(text: string, action?: { label: string; run: () => void }) {
  document.querySelector(".toast")?.remove();
  const element: HTMLDivElement = h(
    "div",
    { className: "toast", role: "status" },
    icon("check", 18),
    h("span", {}, text),
    action
      ? h("button", {
          type: "button",
          textContent: action.label,
          onclick: () => {
            element.remove();
            action.run();
          },
        })
      : null,
  );
  document.body.append(element);
  clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => element.remove(), action ? 5000 : 1800);
}

/**
 * An action sheet that asks before something happens. Resolves to the chosen index, or null
 * for Cancel. In-page, because WKWebView doesn't reliably show window.confirm.
 */
function ask(title: string, text: string, choices: { label: string; danger?: boolean }[], cancel = "Cancel"): Promise<number | null> {
  return new Promise((resolve) => {
    const overlay = h("div", { className: "overlay" });
    const close = (value: number | null) => {
      overlay.remove();
      resolve(value);
    };
    overlay.onclick = (event) => {
      if (event.target === overlay) close(null);
    };
    overlay.append(
      h(
        "div",
        { className: "sheet actions-sheet", role: "dialog", ariaLabel: title },
        h(
          "div",
          { className: "choices" },
          h("div", { className: "prompt" }, h("strong", {}, title), text),
          ...choices.map((choice, index) =>
            h("button", { type: "button", className: choice.danger ? "danger" : "", onclick: () => close(index) }, choice.label),
          ),
        ),
        h("button", { type: "button", className: "cancel", onclick: () => close(null) }, cancel),
      ),
    );
    document.body.append(overlay);
  });
}

/** A sheet over the current screen; returns a function that closes it. */
function openSheet(title: string, ...content: Child[]) {
  const overlay = h("div", { className: "overlay" });
  const close = () => overlay.remove();
  overlay.onclick = (event) => {
    if (event.target === overlay) close();
  };
  overlay.append(
    h(
      "div",
      { className: "sheet", role: "dialog", ariaLabel: title },
      h("div", { className: "sheet-head" }, h("h1", {}, title), navIcon("close", "Close", close)),
      ...content,
    ),
  );
  document.body.append(overlay);
  return close;
}

function brand(title: string, text?: string, centered = false) {
  return h(
    "div",
    { className: "brand" },
    h("img", { src: "/icon.svg", alt: "", width: centered ? 72 : 56, height: centered ? 72 : 56 }),
    h("h1", {}, title),
    text ? h("p", {}, text) : null,
  );
}

// ---------------------------------------------------------------- sign in

function renderLogin(error = "", given?: Partial<Session> & LoginDetails) {
  const previous: Partial<Session> & LoginDetails = given ?? JSON.parse(localStorage.getItem("login") ?? "{}");
  let method: LoginMethod = previous.method ?? "token";
  const address = h("input", {
    type: "url",
    name: "address",
    placeholder: "bao.example.com:8200",
    value: previous?.address ?? localStorage.getItem("address") ?? "",
    autocapitalize: "off",
    spellcheck: false,
    required: true,
  });
  address.setAttribute("autocorrect", "off");
  const namespace = textInput({ name: "namespace", placeholder: "Optional", value: previous?.namespace ?? localStorage.getItem("namespace") ?? "" });
  const mountPath = textInput({ name: "mount", value: previous?.mountPath ?? "" });
  const username = h("input", {
    name: "username",
    autocomplete: "username",
    autocapitalize: "off",
    spellcheck: false,
    value: previous?.username ?? "",
    placeholder: "Required",
  });
  const secret = h("input", { type: "password", name: "secret", autocomplete: "current-password", placeholder: "Required" });
  const secretRow = fieldRow("Token", secret);
  const usernameRow = fieldRow("Username", username);
  const mountRow = fieldRow("Auth mount", mountPath);

  // Namespace and auth mount stay out of the way unless they are in use.
  const advancedOpen = namespace.value !== "" || (method !== "token" && mountPath.value !== "" && mountPath.value !== method);
  const namespaceRow = fieldRow("Namespace", namespace);
  const advancedDetail = h("span", {}, "Namespace, auth mount");
  const advanced = list(
    [
      row("Advanced", {
        trailing: advancedDetail,
        chevron: false,
        onclick: () => {
          const open = namespaceRow.hidden;
          namespaceRow.hidden = !open;
          mountRow.hidden = !open || method === "token";
          advancedDetail.textContent = open ? "Hide" : "Namespace, auth mount";
        },
      }),
      namespaceRow,
      mountRow,
    ],
    false,
  );
  namespaceRow.hidden = !advancedOpen;
  if (advancedOpen) advancedDetail.textContent = "Hide";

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
    usernameRow.hidden = method === "token";
    mountRow.hidden = method === "token" || namespaceRow.hidden;
    secretRow.querySelector(".label")!.textContent = method === "token" ? "Token" : "Password";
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
  const submit = h("button", { type: "submit", className: "primary" }, "Sign in");
  const form = h(
    "form",
    { noValidate: true },
    group("Server", list([fieldRow("Address", address)], false)),
    h("h2", {}, "Sign in with"),
    tabs,
    // The username comes right before the password: iOS AutoFill fills the text field there.
    h("div", { className: "group" }, list([usernameRow, secretRow], false)),
    h("div", { className: "group" }, advanced),
    biometry ? h("div", { className: "group" }, list([switchRow(`Stay signed in with ${biometry}`, "", faceId, "faceId")])) : null,
    submit,
    biometry ? h("p", { className: "footnote center" }, `The session lasts as long as the server allows; ${biometry} opens it.`) : null,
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
      resetTabs();
      takeLink();
      void render();
    } catch (error) {
      renderLogin(message(error), form);
    }
  };

  show(
    {},
    h(
      "main",
      { className: "login" },
      brand("Sign in to OpenBao", "Connect to your OpenBao or Vault server."),
      error ? errorBox(error) : null,
      h("div", { className: "banner info link-hint", hidden: !pendingLink }, icon("link"), h("div", { className: "text" }, h("span", {}, "Sign in to open the link you tapped."))),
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
  const totp = methods.some((method) => method.type === "totp");
  const kind = totp ? "authenticator app" : "second factor";

  return new Promise((resolve) => {
    const code = h("input", {
      name: "code",
      id: "one-time-code",
      inputMode: "numeric",
      autocomplete: "one-time-code",
      pattern: "[0-9]*",
      // No maxLength: a pasted "123 456" would be cut before the spaces are removed.
      ariaLabel: `Code from your ${kind}`,
    });
    code.setAttribute("autocorrect", "off");
    code.spellcheck = false;
    // A TOTP code gets six cells behind one real field, so AutoFill, paste and the edit menu still work.
    const cells = Array.from({ length: 6 }, () => h("span", { className: "cell", ariaHidden: "true" }));
    const drawCells = () => {
      const length = code.value.length;
      cells.forEach((cell, index) => cell.classList.toggle("active", document.activeElement === code && index === Math.min(length, 5)));
    };
    const status = h("div");
    const submit = h("button", { type: "submit", className: "primary" }, "Verify");
    const cancel = h("button", { type: "button", className: "text-button", onclick: () => resolve(null) }, "Cancel");
    const form = h(
      "form",
      { noValidate: true },
      status,
      totp
        ? h("label", { className: "code" }, ...cells, code)
        : h("div", { className: "group" }, list([fieldRow("Code", code)], false)),
      submit,
      cancel,
    );
    code.oninput = () => {
      if (totp) {
        // Pasted or autofilled codes can carry spaces, dashes or a line break; keep the digits.
        const digits = code.value.replace(/\D/g, "").slice(0, 6);
        if (code.value !== digits) code.value = digits;
      }
      drawCells();
      if (totp && code.value.length === 6 && !submit.disabled) form.requestSubmit();
    };
    code.onfocus = code.onblur = drawCells;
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
        drawCells();
        code.focus();
      }
    };
    show({}, h("main", { className: "login" }, brand("Two-step sign-in", `Enter the code from your ${kind} for ${hostOf(address)}.`), form));
    code.focus();
    drawCells();
  });
}

async function signOut(given?: Partial<Session> & LoginDetails) {
  const current = session;
  await saveSession(null);
  stack = [];
  stacks = {};
  tab = "secrets";
  cover.hidden = true;
  renderLogin("", given);
  if (current?.issued) {
    // A pasted token stays valid; one the app got from a password login is revoked.
    send("POST", current.address, "auth/token/revoke-self", { token: current.token, namespace: current.namespace }).catch(
      () => {},
    );
  }
}

/** Asks before signing out, since a password login's token is revoked and getting back in takes the password. */
async function confirmSignOut(given?: Partial<Session> & LoginDetails, text?: string) {
  const choice = await ask(
    "Sign out?",
    text ??
      (session?.issued
        ? "The app revokes the token from your sign-in. Getting back in takes your password (and code)."
        : "The app forgets the token. The token itself stays valid."),
    [{ label: "Sign out", danger: true }],
  );
  if (choice === 0) await signOut(given);
}

// ---------------------------------------------------------------- navigation

function rootScreen(id: Tab): Screen {
  return id === "secrets" ? { kind: "mounts" } : id === "policies" ? { kind: "policies" } : id === "tools" ? { kind: "tools" } : { kind: "account" };
}

function resetTabs() {
  stacks = {};
  tab = "secrets";
  stack = [{ kind: "mounts" }];
}

/** Opens a tab with the screens it had; tapping the open tab goes back to its first screen. */
function switchTab(id: Tab) {
  if (id === tab) {
    if (stack.length <= 1) return;
    stack = stack.slice(0, 1);
  } else {
    stacks[tab] = stack;
    tab = id;
    stack = stacks[id] ?? [rootScreen(id)];
  }
  void render();
}

function push(screen: Screen) {
  stack.push(screen);
  void render();
}

function back() {
  if (stack.length > 1) stack.pop();
  void render();
}

/** A link names another server: it can only work after signing in there. */
class OtherServerError extends Error {
  constructor(
    text: string,
    readonly server: string,
  ) {
    super(text);
  }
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
    else if (screen.kind === "disable-engine") renderDisableEngine(screen.mount);
    else if (screen.kind === "new-engine") renderNewEngine(screen.path);
    else if (screen.kind === "policies") await renderPolicies();
    else if (screen.kind === "policy") await renderPolicy(screen.name);
    else if (screen.kind === "tools") renderTools();
    else if (screen.kind === "tool") renderTool(screen.tool);
    else if (screen.kind === "account") await renderAccount();
    else if (screen.kind === "new-token") await renderNewToken();
    else if (screen.kind === "password") renderPassword(screen.mount, screen.username);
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
        stacks = {};
        stack = [];
        return renderLogin("Your session ended. Sign in again.");
      }
    }
    if (screen.kind === "link") {
      // A refused link can't succeed by trying again; it only closes, or switches server.
      const other = error instanceof OtherServerError ? error : null;
      const url = screen.url;
      showPage(
        {
          title: "Request from a link",
          modal: { onCancel: back, label: "Close" },
          dock: h(
            "div",
            { className: "buttons" },
            other
              ? h(
                  "button",
                  {
                    type: "button",
                    className: "primary",
                    onclick: () => {
                      pendingLink = url;
                      void confirmSignOut({ address: normalizeAddress(other.server) }, `Sign out of ${hostOf(session!.address)} to sign in to ${other.server}. The link opens after that.`);
                    },
                  },
                  "Sign out and switch server",
                )
              : null,
            h("button", { type: "button", className: other ? "text-button" : "tinted", onclick: back }, "Close"),
          ),
        },
        banner("danger", "The link can't be used", sentence(message(error))),
        h("p", { className: "footnote" }, "Nothing was changed."),
      );
      return;
    }
    showPage(
      { title: screenTitle(screen) },
      errorBox(message(error)),
      h("button", { type: "button", className: "tinted", onclick: () => void render() }, "Try again"),
    );
  }
}

// ---------------------------------------------------------------- secrets tab

/** "KV v2", "Cubbyhole", "PKI", "Transit": what kind of engine, as a short badge. */
function engineBadge(mount: Mount): string {
  if (mount.type === "cubbyhole") return "Cubbyhole";
  if (mount.type === undefined || mount.type === "kv" || mount.type === "generic") return `KV v${mount.version}`;
  return mount.type.length <= 4 ? mount.type.toUpperCase() : capitalize(mount.type);
}

/** "KV version 2", "Cubbyhole", or the engine type. */
function engineName(mount: Mount): string {
  if (mount.type === "cubbyhole") return "Cubbyhole (private to this token)";
  if (mount.type === undefined || mount.type === "kv" || mount.type === "generic") return `KV version ${mount.version}`;
  return mount.type;
}

async function renderMounts() {
  const host = hostOf(session!.address);
  const add = navIcon("plus", "Enable a secret engine", () => push({ kind: "new-engine" }), true);
  showPage({ title: "Secrets", sub: host, actions: [add] }, loading());

  const [lookup, mountsResult] = await Promise.all([
    call("GET", "auth/token/lookup-self"),
    call("GET", "sys/internal/ui/mounts").then(
      (json) => ({ ok: true as const, mounts: parseMounts(json) }),
      (error: unknown) => ({ ok: false as const, error: message(error) }),
    ),
  ]);
  const info = (lookup.data ?? {}) as { ttl?: number };

  const engines = list(
    mountsResult.ok
      ? mountsResult.mounts.map((mount) => {
          const browsable = isBrowsable(mount);
          return row(mount.path, {
            icon: browsable ? "key" : "settings",
            tile: browsable ? "accent" : "grey",
            detail: mount.description || engineName(mount),
            trailing: badge(engineBadge(mount), "", true),
            onclick: () => push(browsable ? { kind: "folder", mount, path: "" } : { kind: "engine", mount }),
          });
        })
      : [],
  );

  // One field filters the engines and, with Return, opens any path, such as a mount the token can't list.
  const search = h("input", { type: "search", placeholder: "Search or go to path", autocapitalize: "off", spellcheck: false, ariaLabel: "Search or go to path", enterKeyHint: "go" });
  search.setAttribute("autocorrect", "off");
  search.oninput = () => {
    const query = search.value.trim().toLowerCase();
    for (const item of engines.children) (item as HTMLElement).hidden = query !== "" && !item.textContent!.toLowerCase().includes(query);
  };
  const form = h("form", { className: "search", noValidate: true }, icon("search", 18), search);
  form.onsubmit = (event) => {
    event.preventDefault();
    search.blur();
    void openPath(search.value.trim().replace(/^\/+/, ""), mountsResult.ok ? mountsResult.mounts : []);
  };

  const sub: Child[] = [h("span", { className: "status-dot" }), h("span", {}, host)];
  if (typeof info.ttl === "number" && info.ttl > 0) sub.push(h("span", {}, `· Session ends in ${formatTtl(info.ttl)}`));
  showPage(
    { title: "Secrets", sub, actions: [add] },
    form,
    mountsResult.ok
      ? mountsResult.mounts.length > 0
        ? group("Engines", engines)
        : h("div", { className: "empty" }, icon("engine"), h("strong", {}, "No engines"), "This token can't see any secret engines. Type a path above to open one.")
      : h("div", {}, errorBox(`Could not list mounts: ${mountsResult.error}`), h("p", { className: "footnote" }, "Type a mount's path above, such as secret/, to open it.")),
  );
}

/** Opens a typed path: the folder or secret it names, in the mount the server says it is in. */
async function openPath(path: string, mounts: Mount[]) {
  if (!path) return;
  let mount = mountFor(mounts.filter(isBrowsable), path);
  if (!mount) {
    try {
      const data = (await call("GET", joinPath("sys/internal/ui/mounts", path))).data as
        | { path?: string; type?: string; description?: string; options?: { version?: string } | null }
        | undefined;
      if (data?.path) mount = { path: data.path, type: data.type, version: data.options?.version === "2" ? 2 : 1, description: data.description ?? "" };
    } catch {
      // The server doesn't say; ask below.
    }
  }
  if (!mount) {
    // Nothing the token can see: treat the first segment as a KV mount, and ask its version.
    const name = path.split("/")[0]!;
    const choice = await ask(`Open ${name}/`, "The server doesn't say what is mounted there. Which kind of key/value mount is it?", [{ label: "KV version 2" }, { label: "KV version 1" }]);
    if (choice === null) return;
    mount = { path: `${name}/`, version: (choice === 0 ? 2 : 1) as KvVersion, description: "" };
  }
  if (!isBrowsable(mount)) return push({ kind: "engine", mount });
  const rest = path.length > mount.path.length ? path.slice(mount.path.length) : "";
  push(rest === "" || rest.endsWith("/") ? { kind: "folder", mount, path: rest } : { kind: "secret", mount, path: rest });
}

/** Goes to a folder of the path under the title: back to it when it is in the stack, else opens it. */
function goToFolder(mount: Mount, folder: string) {
  for (let index = stack.length - 1; index >= 0; index--) {
    const screen = stack[index]!;
    if (screen.kind === "folder" && screen.mount.path === mount.path && screen.path === folder) {
      stack.length = index + 1;
      return void render();
    }
  }
  push({ kind: "folder", mount, path: folder });
}

/** The path under a title, such as secret › apps › billing; folders above are tappable. */
function crumbs(mount: Mount, path: string) {
  const segments = path.replace(/\/$/, "").split("/").filter(Boolean);
  const parts: [string, string][] = [[mount.path.replace(/\/$/, ""), ""]];
  segments.forEach((segment, index) => parts.push([segment, segments.slice(0, index + 1).join("/") + "/"]));
  const nav = h("nav", { className: "crumbs", ariaLabel: "Path" });
  parts.forEach(([label, folder], index) => {
    if (index > 0) nav.append(h("span", { className: "sep", ariaHidden: "true" }, "/"));
    nav.append(index === parts.length - 1 ? h("span", { title: label }, label) : h("button", { type: "button", onclick: () => goToFolder(mount, folder) }, label));
  });
  return nav;
}

async function renderFolder(mount: Mount, path: string) {
  const title = path ? lastSegment(path) : mount.path.replace(/\/$/, "");
  const add = navIcon("plus", "New secret", () => push({ kind: "edit", mount, path }), true);
  const more = path === "" ? navIcon("more", "More", () => void folderMenu(mount)) : null;
  const options = { title, crumbs: crumbs(mount, path), actions: [more, add] };
  showPage(options, loading());

  let keys: string[];
  try {
    keys = parseKeys(await call("GET", kvPath(mount, path, "list"), { query: { list: "true" } }));
  } catch (error) {
    if (isMissingMount(error)) return renderMissingMount(mount, title);
    // Without access to a path, OpenBao answers 403 whether or not the mount exists.
    if (error instanceof BaoError && error.status === 403 && path === "") {
      throw new BaoError(`You don't have access to ${mount.path}, or nothing is mounted there.`, 403);
    }
    if (error instanceof BaoError && error.status === 404) keys = [];
    else throw error;
  }

  const open = (key: string) => () => push({ kind: key.endsWith("/") ? "folder" : "secret", mount, path: joinPath(path, key) });
  const folders = keys.filter((key) => key.endsWith("/")).map((key) => row(key.replace(/\/$/, ""), { icon: "folder", onclick: open(key) }));
  const secrets = keys.filter((key) => !key.endsWith("/")).map((key) => row(key, { icon: "key", onclick: open(key) }));
  const groups = [folders.length > 0 ? group("Folders", list(folders)) : null, secrets.length > 0 ? group("Secrets", list(secrets)) : null].filter(
    (item) => item !== null,
  );
  showPage(
    options,
    ...(keys.length > 0
      ? [filterBox(groups), ...groups]
      : [
          h(
            "div",
            { className: "empty" },
            icon("folder"),
            h("strong", {}, "No secrets here"),
            path === "" ? "This engine is empty." : "This folder is empty.",
            h("button", { type: "button", className: "tinted", onclick: () => push({ kind: "edit", mount, path }) }, icon("plus", 20), "New secret"),
          ),
        ]),
  );
}

async function folderMenu(mount: Mount) {
  const choice = await ask(mount.path, engineName(mount), [{ label: "Engine settings" }]);
  if (choice === 0) push({ kind: "engine", mount });
}

/** The server has nothing mounted at mount.path: say so, and offer to create a KV mount there. */
function renderMissingMount(mount: Mount, title: string) {
  const name = mount.path.replace(/\/$/, "");
  const status = h("div");
  const label = `Create KV v${mount.version} mount ${mount.path}`;
  const create = h("button", { type: "button", className: "primary" }, label);
  create.onclick = async () => {
    const choice = await ask(
      `Create ${mount.path}?`,
      `A new KV version ${mount.version} secret engine at ${mount.path} on ${hostOf(session!.address)}.`,
      [{ label: "Create it" }],
    );
    if (choice !== 0) return;
    void attempt(create, "Creating…", status, async () => {
      await call("POST", joinPath("sys/mounts", name), { body: { type: "kv", options: { version: String(mount.version) } } }).catch((error: unknown) => {
        if (/permission denied/i.test(message(error))) throw new Error("Your token isn't allowed to create mounts (it needs update on sys/mounts).");
        throw error;
      });
      void render();
    });
  };
  showPage(
    { title, crumbs: crumbs(mount, "") },
    banner(
      "warn",
      `${mount.path} doesn't exist`,
      `This server has no secret engine mounted at ${mount.path}, so there's nothing to list and no place to save secrets yet. Check the path for typos, or create a new key/value mount here.`,
    ),
    status,
    create,
  );
}

/** A secret's value with reveal and copy; tapping the row copies too. Values start masked. */
function valueRow(key: string, text: string, focused: boolean) {
  const output = h("code", { className: "value masked" }, "••••••••");
  let visible = false;
  const reveal = circle("eye", `Show ${key}`, () => {
    visible = !visible;
    output.textContent = visible ? text : "••••••••";
    output.classList.toggle("masked", !visible);
    reveal.ariaLabel = `${visible ? "Hide" : "Show"} ${key}`;
    reveal.querySelector("span")!.replaceChildren(icon(visible ? "eyeOff" : "eye", 20));
  });
  return h(
    "li",
    { className: focused ? "value-row focused" : "value-row" },
    h("button", { type: "button", className: "text", ariaLabel: `Copy ${key}`, onclick: () => void copyValue(text, key) }, h("span", { className: "key" }, key), output),
    reveal,
    circle("copy", `Copy ${key}`, () => void copyValue(text, key)),
  );
}

async function renderSecret(mount: Mount, path: string, version?: number, focus?: string) {
  const name = lastSegment(path);
  const title = version !== undefined ? `${name} · v${version}` : name;
  const folder = path.includes("/") ? path.slice(0, path.lastIndexOf("/") + 1) : "";
  const pathCrumbs = () => {
    const nav = crumbs(mount, folder);
    nav.append(h("span", { className: "sep", ariaHidden: "true" }, "/"), h("span", {}, name));
    // The secret's own name is the last segment; the folder's last segment is now tappable.
    const previous = nav.children[nav.children.length - 3] as HTMLElement | undefined;
    if (previous && previous.tagName === "SPAN" && !previous.classList.contains("sep")) {
      const label = previous.textContent!;
      previous.replaceWith(h("button", { type: "button", onclick: () => goToFolder(mount, folder) }, label));
    }
    return nav;
  };
  showPage({ title, crumbs: pathCrumbs() }, loading());

  const [secret, metadata] = await Promise.all([
    readSecret(call("GET", kvPath(mount, path, "read"), version !== undefined ? { query: { version } } : {}), mount.version),
    mount.version === 2 ? call("GET", kvPath(mount, path, "list")).then(parseMetadata, () => null) : Promise.resolve(null),
  ]);
  const entries = Object.entries(secret.values ?? {});
  const v = secret.version;
  const status = h("div");

  const values = h("ul", { className: "list" }, ...entries.map(([key, value]) => valueRow(key, formatValue(value), key === focus)));

  const restore = (label: string) => {
    const button = h("button", { type: "button", className: "tinted banner-action" }, icon("restore", 20), label);
    button.onclick = () =>
      void attempt(button, "Restoring…", status, async () => {
        await call("POST", kvUndeletePath(mount, path), { body: { versions: [v] } });
        void render();
      });
    return button;
  };

  const top: Child[] = [];
  if (secret.destroyed) {
    top.push(banner("warn", `Version ${v} is destroyed`, "Its data is gone for good."));
  } else if (secret.deleted && mount.version === 2 && v !== undefined) {
    top.push(
      banner(
        "warn",
        version === undefined ? `The latest version (${v}) is deleted` : `Version ${v} is deleted`,
        "Apps can't read it. You can restore it.",
        restore(`Restore version ${v}`),
      ),
    );
  }

  const actions: HTMLLIElement[] = [];
  const share = () => openShare(secret.values ?? {});
  let edit: HTMLButtonElement | null = null;
  if (version === undefined) {
    if (!secret.deleted) edit = navButton("Edit", () => push({ kind: "edit", mount, path, secret }));
    else actions.push(row("Write a new version", { icon: "plus", onclick: () => push({ kind: "edit", mount, path, secret }) }));
    if (mount.version === 2) {
      const count = metadata?.versions.length;
      actions.push(row("Version history", { icon: "history", trailing: count ? `${count} version${count === 1 ? "" : "s"}` : null, onclick: () => push({ kind: "versions", mount, path }) }));
    }
    if (!secret.deleted) actions.push(row("Share with a wrapping token", { icon: "share", onclick: share }));
    if (mount.version === 2) actions.push(row("Secret settings", { icon: "settings", onclick: () => push({ kind: "metadata", mount, path }) }));
  } else if (!secret.deleted && v !== undefined) {
    // An older KV v2 version: write it again as a new current version, or share it.
    const next = (metadata?.currentVersion ?? 0) + 1;
    const again = row(metadata ? `Restore as version ${next}` : "Restore as the current version", {
      icon: "restore",
      detail: "Writes this version's values as a new version.",
      chevron: false,
      onclick: () => {
        const button = again.querySelector("button")!;
        void attempt(button, null, status, async () => {
          const fresh = parseMetadata(await call("GET", kvPath(mount, path, "list")));
          await call("POST", kvPath(mount, path, "write"), { body: writeBody(mount, secret.values ?? {}, fresh.currentVersion) });
          // Back to the secret, which now shows the new current version.
          stack.splice(-2, 2);
          void render();
          toast(`Restored as version ${fresh.currentVersion + 1}`);
        });
      },
    });
    actions.push(again, row("Share with a wrapping token", { icon: "share", onclick: share }));
  }

  const danger: HTMLLIElement[] = [];
  if (version === undefined) {
    danger.push(row("Delete secret…", { icon: "trash", danger: true, onclick: () => push({ kind: "delete", mount, path, secret }) }));
  } else if (v !== undefined && !secret.destroyed) {
    danger.push(
      row(secret.deleted ? `Destroy version ${v}…` : `Delete version ${v}…`, {
        icon: "trash",
        danger: true,
        onclick: () => push({ kind: "delete", mount, path, secret, version: v }),
      }),
    );
  }

  const badges = [
    v !== undefined ? badge(version === undefined ? `Version ${v}` : `Version ${v} of ${metadata?.currentVersion ?? "?"}`) : null,
    secret.createdTime ? badge(`Updated ${formatWhen(secret.createdTime)}`) : null,
    secret.destroyed ? badge("Destroyed", "danger") : secret.deleted ? badge("Deleted", "warn") : null,
  ];

  showPage(
    { title, crumbs: pathCrumbs(), badges, actions: [edit] },
    status,
    ...top,
    secret.destroyed || secret.deleted
      ? null
      : entries.length > 0
        ? group(null, values)
        : h("p", { className: "footnote group" }, "This secret has no keys."),
    actions.length > 0 ? group(null, list(actions)) : null,
    danger.length > 0 ? group(null, list(danger)) : null,
  );
  if (focus !== undefined) {
    if (secret.values && !Object.hasOwn(secret.values, focus)) status.replaceChildren(errorBox(`This secret has no key “${focus}”.`));
    values.querySelector(".focused")?.scrollIntoView({ block: "center" });
  }
}

/**
 * Shares data through response wrapping: the server keeps a copy behind a single-use
 * token that expires, which can be sent to someone who unwraps it once (Tools › Unwrap).
 */
function openShare(values: Record<string, unknown>) {
  const ttl = select(TTL_OPTIONS, "1h");
  const status = h("div");
  const result = h("div");
  const create = h("button", { type: "button", className: "primary" }, "Create wrapping token");
  create.onclick = () =>
    void attempt(create, "Wrapping…", status, async () => {
      const reply = await call("POST", "sys/wrapping/wrap", { body: values, wrapTtl: ttl.value });
      const info = reply.wrap_info as { token?: string; expiration?: string } | undefined;
      if (!info?.token) throw new Error("The server did not return a wrapping token.");
      result.replaceChildren(
        secretOutput("Wrapping token", info.token, info.expiration ? `Works once, until ${new Date(info.expiration).toLocaleString([], { dateStyle: "medium", timeStyle: "short" })}.` : "Works once.", true),
      );
      create.hidden = true;
    });
  openSheet(
    "Share with a wrapping token",
    h(
      "p",
      {},
      "Creates a single-use token for a copy of these values. Whoever unwraps it first (Tools › Unwrap, or bao unwrap) gets them; after that, or when it expires, it's useless.",
    ),
    group(null, list([fieldRow("Expires after", ttl)], false)),
    status,
    result,
    create,
  );
}

async function renderVersions(mount: Mount, path: string) {
  const name = lastSegment(path);
  showPage({ title: "History", sub: joinPath(mount.path, path) }, loading());
  const metadata = parseMetadata(await call("GET", kvPath(mount, path, "list")));
  const rows = metadata.versions.map((info) => {
    const current = info.version === metadata.currentVersion;
    const kind = info.destroyed ? "destroyed" : info.deleted ? "deleted" : current ? "current" : "";
    return row(`Version ${info.version}`, {
      leading: h("span", { className: `dot ${kind}`, ariaHidden: "true" }, h("span")),
      detail: info.createdTime ? capitalize(formatWhen(info.createdTime)) : null,
      trailing: info.destroyed ? badge("Destroyed", "danger", true) : info.deleted ? badge("Deleted", "warn", true) : current ? badge("Current", "accent", true) : null,
      strike: info.destroyed,
      // A destroyed version has nothing to open; the current one is the secret's own screen.
      onclick: info.destroyed || current ? undefined : () => push({ kind: "secret", mount, path, version: info.version }),
    });
  });
  const count = metadata.versions.length;
  const timeline = h("ul", { className: "list with-icons timeline" }, ...rows);
  showPage(
    {
      title: "History",
      sub: `${name}: ${count} version${count === 1 ? "" : "s"}${metadata.maxVersions ? ` · keeps the newest ${metadata.maxVersions}` : ""}`,
    },
    count >= 12 ? filterBox([timeline]) : null,
    group(null, timeline, "The current version is the secret's own screen. Deleted versions can be restored; destroyed versions are gone for good."),
  );
}

/** A removable key/value row of an edit list, with the red minus of iOS. */
function minus(label: string, onclick: () => void) {
  return h("button", { type: "button", className: "remove", ariaLabel: label, onclick }, h("span"));
}

/** KV v2 settings of one secret: how many versions to keep, check-and-set, auto-delete and custom metadata. */
async function renderMetadata(mount: Mount, path: string) {
  const sub = joinPath(mount.path, path);
  showPage({ title: "Secret settings", sub }, loading());
  const [metadata, engine] = await Promise.all([
    call("GET", kvPath(mount, path, "list")).then(parseMetadata),
    call("GET", joinPath(mount.path, "config")).then(
      (json) => (json.data ?? {}) as { max_versions?: number },
      () => null,
    ),
  ]);

  const maxVersions = textInput({ inputMode: "numeric", value: String(metadata.maxVersions), placeholder: "0" });
  const deleteAfter = textInput({
    value: formatDuration(metadata.deleteVersionAfter) === "Never" ? "" : metadata.deleteVersionAfter,
    placeholder: "Never",
  });
  const cas = h("input", { type: "checkbox", checked: metadata.casRequired });
  const rows = h("ul", { className: "list" });
  const addRow = (key: string, value: string) => {
    const k = textInput({ placeholder: "key", value: key, ariaLabel: "Key" });
    const val = textInput({ placeholder: "value", value, ariaLabel: "Value" });
    const item = h("li", { className: "edit-row" }, minus("Remove", () => item.remove()), h("div", { className: "text" }, h("div", { className: "key-line" }, k), val));
    (item as HTMLLIElement & { pair: () => [string, string] }).pair = () => [k.value.trim(), val.value];
    rows.insertBefore(item, addItem);
    return k;
  };
  const addItem = row("Add metadata", { icon: "addCircle", accent: true, chevron: false, onclick: () => addRow("", "").focus() });
  rows.append(addItem);
  for (const [key, value] of Object.entries(metadata.customMetadata)) addRow(key, value);

  const status = h("div");
  const engineKeeps = engine ? (engine.max_versions || 10) : null;
  const save = navButton("Save", () => {
    void attempt(save, null, status, async () => {
      const max = Number(maxVersions.value.trim() || "0");
      if (!Number.isInteger(max) || max < 0) throw new Error("Versions to keep must be a whole number.");
      const custom: Record<string, string> = {};
      for (const item of rows.children) {
        if (item === addItem) continue;
        const [key, value] = (item as HTMLLIElement & { pair: () => [string, string] }).pair();
        if (key === "" && value === "") continue;
        if (key === "") throw new Error("Every metadata value needs a key.");
        custom[key] = value;
      }
      await call("POST", kvPath(mount, path, "list"), {
        body: { max_versions: max, cas_required: cas.checked, delete_version_after: deleteAfter.value.trim() || "0s", custom_metadata: custom },
      });
      back();
      toast("Settings saved");
    });
  }, true);
  showPage(
    { title: "Secret settings", sub, actions: [save] },
    status,
    group(
      "Versions",
      list([fieldRow("Versions to keep", maxVersions), fieldRow("Delete after", deleteAfter)], false),
      `0 versions to keep uses the engine's setting${engineKeeps ? ` (${engineKeeps})` : ""}. Delete after takes a duration such as 720h; empty never deletes.`,
    ),
    group(null, list([switchRow("Require check-and-set", "Writes must name the version they replace.", cas)], false)),
    group("Custom metadata", rows),
  );
}

/**
 * Asks before deleting, and says plainly what can and can't be undone. With version (KV v2),
 * it deletes or destroys only that version. Nothing is deleted until the person taps a button,
 * also when a link opened this screen.
 */
function renderDelete(mount: Mount, path: string, secret: Secret, version?: number, link?: { note?: string }) {
  const name = lastSegment(path);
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
        void render();
        toast(`Deleted ${name}`);
      } else {
        void render();
      }
    } catch (error) {
      status.replaceChildren(errorBox(message(error)));
      status.scrollIntoView({ block: "nearest" });
      button.disabled = false;
      button.textContent = label;
    }
  };

  const sections: Node[] = [];
  if (link) {
    // A link can only open this screen; say where it points before anything is tapped.
    sections.push(
      banner("warn", "A link asks you to delete this", "Nothing is deleted until you tap a delete button below. Cancel if you didn't expect this."),
      h(
        "div",
        { className: "card" },
        h("div", { className: "request-head" }, badge("DELETE", "danger", true), h("code", {}, full)),
        h(
          "dl",
          { className: "facts" },
          h("dt", {}, "Server"),
          h("dd", {}, hostOf(session!.address)),
          session!.namespace ? h("dt", {}, "Namespace") : null,
          session!.namespace ? h("dd", {}, session!.namespace) : null,
          version !== undefined ? h("dt", {}, "Version") : null,
          version !== undefined ? h("dd", {}, String(version)) : null,
          h("dt", {}, "Engine"),
          h("dd", {}, `KV v${mount.version} at ${mount.path}`),
        ),
      ),
    );
    if (link.note) sections.push(noteCard(link.note));
  }
  if (mount.version === 2 && !secret.deleted) {
    const label = version ?? secret.version;
    const heading = label !== undefined ? `Delete version ${label}` : "Delete the latest version";
    const soft = h("button", { type: "button", className: "destructive-tinted" }, heading);
    soft.onclick = () => void run(soft, heading, "latest");
    sections.push(
      h(
        "section",
        { className: "card soft-option" },
        h("div", { className: "card-title" }, icon("restore"), heading),
        h("div", {}, badge("Can be restored", "accent", true)),
        h(
          "p",
          {},
          version !== undefined
            ? "Hides this version so apps can't read it. The other versions and the history stay, and you can restore it from the version's screen."
            : "Hides the newest version so apps can't read it. Older versions and the history stay, and you can restore it from this secret's screen.",
        ),
        soft,
      ),
    );
  }

  const permanent = version !== undefined ? `Destroy version ${version}` : mount.version === 1 ? "Delete permanently" : "Delete all versions";
  const hard = h("button", { type: "button", className: "destructive" }, `${permanent}…`);
  // The button is the first confirmation; this sheet is the second, so a permanent delete takes two deliberate taps.
  hard.onclick = async () => {
    const choice = await ask(
      "Are you really sure?",
      version !== undefined
        ? `This destroys the data of version ${version} of ${name}. It can't be undone.`
        : mount.version === 1
          ? `This deletes ${name} for good. It can't be undone.`
          : `This deletes every version of ${name} and its history. It can't be undone.`,
      [{ label: permanent, danger: true }],
    );
    if (choice === 0) await run(hard, `${permanent}…`, "all");
  };
  sections.push(
    h(
      "section",
      { className: "card danger-option" },
      h("div", { className: "card-title" }, icon("trash"), version !== undefined ? `Destroy version ${version}` : mount.version === 1 ? "Delete for good" : "Delete everything"),
      h("div", {}, badge("Permanent", "danger", true)),
      h(
        "p",
        {},
        version !== undefined
          ? "Destroys this version's data. The other versions stay, but this one can't be restored."
          : mount.version === 1
            ? "KV v1 keeps no history: the secret is gone for good and can't be restored."
            : "Destroys every version and the secret's history. This can't be undone.",
      ),
      hard,
    ),
  );

  showPage(
    { title: version !== undefined ? `Delete ${name} · v${version}?` : `Delete ${name}?`, modal: { onCancel: back, sub: full } },
    h("p", { className: "footnote group" }, version !== undefined ? `You're about to delete version ${version} of ${full}.` : `You're about to delete ${full}.`),
    status,
    ...sections,
  );
}

function noteCard(note: string) {
  return h("section", { className: "card" }, h("div", { className: "quote" }, "Note in the link, not checked by the app"), h("div", {}, note));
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

/** Key names whose values are usually secret; only those (and empty values) offer Regenerate. */
const SECRET_KEY = /pass|secret|token|key|pwd|pin|cred|private|salt|signing/i;

/**
 * A regenerate button for a value: it replaces the value with a random password and offers
 * Undo, since the old value is otherwise gone.
 */
function regenerateButton(area: HTMLTextAreaElement, grow: () => void, length = 32) {
  return h(
    "button",
    {
      type: "button",
      className: "regenerate",
      ariaLabel: "Generate a password",
      onclick: () => {
        const before = area.value;
        area.value = generatePassword(length);
        grow();
        area.dispatchEvent(new Event("input"));
        if (before !== "") {
          toast("Generated a new password", {
            label: "Undo",
            run: () => {
              area.value = before;
              grow();
              area.dispatchEvent(new Event("input"));
            },
          });
        }
      },
    },
    icon("regenerate", 22),
  );
}

function renderEditor(mount: Mount, path: string, secret?: Secret) {
  const creating = secret === undefined;
  const folder = creating ? path : "";
  const title = creating ? "New secret" : `Edit ${lastSegment(path)}`;
  const where = joinPath(mount.path, creating ? folder : path);
  const sub = creating
    ? `In ${where.endsWith("/") ? where : `${where}/`}`
    : mount.version === 2
      ? `Saves as version ${(secret.version ?? 0) + 1}`
      : "Replaces the secret";

  const name = textInput({ name: "name", placeholder: "db-password", ariaLabel: "Name" });
  const nameError = h("p", { className: "field-error", hidden: true });
  const rows = h("ul", { className: "list" });
  type Item = HTMLLIElement & { field: () => Field };

  const addRow = (field: Field) => {
    const key = textInput({ className: "key", placeholder: "key", value: field.key, ariaLabel: "Key" });
    const { area: value, grow } = textArea({ className: "value", placeholder: field.json ? "JSON value" : "value", value: field.text, ariaLabel: "Value" });
    const regenerate = regenerateButton(value, grow);
    const sync = () => (regenerate.hidden = field.json || !(value.value === "" || SECRET_KEY.test(key.value)));
    key.addEventListener("input", sync);
    value.addEventListener("input", sync);
    sync();
    const item = h(
      "li",
      { className: "edit-row" },
      minus("Remove key", async () => {
        if (value.value !== "") {
          const choice = await ask(`Remove ${key.value || "this key"}?`, "It is removed from the secret when you save.", [{ label: "Remove", danger: true }]);
          if (choice !== 0) return;
        }
        item.remove();
      }),
      h("div", { className: "text" }, h("div", { className: "key-line" }, key, field.json ? badge("JSON", "", true) : null), value),
      regenerate,
    ) as Item;
    item.field = () => ({ key: key.value, text: value.value, json: field.json });
    rows.insertBefore(item, addItem);
    return key;
  };
  const addItem = row("Add key", { icon: "addCircle", accent: true, chevron: false, onclick: () => addRow({ key: "", text: "", json: false }).focus() });
  rows.append(addItem);
  const fields = creating ? [] : toFields(secret.values ?? {});
  for (const field of fields.length > 0 ? fields : [{ key: "", text: "", json: false }]) addRow(field);

  const snapshot = () => JSON.stringify([name.value, [...rows.children].filter((item) => item !== addItem).map((item) => (item as Item).field())]);
  const initial = snapshot();

  const status = h("div");
  const save = navButton(creating ? "Create" : "Save", () => void submit(), true);
  const submit = async () => {
    status.replaceChildren();
    nameError.hidden = true;
    const label = save.textContent;
    try {
      const target = creating ? joinPath(folder, secretName(name.value)) : path;
      const values = fromFields([...rows.children].filter((item) => item !== addItem).map((item) => (item as Item).field()));
      save.disabled = true;
      save.textContent = "Saving…";
      const taken = () => new NameTaken(`There already is a secret at ${joinPath(mount.path, target)}.`);
      if (creating && mount.version === 1) {
        // KV v1 has no check-and-set, so look first rather than overwrite an existing secret.
        const exists = await call("GET", kvPath(mount, target, "read")).then(
          () => true,
          (error: unknown) => {
            if (error instanceof BaoError && error.status === 404) return false;
            throw error;
          },
        );
        if (exists) throw taken();
      }
      await call("POST", kvPath(mount, target, "write"), {
        body: writeBody(mount, values, creating ? 0 : (secret.version ?? 0)),
      }).catch((error: unknown) => {
        if (creating && error instanceof BaoError && /check-and-set|Someone changed/i.test(error.message)) throw taken();
        throw error;
      });
      stack.pop();
      if (creating) stack.push({ kind: "secret", mount, path: target });
      void render();
      toast(creating ? `Created ${lastSegment(target)}` : "Saved");
    } catch (error) {
      if (error instanceof NameTaken || (creating && /secret name/i.test(message(error)))) {
        nameError.textContent = sentence(message(error));
        nameError.hidden = false;
        nameError.scrollIntoView({ block: "center" });
        name.focus();
      } else {
        status.replaceChildren(errorBox(message(error)));
        window.scrollTo(0, 0);
      }
      save.disabled = false;
      save.textContent = label;
    }
  };
  const cancel = async () => {
    if (snapshot() !== initial) {
      const choice = await ask("Discard changes?", creating ? "The new secret isn't saved." : "Your edits aren't saved.", [{ label: "Discard changes", danger: true }], "Keep editing");
      if (choice !== 0) return;
    }
    back();
  };

  showPage(
    { title, modal: { onCancel: () => void cancel(), sub }, actions: [save] },
    status,
    creating ? h("div", { className: "group" }, h("h2", {}, "Name"), list([h("li", {}, h("label", { className: "field" }, name))], false), nameError) : null,
    group(
      creating ? "Keys and values" : null,
      rows,
      mount.version === 2 ? "Older versions stay in the history." : "KV v1 keeps no history: saving replaces the secret.",
    ),
  );
  if (creating) name.focus();
}

class NameTaken extends Error {}

// ---------------------------------------------------------------- links

/** Takes an openbao:// link from iOS; it waits for sign-in or Face ID when needed. */
function openLink(url: string) {
  pendingLink = url;
  if (takeLink()) void render();
  // iOS can hand over the link after the sign-in screen is already showing.
  else document.querySelector<HTMLElement>(".link-hint")?.removeAttribute("hidden");
}

/** Puts a waiting link on top of the Secrets tab once the app is signed in and unlocked; the caller renders. */
function takeLink(): boolean {
  if (!pendingLink || !session || !cover.hidden) return false;
  if (tab !== "secrets") {
    stacks[tab] = stack;
    tab = "secrets";
    stack = stacks.secrets ?? [];
  }
  if (stack.length === 0) stack = [{ kind: "mounts" }];
  stack.push({ kind: "link", url: pendingLink });
  pendingLink = null;
  return true;
}

/** Finds the KV mount and the path inside it that a link points to. */
async function resolveLink(link: Link): Promise<{ mount: Mount; path: string }> {
  const s = session!;
  if (link.server && !sameServer(link.server, s.address)) {
    throw new OtherServerError(`This link is for ${link.server}, but you're signed in to ${hostOf(s.address)}.`, link.server);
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
  showPage({ title: "Request from a link", modal: { onCancel: back } }, loading());
  const link = parseLink(url);
  const { mount, path } = await resolveLink(link);
  if (link.action === "write") return renderLinkWrite(link, mount, path);
  if (link.action === "delete") return link.keys ? renderLinkDeleteKeys(link, link.keys, mount, path) : renderLinkDelete(link, mount, path);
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
 * A delete link with keys: lists exactly the keys it removes and the keys that stay, and on
 * confirmation writes the secret again without them. On KV v2 that is a new version with
 * check-and-set, so the old version still has the keys and nothing written meanwhile is lost.
 * KV v1 has no history, so it asks a second time.
 */
async function renderLinkDeleteKeys(link: Extract<Link, { action: "delete" }>, keys: string[], mount: Mount, path: string) {
  const full = joinPath(mount.path, path);
  const name = lastSegment(path);
  const title = "Request from a link";
  let secret: Secret;
  try {
    secret = await readSecret(call("GET", kvPath(mount, path, "read")), mount.version);
  } catch (error) {
    if (!isMissingMount(error) && error instanceof BaoError && error.status === 404) throw new Error(`There is nothing at ${full}. Nothing was deleted.`);
    throw error;
  }
  if (secret.deleted || !secret.values) throw new Error(`The latest version of ${full} is deleted. Restore it first; nothing was deleted.`);
  const current = secret.values;
  const missing = keys.filter((key) => !Object.hasOwn(current, key));
  if (missing.length > 0) {
    throw new Error(`${full} has no key${missing.length > 1 ? "s" : ""} ${missing.join(", ")}. Nothing was deleted.`);
  }
  const kept = Object.keys(current).filter((key) => !keys.includes(key));
  if (kept.length === 0) {
    throw new Error(`The link would delete every key of ${full}. To delete the whole secret, use a delete link without key. Nothing was deleted.`);
  }
  const host = hostOf(session!.address);
  const v = secret.version;
  const count = keys.length === 1 ? "1 key" : `${keys.length} keys`;

  const status = h("div");
  const label = `Delete ${count}`;
  const confirm = h("button", { type: "button", className: "destructive" }, mount.version === 1 ? `${label}…` : label);
  confirm.onclick = async () => {
    if (mount.version === 1) {
      const choice = await ask("Are you really sure?", `KV v1 keeps no history: ${keys.join(", ")} can't be restored.`, [{ label, danger: true }]);
      if (choice !== 0) return;
    }
    await attempt(confirm, "Deleting…", status, async () => {
      const values = Object.fromEntries(Object.entries(current).filter(([key]) => !keys.includes(key)));
      await call("POST", kvPath(mount, path, "write"), { body: writeBody(mount, values, v ?? 0) }).catch((error: unknown) => {
        if (error instanceof BaoError && /check-and-set|Someone changed/i.test(error.message)) {
          throw new Error(`${full} changed since the link opened. Go back and open the link again.`);
        }
        throw error;
      });
      stack[stack.length - 1] = { kind: "secret", mount, path };
      void render();
      toast(`Deleted ${count} from ${name}`);
    });
  };

  showPage(
    {
      title,
      modal: { onCancel: back },
      dock: h("div", { className: "buttons" }, confirm, h("p", { className: "footnote" }, `${full} on ${host}`)),
    },
    banner(
      "warn",
      keys.length === 1 ? "A link asks you to delete a key" : `A link asks you to delete ${count}`,
      `Nothing is deleted until you tap ${label}. Cancel if you didn't expect this.`,
    ),
    h(
      "section",
      { className: "card" },
      h("div", { className: "request-head" }, badge("DELETE KEYS", "danger", true), h("code", {}, full)),
      h(
        "dl",
        { className: "facts" },
        h("dt", {}, "Server"),
        h("dd", {}, host),
        session!.namespace ? h("dt", {}, "Namespace") : null,
        session!.namespace ? h("dd", {}, session!.namespace) : null,
        h("dt", {}, "Engine"),
        h("dd", {}, `KV v${mount.version} at ${mount.path}`),
        h("dt", {}, "Writes"),
        h("dd", {}, mount.version === 1 ? "replaces it (KV v1)" : `version ${(v ?? 0) + 1} (now ${v})`),
      ),
      h("div", { className: "quote" }, `Keeps ${kept.join(", ")}`),
    ),
    link.note ? noteCard(link.note) : null,
    group(
      keys.length === 1 ? "Key to delete" : "Keys to delete",
      list(keys.map((key) => row(h("span", { className: "key-name" }, key), { icon: "trash", danger: true }))),
      mount.version === 1
        ? "KV v1 keeps no history, so these values can't be restored."
        : `Version ${v} keeps these values; restore them from Version history if needed.`,
    ),
    status,
  );
}

/**
 * A write link's form: says where the values go and whether that creates a secret or
 * updates one, asks for the keys the link names, and saves only when the person taps the
 * button. An update keeps the secret's other keys, and KV v2 uses check-and-set, so a
 * version written meanwhile isn't overwritten.
 */
async function renderLinkWrite(link: Extract<Link, { action: "write" }>, mount: Mount, path: string) {
  const full = joinPath(mount.path, path);
  const name = lastSegment(path);
  const title = "Request from a link";

  let existing: Secret | null = null;
  try {
    existing = await readSecret(call("GET", kvPath(mount, path, "read")), mount.version);
  } catch (error) {
    if (isMissingMount(error) || !(error instanceof BaoError && error.status === 404)) throw error;
  }
  const current = existing?.values ?? {};
  const kept = Object.keys(current).filter((key) => !link.fields.some((field) => field.key === key));
  const host = hostOf(session!.address);
  const v = existing?.version;

  const writes = !existing
    ? "a new secret"
    : mount.version === 1
      ? "replaces it (KV v1)"
      : `version ${(v ?? 0) + 1} (now ${v}${existing.deleted ? ", deleted" : ""})`;
  const summary = h(
    "section",
    { className: "card" },
    h("div", { className: "request-head" }, badge(existing ? "UPDATE" : "CREATE", "accent", true), h("code", {}, full)),
    h(
      "dl",
      { className: "facts" },
      h("dt", {}, "Server"),
      h("dd", {}, host),
      session!.namespace ? h("dt", {}, "Namespace") : null,
      session!.namespace ? h("dd", {}, session!.namespace) : null,
      h("dt", {}, "Engine"),
      h("dd", {}, `KV v${mount.version} at ${mount.path}`),
      h("dt", {}, "Writes"),
      h("dd", {}, writes),
    ),
    existing && kept.length > 0 ? h("div", { className: "quote" }, `Keeps ${kept.join(", ")}`) : null,
  );
  const note = link.note ? noteCard(link.note) : null;

  const blocked =
    link.mode === "create" && existing
      ? `The link only creates new secrets, and ${full} already exists. Nothing was changed.`
      : link.mode === "update" && !existing
        ? `The link only updates an existing secret, and there is nothing at ${full}. Check the path; nothing was changed.`
        : null;
  if (blocked) {
    showPage(
      {
        title,
        modal: { onCancel: back, label: "Close" },
        dock: h(
          "div",
          { className: "buttons" },
          existing ? h("button", { type: "button", className: "tinted", onclick: () => ((stack[stack.length - 1] = { kind: "secret", mount, path }), void render()) }, "Open the existing secret") : null,
          h("button", { type: "button", className: existing ? "text-button" : "tinted", onclick: back }, "Close"),
        ),
      },
      banner("danger", "The link can't do this", blocked),
      summary,
      note,
    );
    return;
  }

  const rows = h("ul", { className: "list" });
  const inputs: { key: string; value: HTMLTextAreaElement; typed: boolean }[] = [];
  for (const field of link.fields) {
    const { area: value, grow } = textArea({ className: "value", placeholder: "Type or paste", ariaLabel: field.key });
    if (field.generate) value.value = generatePassword(field.generate);
    else if (field.value !== undefined) value.value = field.value;
    const typed = field.value === undefined && !field.generate;
    // Prefilled values aren't secret (usernames, hosts), so they don't offer a password.
    const offer = field.generate !== undefined || (typed && SECRET_KEY.test(field.key));
    const hints = [
      field.generate ? `Generated on this device (${field.generate} characters).` : null,
      field.value !== undefined ? "Prefilled by the link; check it." : null,
    ].filter(Boolean);
    rows.append(
      h(
        "li",
        { className: "edit-row" },
        h(
          "div",
          { className: "text" },
          h(
            "div",
            { className: "key-line" },
            h("span", { className: "key-name" }, field.key),
            Object.hasOwn(current, field.key) ? badge("Replaces current", "warn", true) : existing ? badge("New key", "accent", true) : null,
          ),
          value,
          hints.length > 0 ? h("span", { className: "detail" }, hints.join(" ")) : null,
        ),
        offer ? regenerateButton(value, grow, field.generate ?? 32) : null,
      ),
    );
    inputs.push({ key: field.key, value, typed });
  }

  const status = h("div");
  const action = existing ? "Update" : "Create";
  const save = h("button", { type: "button", className: "primary" }, `${action} ${name}`);
  save.onclick = () =>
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
      toast(existing ? `Updated ${name}` : `Created ${name}`);
    });

  showPage(
    {
      title,
      modal: { onCancel: back },
      dock: h("div", { className: "buttons" }, save, h("p", { className: "footnote" }, `${full} on ${host}`)),
    },
    banner(
      "warn",
      existing ? "A link wants to update a secret" : "A link wants to create a secret",
      `Check where it goes. Nothing is saved until you tap ${action}.`,
    ),
    summary,
    note,
    group(link.fields.length === 1 ? "Value to enter" : "Values to enter", rows),
    status,
  );
}

// ---------------------------------------------------------------- secret engines

/** A secret engine's settings: description, lease TTLs and KV v2 defaults. Disabling is its own screen. */
async function renderEngine(mount: Mount) {
  const name = mount.path.replace(/\/$/, "");
  showPage({ title: mount.path, sub: engineName(mount) }, loading());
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
  const description = textInput({ value: tune?.description ?? mount.description, placeholder: "None" });
  const maxVersions = textInput({ inputMode: "numeric", value: String(config?.max_versions ?? 0) });
  const deleteAfter = textInput({
    value: formatDuration(config?.delete_version_after ?? "0s") === "Never" ? "" : (config?.delete_version_after ?? ""),
    placeholder: "Never",
  });
  const cas = h("input", { type: "checkbox", checked: config?.cas_required === true });

  const save = navButton("Save", () => {
    void attempt(save, null, status, async () => {
      if (kv2 && config) {
        const max = Number(maxVersions.value.trim() || "0");
        if (!Number.isInteger(max) || max < 0) throw new Error("Versions to keep must be a whole number.");
        await call("POST", joinPath(mount.path, "config"), {
          body: { max_versions: max, cas_required: cas.checked, delete_version_after: deleteAfter.value.trim() || "0s" },
        });
      }
      await call("POST", joinPath("sys/mounts", name, "tune"), { body: { description: description.value.trim() } });
      mount.description = description.value.trim();
      toast("Engine settings saved");
    });
  }, true);

  const facts = list(
    [
      row("Type", { trailing: mount.type ?? "kv" }),
      mount.accessor ? row("Accessor", { trailing: mount.accessor }) : null,
      tune
        ? row("Lease TTL", {
            trailing: `${tune.default_lease_ttl ? formatTtl(tune.default_lease_ttl) : "default"}, max ${tune.max_lease_ttl ? formatTtl(tune.max_lease_ttl) : "default"}`,
          })
        : null,
    ],
    false,
  );
  showPage(
    { title: mount.path, sub: engineName(mount), actions: [save] },
    isBrowsable(mount) ? null : banner("info", `The app can't open ${mount.type} engines yet`, "You can change their settings here."),
    status,
    group("Engine", facts),
    group(null, list([fieldRow("Description", description)], false)),
    kv2 && config
      ? group(
          "KV version 2",
          list(
            [
              fieldRow("Versions to keep", maxVersions),
              fieldRow("Delete after", deleteAfter),
              switchRow("Require check-and-set", "For every secret in this engine.", cas),
            ],
            false,
          ),
          "0 versions keeps 10. Delete after takes a duration such as 720h; empty never deletes.",
        )
      : null,
    mount.type === "cubbyhole" ? null : group(null, list([row("Disable engine…", { icon: "trash", danger: true, onclick: () => push({ kind: "disable-engine", mount }) })])),
  );
}

/** Disabling deletes every secret in the engine, so it needs the path typed. */
function renderDisableEngine(mount: Mount) {
  const name = mount.path.replace(/\/$/, "");
  const status = h("div");
  const confirm = textInput({ placeholder: `Type ${name} to confirm`, className: "confirm-input", ariaLabel: `Type ${name} to confirm` });
  const disable = h("button", { type: "button", className: "destructive", disabled: true }, "Disable engine");
  confirm.oninput = () => (disable.disabled = confirm.value.trim() !== name);
  disable.onclick = () =>
    void attempt(disable, "Disabling…", status, async () => {
      await call("DELETE", joinPath("sys/mounts", name));
      stack = [{ kind: "mounts" }];
      void render();
      toast(`Disabled ${mount.path}`);
    });
  showPage(
    { title: `Disable ${mount.path}?`, modal: { onCancel: back, sub: engineName(mount) } },
    status,
    h(
      "section",
      { className: "card danger-option" },
      h("div", { className: "card-title" }, icon("trash"), "Disable this engine"),
      h("div", {}, badge("Permanent", "danger", true)),
      h("p", {}, `Removes ${mount.path} and deletes everything stored in it, for good.`),
      confirm,
      disable,
    ),
  );
}

const ENGINE_TYPES: [string, string][] = [
  ["kv2", "KV version 2"],
  ["kv1", "KV version 1"],
  ["transit", "Transit"],
  ["totp", "TOTP"],
  ["pki", "PKI"],
  ["ssh", "SSH"],
  ["database", "Database"],
  ["other", "Other…"],
];

function renderNewEngine(initialPath = "") {
  const type = select(ENGINE_TYPES);
  const other = textInput({ placeholder: "such as rabbitmq" });
  const otherRow = fieldRow("Engine type", other);
  const path = textInput({ placeholder: "secret", value: initialPath });
  const description = textInput({ placeholder: "Optional" });
  const maxVersions = textInput({ inputMode: "numeric", placeholder: "10" });
  const maxRow = fieldRow("Versions to keep", maxVersions);
  const sync = () => {
    otherRow.hidden = type.value !== "other";
    maxRow.hidden = type.value !== "kv2";
    if (!path.value || ENGINE_TYPES.some(([value]) => path.dataset.auto === value)) {
      path.value = type.value === "kv2" || type.value === "kv1" || type.value === "other" ? "" : type.value;
      path.dataset.auto = type.value;
    }
  };
  type.onchange = sync;
  path.oninput = () => delete path.dataset.auto;
  sync();

  const status = h("div");
  const create = navButton("Enable", () => {
    void attempt(create, null, status, async () => {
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
  }, true);
  showPage(
    { title: "Enable engine", modal: { onCancel: back, sub: hostOf(session!.address) }, actions: [create] },
    status,
    group(
      null,
      list([fieldRow("Type", type), otherRow, fieldRow("Path", path), fieldRow("Description", description), maxRow], false),
      "The path is where it is mounted, such as team/secrets.",
    ),
  );
}

// ---------------------------------------------------------------- policies

async function renderPolicies() {
  const add = navIcon("plus", "New policy", () => push({ kind: "policy" }), true);
  showPage({ title: "Policies", actions: [add] }, loading());
  const keys = parseKeys(await call("GET", "sys/policies/acl", { query: { list: "true" } }));
  const rows = list(
    keys.map((name) =>
      row(name, {
        icon: "policy",
        detail: name === "root" ? "Can do everything; can't be changed" : name === "default" ? "Every token has it" : null,
        onclick: () => push({ kind: "policy", name }),
      }),
    ),
  );
  showPage(
    { title: "Policies", sub: "ACL policies decide what a token may do.", actions: [add] },
    ...(keys.length > 0 ? [filterBox([rows]), group(null, rows)] : [h("div", { className: "empty" }, icon("policy"), h("strong", {}, "No policies"))]),
  );
}

const POLICY_TEMPLATE = `path "secret/data/example/*" {
  capabilities = ["create", "read", "update", "delete", "list"]
}
`;

async function renderPolicy(name?: string) {
  const creating = name === undefined;
  const title = creating ? "New policy" : name;
  showPage({ title, sub: "ACL policy" }, loading());
  const text = creating ? POLICY_TEMPLATE : String(((await call("GET", joinPath("sys/policies/acl", name))).data as { policy?: string })?.policy ?? "");

  const nameInput = textInput({ placeholder: "team-read", ariaLabel: "Name" });
  const editor = h("textarea", { className: "policy", value: text, spellcheck: false, autocapitalize: "off", ariaLabel: "Policy" });
  editor.setAttribute("autocorrect", "off");
  const readOnly = name === "root";
  editor.readOnly = readOnly;
  const status = h("div");
  const save = navButton(creating ? "Create" : "Save", () => {
    void attempt(save, null, status, async () => {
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
      toast(creating ? `Created ${target}` : `Saved ${target}`);
    });
  }, true);

  const deletable = !creating && name !== "root" && name !== "default";
  const more = deletable
    ? navIcon("more", "More", async () => {
        const choice = await ask(`Delete ${name}?`, "Tokens that have this policy lose what it allows. This can't be undone.", [{ label: `Delete ${name}`, danger: true }]);
        if (choice !== 0) return;
        try {
          await call("DELETE", joinPath("sys/policies/acl", name));
          back();
          toast(`Deleted ${name}`);
        } catch (error) {
          status.replaceChildren(errorBox(message(error)));
        }
      })
    : null;

  showPage(
    { title, sub: "ACL policy", actions: [more, readOnly ? null : save] },
    readOnly ? banner("info", "The root policy can't be changed", "It can do everything.") : null,
    name === "default" ? banner("info", "Every token gets the default policy", "It can be edited but not deleted.") : null,
    status,
    creating ? group("Name", list([h("li", {}, h("label", { className: "field" }, nameInput))], false)) : null,
    editor,
  );
}

// ---------------------------------------------------------------- tools

const TOOLS: [Tool, string, string, IconName][] = [
  ["unwrap", "Unwrap", "Read what someone shared with a wrapping token", "unwrap"],
  ["wrap", "Wrap", "Turn a value into a single-use token", "wrap"],
  ["random", "Random", "Random bytes from the server, or a password", "random"],
  ["hash", "Hash", "SHA-2 and SHA-3 digests", "hash"],
];

function renderTools() {
  showPage(
    { title: "Tools" },
    group(null, list(TOOLS.map(([tool, title, detail, name]) => row(title, { icon: name, detail, onclick: () => push({ kind: "tool", tool }) })))),
  );
}

function renderTool(tool: Tool) {
  const status = h("div");
  const result = h("div");
  const title = TOOLS.find(([id]) => id === tool)![1];

  if (tool === "unwrap") {
    // The wrapping token itself is the credential.
    const token = textInput({ placeholder: "Wrapping token", ariaLabel: "Wrapping token" });
    const unwrap = h("button", { type: "button", className: "primary" }, "Unwrap");
    const lookup = h("button", { type: "button", className: "text-button" }, "Look up without using it");
    unwrap.onclick = () =>
      void attempt(unwrap, "Unwrapping…", status, async () => {
        const value = token.value.trim();
        if (!value) throw new Error("Paste a wrapping token.");
        const reply = await send("POST", session!.address, "sys/wrapping/unwrap", { token: value, namespace: session!.namespace });
        const data = (reply.data ?? (reply.auth as { client_token?: string } | undefined)) as Record<string, unknown> | undefined;
        result.replaceChildren(...Object.entries(data ?? {}).map(([key, item]) => secretOutput(key, formatValue(item))));
        if (!data || Object.keys(data).length === 0) result.replaceChildren(h("p", { className: "footnote" }, "The token held no data."));
      });
    lookup.onclick = () =>
      void attempt(lookup, "Looking up…", status, async () => {
        const value = token.value.trim();
        if (!value) throw new Error("Paste a wrapping token.");
        const info = (await call("POST", "sys/wrapping/lookup", { body: { token: value } })).data as
          | { creation_path?: string; creation_time?: string; creation_ttl?: number }
          | undefined;
        result.replaceChildren(
          group(
            "Wrapping token",
            list(
              [
                row("Created by", { trailing: info?.creation_path || "unknown" }),
                row("Created", { trailing: info?.creation_time ? formatWhen(info.creation_time) : "unknown" }),
                row("Valid for", { trailing: formatTtl(info?.creation_ttl ?? 0) }),
              ],
              false,
            ),
          ),
        );
      });
    return showPage(
      { title, sub: "Reads the data behind a wrapping token. A token works once." },
      status,
      group(null, list([h("li", {}, h("label", { className: "field" }, token))], false)),
      h("div", { className: "buttons" }, unwrap, lookup),
      result,
    );
  }

  if (tool === "wrap") {
    // Share any key/value data without storing it in a KV engine.
    const key = textInput({ placeholder: "key", value: "value" });
    const { area: value } = textArea({ placeholder: "What to share", ariaLabel: "Value" });
    const ttl = select(TTL_OPTIONS, "1h");
    const wrap = h("button", { type: "button", className: "primary" }, "Wrap");
    wrap.onclick = () =>
      void attempt(wrap, "Wrapping…", status, async () => {
        if (!key.value.trim()) throw new Error("Enter a key.");
        const reply = await call("POST", "sys/wrapping/wrap", { body: { [key.value.trim()]: value.value }, wrapTtl: ttl.value });
        const info = reply.wrap_info as { token?: string; expiration?: string } | undefined;
        if (!info?.token) throw new Error("The server did not return a wrapping token.");
        result.replaceChildren(
          secretOutput("Wrapping token", info.token, info.expiration ? `Works once, until ${new Date(info.expiration).toLocaleString([], { dateStyle: "medium", timeStyle: "short" })}.` : undefined, true),
        );
      });
    return showPage(
      { title, sub: "Turns a value into a single-use token you can send to someone." },
      status,
      group(null, list([fieldRow("Key", key), fieldRow("Value", value, true), fieldRow("Expires after", ttl)], false)),
      h("div", { className: "buttons" }, wrap),
      result,
    );
  }

  if (tool === "random") {
    // Random bytes from the server's entropy source, and a local password generator.
    const bytes = textInput({ inputMode: "numeric", value: "32" });
    const format = select([["base64", "Base64"], ["hex", "Hex"]]);
    const random = h("button", { type: "button", className: "primary" }, "Get random bytes");
    const password = h("button", { type: "button", className: "text-button" }, "Generate a password on this device");
    random.onclick = () =>
      void attempt(random, "Generating…", status, async () => {
        const count = Number(bytes.value.trim());
        if (!Number.isInteger(count) || count < 1 || count > 1024) throw new Error("Choose between 1 and 1024 bytes.");
        const reply = await call("POST", joinPath("sys/tools/random", String(count)), { body: { format: format.value } });
        result.replaceChildren(secretOutput("Random bytes", String((reply.data as { random_bytes?: string })?.random_bytes ?? "")));
      });
    password.onclick = () => result.replaceChildren(secretOutput("Password", generatePassword(), "Made on this device, 32 characters."));
    return showPage(
      { title, sub: "Random bytes from the server's entropy source." },
      status,
      group(null, list([fieldRow("Bytes", bytes), fieldRow("Format", format)], false)),
      h("div", { className: "buttons" }, random, password),
      result,
    );
  }

  // Hash: SHA-2 and SHA-3 digests through the server.
  const { area: input } = textArea({ placeholder: "Text to hash", ariaLabel: "Text to hash" });
  const algorithm = select(["sha2-256", "sha2-384", "sha2-512", "sha3-256"].map((value) => [value, value.toUpperCase()]));
  const hashFormat = select([["hex", "Hex"], ["base64", "Base64"]]);
  const hash = h("button", { type: "button", className: "primary" }, "Hash");
  hash.onclick = () =>
    void attempt(hash, "Hashing…", status, async () => {
      const encoded = btoa(String.fromCharCode(...new TextEncoder().encode(input.value)));
      const reply = await call("POST", joinPath("sys/tools/hash", algorithm.value), { body: { input: encoded, format: hashFormat.value } });
      result.replaceChildren(secretOutput("Digest", String((reply.data as { sum?: string })?.sum ?? "")));
    });
  showPage(
    { title, sub: "The server computes the digest." },
    status,
    group(null, list([fieldRow("Text", input, true), fieldRow("Algorithm", algorithm), fieldRow("Format", hashFormat)], false)),
    h("div", { className: "buttons" }, hash),
    result,
  );
}

// ---------------------------------------------------------------- token and account

interface TokenInfo {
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
}

async function renderAccount() {
  showPage({ title: "Account" }, loading());
  const [lookup, mounts] = await Promise.all([
    call("GET", "auth/token/lookup-self"),
    call("GET", "sys/internal/ui/mounts").catch(() => ({}) as Record<string, unknown>),
  ]);
  const info = (lookup.data ?? {}) as TokenInfo;
  const auth = ((mounts as { data?: { auth?: Record<string, { type?: string }> } }).data?.auth ?? {}) as Record<string, { type?: string }>;
  const login = loginFromTokenPath(info.path ?? "");
  const userpass = login && auth[`${login.mount}/`]?.type === "userpass" ? login : null;
  const status = h("div");

  const copyable = (label: string, value: string) =>
    h(
      "li",
      {},
      h(
        "div",
        { className: "row" },
        h("span", { className: "text" }, h("span", { className: "title" }, label), h("code", { className: "detail" }, value)),
        circle("copy", `Copy ${label.toLowerCase()}`, () => void copyValue(value, label.toLowerCase())),
      ),
    );
  const fact = (label: string, value: string | undefined) => (value ? row(label, { trailing: value }) : null);
  const expires =
    typeof info.ttl === "number"
      ? info.ttl > 0 && info.expire_time
        ? `${formatTtl(info.ttl)} (${new Date(info.expire_time).toLocaleString([], { weekday: "short", hour: "2-digit", minute: "2-digit" })})`
        : formatTtl(info.ttl)
      : "unknown";

  const renew = row("Renew token", {
    icon: "history",
    detail: info.renewable ? null : "This token can't be renewed.",
    disabled: !info.renewable,
    chevron: false,
    onclick: () => {
      const button = renew.querySelector("button")!;
      void attempt(button, null, status, async () => {
        await call("POST", "auth/token/renew-self", { body: { increment: "8760h" } });
        await render();
        toast("Token renewed");
      });
    },
  });

  showPage(
    { title: "Account", sub: [h("span", { className: "status-dot" }), h("span", {}, hostOf(session!.address)), session!.namespace ? h("span", {}, `· ${session!.namespace}`) : null] },
    status,
    group(
      "Token",
      list(
        [
          fact("Name", info.display_name || "token"),
          row("Policies", { detail: (info.policies ?? []).join(", ") || "none" }),
          fact("Expires", expires),
          fact("Renewable", info.renewable ? "Yes" : "No"),
          fact("Type", capitalize(info.type ?? "service")),
          fact("Created by", info.path),
          fact("Issued", info.issue_time ? capitalize(formatWhen(info.issue_time)) : undefined),
          fact("Uses left", info.num_uses ? String(info.num_uses) : undefined),
          info.accessor ? copyable("Accessor", info.accessor) : null,
          info.entity_id ? copyable("Entity ID", info.entity_id) : null,
          session!.faceId ? row(`Opens with ${biometry ?? "Face ID"}`, { icon: "faceId" }) : null,
        ],
        false,
      ),
    ),
    group(
      null,
      list([
        renew,
        row("Create a token", { icon: "key", detail: "A child token, such as for a script", onclick: () => push({ kind: "new-token" }) }),
        userpass ? row("Change password", { icon: "lock", detail: `${userpass.username} on auth/${userpass.mount}`, onclick: () => push({ kind: "password", ...userpass }) }) : null,
      ]),
    ),
    group(null, list([row("Sign out…", { icon: "signOut", danger: true, onclick: () => void confirmSignOut() })])),
  );
}

/** Child tokens: what `bao token create` does, limited to this token's own policies. */
async function renderNewToken() {
  showPage({ title: "New token" }, loading());
  const info = ((await call("GET", "auth/token/lookup-self")).data ?? {}) as TokenInfo;
  const boxes = (info.policies ?? [])
    .filter((policy) => policy !== "root")
    .map((policy) => h("input", { type: "checkbox", value: policy, checked: policy !== "default" }));
  const ttl = textInput({ placeholder: "Default" });
  const displayName = textInput({ placeholder: "Optional" });
  const uses = textInput({ inputMode: "numeric", placeholder: "Unlimited" });
  const status = h("div");
  const result = h("div");
  const create = h("button", { type: "button", className: "primary" }, "Create token");
  create.onclick = () =>
    void attempt(create, "Creating…", status, async () => {
      const chosen = boxes.filter((box) => box.checked).map((box) => box.value);
      const count = uses.value.trim() ? Number(uses.value.trim()) : 0;
      if (!Number.isInteger(count) || count < 0) throw new Error("Number of uses must be a whole number.");
      // Without policies a child would get all of this token's, so none chosen means only default.
      const body: Record<string, unknown> = { num_uses: count, policies: chosen.length > 0 ? chosen : ["default"] };
      if (ttl.value.trim()) body.ttl = ttl.value.trim();
      if (displayName.value.trim()) body.display_name = displayName.value.trim();
      const reply = await call("POST", "auth/token/create", { body });
      const token = (reply.auth as { client_token?: string; lease_duration?: number } | undefined) ?? {};
      if (!token.client_token) throw new Error("The server did not return a token.");
      result.replaceChildren(secretOutput("New token", token.client_token, `Shown only now. Valid for ${formatTtl(token.lease_duration ?? 0)}.`, true));
      result.scrollIntoView({ block: "nearest" });
    });
  showPage(
    { title: "New token", sub: "A child token of yours, such as for a script. It ends when yours is revoked." },
    status,
    boxes.length > 0 ? group("Policies", list(boxes.map((box) => switchRow(box.value, "", box)), false)) : null,
    group(null, list([fieldRow("Name", displayName), fieldRow("Expires after", ttl), fieldRow("Uses", uses)], false), "Expires after takes a duration such as 24h."),
    h("div", { className: "buttons" }, create),
    result,
  );
}

/** Changing the own password, for a userpass login. The policy must allow it. */
function renderPassword(mount: string, username: string) {
  const password = h("input", { type: "password", autocomplete: "new-password", name: "new-password", placeholder: "At least 8 characters" });
  const again = h("input", { type: "password", autocomplete: "new-password", name: "new-password-again", placeholder: "Required" });
  const status = h("div");
  const change = h("button", { type: "button", className: "primary" }, "Change password");
  change.onclick = () =>
    void attempt(change, "Changing…", status, async () => {
      if (password.value.length < 8) throw new Error("Use at least 8 characters.");
      if (password.value !== again.value) throw new Error("The passwords don't match.");
      await call("POST", joinPath("auth", mount, "users", username, "password"), { body: { password: password.value } }).catch((error: unknown) => {
        if (/permission denied/i.test(message(error))) {
          throw new Error(`Your policies don't allow changing your password (update on auth/${mount}/users/${username}/password).`);
        }
        throw error;
      });
      password.value = again.value = "";
      back();
      toast("Password changed");
    });
  showPage(
    { title: "Change password", sub: `For ${username} on auth/${mount}.` },
    status,
    group(null, list([fieldRow("New password", password), fieldRow("Repeat it", again)], false)),
    h("div", { className: "buttons" }, change),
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
  cover.replaceChildren(
    h(
      "main",
      { className: "login" },
      brand("OpenBao", locked ? "Your session is locked." : undefined, true),
      locked
        ? h(
            "div",
            { className: "buttons" },
            error ? errorBox(error) : null,
            h("button", { type: "button", className: "primary", onclick: () => void unlock() }, icon("faceId", 22), `Unlock with ${biometry ?? "Face ID"}`),
            h("button", { type: "button", className: "text-button", onclick: () => void signOut() }, "Sign out"),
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
    stacks = {};
    return renderLogin(ended ? "Your session ended. Sign in again." : "");
  }
  const resumed = session?.token === loaded.token && stack.length > 0;
  session = loaded;
  await extend(loaded);
  if (!resumed) {
    resetTabs();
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

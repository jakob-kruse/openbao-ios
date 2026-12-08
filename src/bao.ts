// Pure helpers for talking to the OpenBao HTTP API: addresses, KV paths and
// response parsing. main.ts does the requests and the UI.

export type KvVersion = 1 | 2;

export interface Mount {
  /** Mount path with a trailing slash, such as "secret/". */
  path: string;
  version: KvVersion;
  description: string;
  /** The engine type, such as "kv", "cubbyhole" or "transit"; missing means "kv". */
  type?: string;
  accessor?: string;
}

/** Engines the app browses like KV: KV v1/v2, and cubbyhole, which works like KV v1. */
export function isBrowsable(mount: Mount): boolean {
  return mount.type === undefined || mount.type === "kv" || mount.type === "generic" || mount.type === "cubbyhole";
}

export interface Reply {
  status: number;
  body: string;
}

/** Turns what someone typed into a base address without a trailing slash. */
export function normalizeAddress(input: string): string {
  let address = input.trim();
  if (address === "") return "";
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(address)) address = `https://${address}`;
  return address.replace(/\/+$/, "");
}

/** Joins path parts with single slashes, keeping a trailing slash if the last part has one. */
export function joinPath(...parts: string[]): string {
  const joined = parts.filter((part) => part !== "").join("/");
  return joined.replace(/\/{2,}/g, "/").replace(/^\//, "");
}

export function apiUrl(address: string, path: string, query: Record<string, string | number> = {}): string {
  const encoded = path
    .split("/")
    .map((segment) => encodeURIComponent(segment))
    .join("/");
  const search = new URLSearchParams(Object.entries(query).map(([key, value]) => [key, String(value)])).toString();
  return `${address}/v1/${encoded}${search ? `?${search}` : ""}`;
}

/** API paths for listing a folder and reading a secret in a KV mount. */
export function kvPath(mount: Mount, path: string, action: "list" | "read" | "write"): string {
  if (mount.version === 1) return joinPath(mount.path, path);
  return joinPath(mount.path, action === "list" ? "metadata" : "data", path);
}

/**
 * Where a delete goes. KV v1 has no history, so a delete removes the secret. On KV v2,
 * "latest" soft-deletes the newest version (it can be undeleted) and "all" deletes the
 * metadata, which destroys every version for good.
 */
export function kvDeletePath(mount: Mount, path: string, scope: "latest" | "all"): string {
  if (mount.version === 1) return joinPath(mount.path, path);
  return joinPath(mount.path, scope === "latest" ? "data" : "metadata", path);
}

export function kvUndeletePath(mount: Mount, path: string): string {
  return joinPath(mount.path, "undelete", path);
}

/** KV v2 paths that act on chosen versions: delete (soft), undelete and destroy. */
export function kvVersionsPath(mount: Mount, path: string, action: "delete" | "undelete" | "destroy"): string {
  return joinPath(mount.path, action, path);
}

export interface VersionInfo {
  version: number;
  createdTime: string;
  deleted: boolean;
  destroyed: boolean;
}

export interface Metadata {
  currentVersion: number;
  maxVersions: number;
  casRequired: boolean;
  deleteVersionAfter: string;
  customMetadata: Record<string, string>;
  /** Newest first. */
  versions: VersionInfo[];
}

/** Reads a KV v2 metadata reply (the secret's history and settings). */
export function parseMetadata(json: Record<string, unknown>): Metadata {
  const data = isRecord(json.data) ? json.data : {};
  const versions = isRecord(data.versions) ? data.versions : {};
  const custom = isRecord(data.custom_metadata) ? data.custom_metadata : {};
  return {
    currentVersion: typeof data.current_version === "number" ? data.current_version : 0,
    maxVersions: typeof data.max_versions === "number" ? data.max_versions : 0,
    casRequired: data.cas_required === true,
    deleteVersionAfter: typeof data.delete_version_after === "string" ? data.delete_version_after : "0s",
    customMetadata: Object.fromEntries(Object.entries(custom).map(([key, value]) => [key, String(value)])),
    versions: Object.entries(versions)
      .filter(([key, value]) => /^\d+$/.test(key) && isRecord(value))
      .map(([key, value]) => {
        const info = value as Record<string, unknown>;
        return {
          version: Number(key),
          createdTime: typeof info.created_time === "string" ? info.created_time : "",
          deleted: typeof info.deletion_time === "string" && info.deletion_time !== "",
          destroyed: info.destroyed === true,
        };
      })
      .sort((a, b) => b.version - a.version),
  };
}

/** "0s", "" and "0" mean never; the server accepts durations such as "720h" or "30d". */
export function formatDuration(value: string): string {
  return value === "" || /^0+[smhd]?$/.test(value) ? "Never" : value;
}

/**
 * Where a password login's token came from, read from the token's path such as
 * "auth/userpass/login/jakob", so the account screen can offer to change the password.
 */
export function loginFromTokenPath(path: string): { mount: string; username: string } | null {
  const match = /^auth\/(.+)\/login\/([^/]+)$/.exec(path);
  return match ? { mount: match[1]!, username: match[2]! } : null;
}

const PASSWORD_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789-_.!@#%+=";

/** A random password from an unambiguous alphabet, without modulo bias. */
export function generatePassword(length = 32, random: (bytes: Uint8Array) => Uint8Array = (b) => crypto.getRandomValues(b)): string {
  const limit = 256 - (256 % PASSWORD_ALPHABET.length);
  let out = "";
  while (out.length < length) {
    for (const byte of random(new Uint8Array(length * 2))) {
      if (byte < limit && out.length < length) out += PASSWORD_ALPHABET[byte % PASSWORD_ALPHABET.length];
    }
  }
  return out;
}

/**
 * The body of a KV write. KV v2 sends check-and-set: cas 0 only creates, cas n only
 * replaces version n, so an edit never overwrites a version someone wrote meanwhile.
 */
export function writeBody(mount: Mount, values: Record<string, unknown>, cas: number): unknown {
  return mount.version === 1 ? values : { data: values, options: { cas } };
}

export interface Field {
  key: string;
  text: string;
  /** The value was not a string, so the text is JSON and is parsed back on save. */
  json: boolean;
}

export function toFields(values: Record<string, unknown>): Field[] {
  return Object.entries(values).map(([key, value]) => ({
    key,
    text: formatValue(value),
    json: typeof value !== "string",
  }));
}

/** Turns edited fields back into secret data, or throws an Error saying what to fix. */
export function fromFields(fields: Field[]): Record<string, unknown> {
  const values: Record<string, unknown> = {};
  for (const field of fields) {
    const key = field.key.trim();
    if (key === "" && field.text === "") continue;
    if (key === "") throw new Error("Every value needs a key.");
    if (Object.hasOwn(values, key)) throw new Error(`The key "${key}" is there twice.`);
    if (field.json) {
      try {
        values[key] = JSON.parse(field.text);
      } catch {
        throw new Error(`The value of "${key}" is not valid JSON.`);
      }
    } else {
      values[key] = field.text;
    }
  }
  if (Object.keys(values).length === 0) throw new Error("Add at least one key.");
  return values;
}

/** Checks a new secret's name, which may contain folders such as "db/password". */
export function secretName(input: string): string {
  const name = input.trim().replace(/^\/+/, "");
  if (name === "") throw new Error("Enter a name for the secret.");
  if (name.endsWith("/")) throw new Error("A secret's name can't end with a slash.");
  if (name.split("/").some((part) => part === "" || part === "." || part === "..")) {
    throw new Error("A secret's name can't contain empty, \".\" or \"..\" parts.");
  }
  return name;
}

function parseJson(body: string): unknown {
  try {
    return JSON.parse(body);
  } catch {
    return undefined;
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export class BaoError extends Error {
  constructor(
    message: string,
    readonly status: number,
    /** The reply's JSON, which KV v2 still sends with a 404 for a deleted version. */
    readonly json?: unknown,
  ) {
    super(message);
  }
}

/** Parses a reply's JSON, throwing a BaoError with OpenBao's own message for 4xx and 5xx. */
export function parseReply(reply: Reply): Record<string, unknown> {
  const json = parseJson(reply.body);
  if (reply.status >= 400) {
    const errors = isRecord(json) && Array.isArray(json.errors) ? json.errors.filter((e) => typeof e === "string") : [];
    // OpenBao wraps messages as "1 error occurred:\n\t* permission denied\n\n".
    const detail = errors
      .flatMap((error) => error.replace(/^\d+ errors? occurred:/, "").split(/\n\t\* |\n/))
      .map((part) => part.trim())
      .filter((part) => part !== "")
      .join("; ");
    const fallback =
      reply.status === 403
        ? "Permission denied."
        : reply.status === 404
          ? "Not found."
          : reply.status === 503
            ? "The server is sealed or unavailable."
            : `The server answered with HTTP ${reply.status}.`;
    if (/check-and-set parameter did not match/i.test(detail)) {
      throw new BaoError("Someone changed this secret since you opened it. Go back, reopen it and edit again.", reply.status);
    }
    if (/no handler for route/i.test(detail)) {
      throw new BaoError("No secret engine is mounted at this path.", reply.status, json);
    }
    throw new BaoError(detail || fallback, reply.status, json);
  }
  return isRecord(json) ? json : {};
}

/**
 * Reads the secret engines from sys/internal/ui/mounts (or sys/mounts), sorted by path.
 * The system and identity mounts are left out: they are the server's own, not engines a person uses.
 */
export function parseMounts(json: Record<string, unknown>): Mount[] {
  const data = isRecord(json.data) ? json.data : json;
  const secret = isRecord(data.secret) ? data.secret : data;
  const mounts: Mount[] = [];
  for (const [path, value] of Object.entries(secret)) {
    if (!isRecord(value) || !path.endsWith("/") || typeof value.type !== "string") continue;
    if (value.type === "system" || value.type === "identity") continue;
    const options = isRecord(value.options) ? value.options : {};
    mounts.push({
      path,
      version: options.version === "2" ? 2 : 1,
      description: typeof value.description === "string" ? value.description : "",
      type: value.type,
      accessor: typeof value.accessor === "string" ? value.accessor : undefined,
    });
  }
  return mounts.sort((a, b) => a.path.localeCompare(b.path));
}

/** Folder entries first, then secrets, each alphabetically. */
export function parseKeys(json: Record<string, unknown>): string[] {
  const data = isRecord(json.data) ? json.data : {};
  const keys = Array.isArray(data.keys) ? data.keys.filter((k): k is string => typeof k === "string") : [];
  return keys.sort((a, b) => {
    const folderA = a.endsWith("/");
    const folderB = b.endsWith("/");
    if (folderA !== folderB) return folderA ? -1 : 1;
    return a.localeCompare(b);
  });
}

export interface Secret {
  values: Record<string, unknown> | null;
  version?: number;
  createdTime?: string;
  /** The version's data is gone: deleted versions can be restored, destroyed ones can't. */
  deleted: boolean;
  destroyed?: boolean;
}

/** Reads a secret reply; for KV v2 a 404 that still has metadata is a deleted version, not a missing secret. */
export async function readSecret(reply: Promise<Record<string, unknown>>, version: KvVersion): Promise<Secret> {
  try {
    return parseSecret(await reply, version);
  } catch (error) {
    const json = error instanceof BaoError ? error.json : undefined;
    const data = isRecord(json) && isRecord(json.data) ? json.data : undefined;
    if (version === 2 && error instanceof BaoError && error.status === 404 && data && isRecord(data.metadata)) {
      return parseSecret(json as Record<string, unknown>, version);
    }
    throw error;
  }
}

export function parseSecret(json: Record<string, unknown>, version: KvVersion): Secret {
  const data = isRecord(json.data) ? json.data : {};
  if (version === 1) return { values: data, deleted: false };
  const metadata = isRecord(data.metadata) ? data.metadata : {};
  const values = isRecord(data.data) ? data.data : null;
  return {
    values,
    version: typeof metadata.version === "number" ? metadata.version : undefined,
    createdTime: typeof metadata.created_time === "string" ? metadata.created_time : undefined,
    deleted: values === null || (typeof metadata.deletion_time === "string" && metadata.deletion_time !== ""),
    destroyed: metadata.destroyed === true,
  };
}

/** Shows a secret value as text: strings as they are, everything else as JSON. */
export function formatValue(value: unknown): string {
  return typeof value === "string" ? value : JSON.stringify(value, null, 2);
}

export function formatTtl(seconds: number): string {
  if (seconds <= 0) return "Never expires";
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  if (days > 0) return `${days} d ${hours} h`;
  if (hours > 0) return `${hours} h ${minutes} min`;
  return `${Math.max(minutes, 1)} min`;
}

/** True when the server has no secret engine at the request's mount path. */
export function isMissingMount(error: unknown): boolean {
  return error instanceof BaoError && error.status === 404 && error.message === "No secret engine is mounted at this path.";
}

// ---------------------------------------------------------------- links

/** A key a write link asks for: typed by the person, prefilled from the link, or generated on the device. */
export interface LinkField {
  key: string;
  /** A prefilled value from the link; links should only prefill values that aren't secret. */
  value?: string;
  /** Generate a random password of this length on the device instead. */
  generate?: number;
}

interface LinkTarget {
  /** The mount, such as "secret/", when the link names it; otherwise the app finds it from path. */
  mount?: string;
  /** Relative to mount when it is given, otherwise the full path including the mount. */
  path: string;
  version?: KvVersion;
  /** The server host and namespace the link is for, checked against the session. */
  server?: string;
  namespace?: string;
}

export type Link =
  | (LinkTarget & { action: "open"; key?: string })
  | (LinkTarget & { action: "write"; fields: LinkField[]; mode: "any" | "create" | "update"; note?: string })
  /**
   * Opens the delete confirmation for a secret, for one KV v2 version, or (with keys) for
   * removing those keys from the secret; it never deletes by itself.
   */
  | (LinkTarget & { action: "delete"; secretVersion?: number; keys?: string[]; note?: string });

/**
 * Parses an openbao:// link (docs/deep-links.md), or throws an Error saying what is wrong.
 * openbao://open?path=secret/apps/db/creds&key=password opens a folder, secret or key;
 * openbao://write?path=…&key=password&prefill.username=app&generate.token=40 asks for values to save;
 * openbao://delete?path=…&version=3 asks whether to delete a secret or one version;
 * openbao://delete?path=…&key=OLD&key=UNUSED asks to delete those keys and keep the rest.
 */
export function parseLink(input: string): Link {
  let url: URL;
  try {
    url = new URL(input.trim());
  } catch {
    throw new Error("This isn't a valid link.");
  }
  if (url.protocol !== "openbao:") throw new Error("This isn't an openbao:// link.");
  // openbao://write?… parses with host "write"; openbao:write?… with pathname "write".
  const action = (url.host || url.pathname).replace(/^\/+|\/+$/g, "");
  if (action !== "open" && action !== "write" && action !== "delete") {
    throw new Error(`Unknown link action "${action}". Use open, write or delete.`);
  }
  const params = url.searchParams;
  const one = (name: string) => {
    const values = params.getAll(name);
    if (values.length > 1) throw new Error(`The link has "${name}" more than once.`);
    const value = values[0]?.trim();
    return value === "" ? undefined : value;
  };

  const mount = one("mount")?.replace(/^\/+|\/+$/g, "");
  const rawPath = (one("path") ?? "").replace(/^\/+/, "");
  if (!mount && rawPath === "") throw new Error("The link needs a path.");
  const parts = rawPath.replace(/\/$/, "").split("/");
  if (rawPath !== "" && parts.some((part) => part === "" || part === "." || part === "..")) {
    throw new Error("The link's path can't contain empty, \".\" or \"..\" parts.");
  }
  const kv = one("kv");
  if (kv !== undefined && kv !== "1" && kv !== "2") throw new Error("kv must be 1 or 2.");
  const target: LinkTarget = {
    mount: mount ? `${mount}/` : undefined,
    path: rawPath,
    version: kv === undefined ? undefined : (Number(kv) as KvVersion),
    server: one("server"),
    namespace: one("namespace")?.replace(/^\/+|\/+$/g, ""),
  };

  if (action === "open") {
    const key = one("key");
    if (key !== undefined && rawPath.endsWith("/")) throw new Error("A link to a folder can't name a key.");
    return { action, ...target, key };
  }

  if (rawPath === "" || rawPath.endsWith("/")) throw new Error(`A ${action} link needs the secret's path, not a folder.`);
  if (action === "delete") {
    for (const name of params.keys()) {
      if (!["mount", "path", "kv", "server", "namespace", "version", "key", "note"].includes(name)) {
        throw new Error(`The link has an unknown parameter "${name}".`);
      }
    }
    const version = one("version");
    if (version !== undefined && !/^[1-9][0-9]{0,8}$/.test(version)) throw new Error("version must be a version number such as 3.");
    const secretVersion = version === undefined ? undefined : Number(version);
    if (secretVersion !== undefined && target.version === 1) throw new Error("KV v1 has no versions; leave version out.");
    const keys = params.getAll("key").map((key) => key.trim());
    if (keys.includes("")) throw new Error("A key in the link has no name.");
    const twice = keys.find((key, i) => keys.indexOf(key) !== i);
    if (twice !== undefined) throw new Error(`The link names the key "${twice}" more than once.`);
    if (keys.length > 0 && secretVersion !== undefined) throw new Error("A link that deletes keys can't name a version.");
    return { action, ...target, secretVersion, ...(keys.length > 0 ? { keys } : {}), note: one("note") };
  }
  const fields: LinkField[] = [];
  const named = (key: string) => {
    if (key === "") throw new Error("A key in the link has no name.");
    let field = fields.find((f) => f.key === key);
    if (!field) fields.push((field = { key }));
    return field;
  };
  for (const [name, value] of params) {
    if (name === "key") {
      named(value.trim());
    } else if (name.startsWith("prefill.")) {
      const field = named(name.slice("prefill.".length).trim());
      if (field.generate !== undefined) throw new Error(`"${field.key}" can't be both prefilled and generated.`);
      field.value = value;
    } else if (name.startsWith("generate.")) {
      const field = named(name.slice("generate.".length).trim());
      const length = value.trim() === "" ? 32 : Number(value);
      if (!Number.isInteger(length) || length < 8 || length > 256) {
        throw new Error(`generate.${field.key} must be a length from 8 to 256.`);
      }
      if (field.value !== undefined) throw new Error(`"${field.key}" can't be both prefilled and generated.`);
      field.generate = length;
    } else if (!["mount", "path", "kv", "server", "namespace", "mode", "note"].includes(name)) {
      throw new Error(`The link has an unknown parameter "${name}".`);
    }
  }
  if (fields.length === 0) throw new Error("A write link needs at least one key.");
  const mode = one("mode") ?? "any";
  if (mode !== "any" && mode !== "create" && mode !== "update") throw new Error("mode must be any, create or update.");
  return { action, ...target, fields, mode, note: one("note") };
}

/** True when a link's server (a host, host:port or address) is the session's server. */
export function sameServer(linkServer: string, address: string): boolean {
  const host = (value: string) => {
    try {
      return new URL(normalizeAddress(value)).host.toLowerCase();
    } catch {
      return value.toLowerCase();
    }
  };
  return host(linkServer) === host(address);
}

/** The mount a path is in: the longest mount path that is a prefix of it. */
export function mountFor(mounts: Mount[], path: string): Mount | undefined {
  const full = path.endsWith("/") ? path : `${path}/`;
  return mounts.filter((mount) => full.startsWith(mount.path)).sort((a, b) => b.path.length - a.path.length)[0];
}

/**
 * When something happened, for people: "today, 11:42", "yesterday, 09:10", "3 days ago",
 * "2 Nov" or "2 Nov 2025" (in the locale's order). Lowercase, so it reads after "Updated".
 */
export function formatWhen(value: string | Date, now = new Date(), locale?: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "";
  const time = date.toLocaleTimeString(locale, { hour: "2-digit", minute: "2-digit" });
  const day = (d: Date) => new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime();
  const days = Math.round((day(now) - day(date)) / 86_400_000);
  if (days === 0) return `today, ${time}`;
  if (days === 1) return `yesterday, ${time}`;
  if (days > 1 && days < 7) return `${days} days ago`;
  return date.toLocaleDateString(locale, {
    day: "numeric",
    month: "short",
    ...(date.getFullYear() === now.getFullYear() ? {} : { year: "numeric" }),
  });
}

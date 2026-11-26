// Pure helpers for talking to the OpenBao HTTP API: addresses, KV paths and
// response parsing. main.ts does the requests and the UI.

export type KvVersion = 1 | 2;

export interface Mount {
  /** Mount path with a trailing slash, such as "secret/". */
  path: string;
  version: KvVersion;
  description: string;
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

export function apiUrl(address: string, path: string, list = false): string {
  const encoded = path
    .split("/")
    .map((segment) => encodeURIComponent(segment))
    .join("/");
  return `${address}/v1/${encoded}${list ? "?list=true" : ""}`;
}

/** API paths for listing a folder and reading a secret in a KV mount. */
export function kvPath(mount: Mount, path: string, action: "list" | "read"): string {
  if (mount.version === 1) return joinPath(mount.path, path);
  return joinPath(mount.path, action === "list" ? "metadata" : "data", path);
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
    throw new BaoError(detail || fallback, reply.status);
  }
  return isRecord(json) ? json : {};
}

/** Reads the KV mounts from sys/internal/ui/mounts (or sys/mounts), sorted by path. */
export function parseMounts(json: Record<string, unknown>): Mount[] {
  const data = isRecord(json.data) ? json.data : json;
  const secret = isRecord(data.secret) ? data.secret : data;
  const mounts: Mount[] = [];
  for (const [path, value] of Object.entries(secret)) {
    if (!isRecord(value) || !path.endsWith("/")) continue;
    if (value.type !== "kv" && value.type !== "generic") continue;
    const options = isRecord(value.options) ? value.options : {};
    mounts.push({
      path,
      version: options.version === "2" ? 2 : 1,
      description: typeof value.description === "string" ? value.description : "",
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
  deleted: boolean;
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

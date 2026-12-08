import { describe, expect, test } from "bun:test";
import {
  apiUrl,
  BaoError,
  formatDuration,
  formatWhen,
  fromFields,
  generatePassword,
  isBrowsable,
  isMissingMount,
  kvDeletePath,
  kvPath,
  kvUndeletePath,
  kvVersionsPath,
  loginFromTokenPath,
  mountFor,
  normalizeAddress,
  parseMetadata,
  parseKeys,
  parseLink,
  parseMounts,
  parseReply,
  parseSecret,
  readSecret,
  sameServer,
  secretName,
  toFields,
  writeBody,
} from "./bao";

describe("addresses and paths", () => {
  test("normalizes typed addresses", () => {
    expect(normalizeAddress(" secrets.example.com/ ")).toBe("https://secrets.example.com");
    expect(normalizeAddress("http://127.0.0.1:8200//")).toBe("http://127.0.0.1:8200");
  });

  test("builds KV v1 and v2 paths for nested folders", () => {
    const v2 = { path: "secret/", version: 2 as const, description: "" };
    const v1 = { path: "kv/", version: 1 as const, description: "" };
    expect(kvPath(v2, "apps/db/", "list")).toBe("secret/metadata/apps/db/");
    expect(kvPath(v2, "apps/db/password", "read")).toBe("secret/data/apps/db/password");
    expect(kvPath(v2, "", "list")).toBe("secret/metadata");
    expect(kvPath(v1, "apps/db", "read")).toBe("kv/apps/db");
  });

  test("encodes each path segment but keeps the slashes", () => {
    expect(apiUrl("https://bao", "secret/data/a b/c?d")).toBe("https://bao/v1/secret/data/a%20b/c%3Fd");
    expect(apiUrl("https://bao", "secret/metadata/x/", { list: "true" })).toBe("https://bao/v1/secret/metadata/x/?list=true");
    expect(apiUrl("https://bao", "secret/data/x", { version: 2 })).toBe("https://bao/v1/secret/data/x?version=2");
  });
});

describe("replies", () => {
  test("throws OpenBao's own error message", () => {
    expect(() => parseReply({ status: 403, body: '{"errors":["1 error occurred:\\n\\t* permission denied\\n\\n"]}' })).toThrow(
      /^permission denied$/,
    );
    expect(() =>
      parseReply({ status: 400, body: '{"errors":["2 errors occurred:\\n\\t* missing password\\n\\t* bad mount\\n\\n"]}' }),
    ).toThrow(/^missing password; bad mount$/);
    try {
      parseReply({ status: 503, body: "" });
    } catch (error) {
      expect(error).toBeInstanceOf(BaoError);
      expect((error as BaoError).message).toBe("The server is sealed or unavailable.");
    }
  });

  test("lists every secret engine but the server's own, and reads KV versions", () => {
    const mounts = parseMounts({
      data: {
        secret: {
          "secret/": { type: "kv", options: { version: "2" }, description: "key/value secret storage", accessor: "kv_1" },
          "cubbyhole/": { type: "cubbyhole" },
          "legacy/": { type: "kv", options: null },
          "transit/": { type: "transit" },
          "sys/": { type: "system" },
          "identity/": { type: "identity" },
        },
      },
    });
    expect(mounts.map((m) => [m.path, m.type, m.version, isBrowsable(m)])).toEqual([
      ["cubbyhole/", "cubbyhole", 1, true],
      ["legacy/", "kv", 1, true],
      ["secret/", "kv", 2, true],
      ["transit/", "transit", 1, false],
    ]);
    expect(mounts[2]!.accessor).toBe("kv_1");
  });

  test("lists folders before secrets", () => {
    expect(parseKeys({ data: { keys: ["b", "z/", "a", "c/"] } })).toEqual(["c/", "z/", "a", "b"]);
  });

  test("reads KV v2 secrets and notices deleted versions", () => {
    const live = parseSecret({ data: { data: { user: "app" }, metadata: { version: 3, deletion_time: "" } } }, 2);
    expect(live).toMatchObject({ values: { user: "app" }, version: 3, deleted: false });
    const gone = parseSecret({ data: { data: null, metadata: { version: 4, deletion_time: "2026-01-01T00:00:00Z" } } }, 2);
    expect(gone.deleted).toBe(true);
  });
});

describe("writing", () => {
  const v2 = { path: "secret/", version: 2 as const, description: "" };
  const v1 = { path: "kv/", version: 1 as const, description: "" };

  test("writes KV v2 with check-and-set and KV v1 as plain data", () => {
    expect(kvPath(v2, "apps/db", "write")).toBe("secret/data/apps/db");
    expect(writeBody(v2, { a: "1" }, 3)).toEqual({ data: { a: "1" }, options: { cas: 3 } });
    expect(writeBody(v2, { a: "1" }, 0)).toEqual({ data: { a: "1" }, options: { cas: 0 } });
    expect(kvPath(v1, "apps/db", "write")).toBe("kv/apps/db");
    expect(writeBody(v1, { a: "1" }, 0)).toEqual({ a: "1" });
  });

  test("keeps non-string values as JSON through an edit", () => {
    const fields = toFields({ user: "app", port: 5432, config: { tls: true }, empty: "" });
    expect(fields.map((f) => f.json)).toEqual([false, true, true, false]);
    fields[1]!.text = "5433";
    expect(fromFields(fields)).toEqual({ user: "app", port: 5433, config: { tls: true }, empty: "" });
  });

  test("a JSON-looking string stays a string", () => {
    expect(fromFields([{ key: "n", text: "42", json: false }])).toEqual({ n: "42" });
  });

  test("refuses fields it can't save", () => {
    expect(() => fromFields([{ key: " ", text: "x", json: false }])).toThrow("Every value needs a key.");
    expect(() =>
      fromFields([
        { key: "a", text: "1", json: false },
        { key: "a ", text: "2", json: false },
      ]),
    ).toThrow('The key "a" is there twice.');
    expect(() => fromFields([{ key: "c", text: "{", json: true }])).toThrow('The value of "c" is not valid JSON.');
    expect(() => fromFields([{ key: "", text: "", json: false }])).toThrow("Add at least one key.");
  });

  test("checks new secret names", () => {
    expect(secretName(" /db/password ")).toBe("db/password");
    expect(() => secretName("db/")).toThrow();
    expect(() => secretName("db//x")).toThrow();
    expect(() => secretName("../x")).toThrow();
  });

  test("explains a check-and-set conflict", () => {
    expect(() =>
      parseReply({ status: 400, body: '{"errors":["check-and-set parameter did not match the current version"]}' }),
    ).toThrow(/Someone changed this secret/);
  });
});

describe("deleting", () => {
  test("soft-deletes or destroys KV v2 and removes KV v1", () => {
    const v2 = { path: "secret/", version: 2 as const, description: "" };
    const v1 = { path: "kv/", version: 1 as const, description: "" };
    expect(kvDeletePath(v2, "apps/db", "latest")).toBe("secret/data/apps/db");
    expect(kvDeletePath(v2, "apps/db", "all")).toBe("secret/metadata/apps/db");
    expect(kvUndeletePath(v2, "apps/db")).toBe("secret/undelete/apps/db");
    expect(kvDeletePath(v1, "apps/db", "all")).toBe("kv/apps/db");
  });
});

describe("reading deleted versions", () => {
  test("a KV v2 404 with metadata is a deleted version, a bare 404 stays an error", async () => {
    const deleted = '{"data":{"data":null,"metadata":{"version":3,"deletion_time":"2026-11-26T15:08:13Z"}}}';
    const secret = await readSecret(Promise.resolve().then(() => parseReply({ status: 404, body: deleted })), 2);
    expect(secret).toMatchObject({ deleted: true, version: 3, values: null });
    await expect(readSecret(Promise.resolve().then(() => parseReply({ status: 404, body: '{"errors":[]}' })), 2)).rejects.toThrow("Not found.");
  });
});

describe("missing mounts", () => {
  test("a route-not-found 404 means the mount doesn't exist, a plain 404 doesn't", () => {
    const missing = (() => {
      try {
        parseReply({ status: 404, body: '{"errors":["no handler for route \\"demo/data/hi\\". route entry not found."]}' });
      } catch (error) {
        return error;
      }
    })();
    expect(isMissingMount(missing)).toBe(true);
    expect((missing as Error).message).toBe("No secret engine is mounted at this path.");
    const plain = (() => {
      try {
        parseReply({ status: 404, body: '{"errors":[]}' });
      } catch (error) {
        return error;
      }
    })();
    expect(isMissingMount(plain)).toBe(false);
  });
});

describe("versions and metadata", () => {
  test("reads a secret's history newest first, with deleted and destroyed versions", () => {
    const metadata = parseMetadata({
      data: {
        current_version: 10,
        max_versions: 5,
        cas_required: true,
        delete_version_after: "720h0m0s",
        custom_metadata: { owner: "jakob" },
        versions: {
          "2": { created_time: "2026-01-02T00:00:00Z", deletion_time: "", destroyed: true },
          "10": { created_time: "2026-01-10T00:00:00Z", deletion_time: "2026-01-11T00:00:00Z", destroyed: false },
          "9": { created_time: "2026-01-09T00:00:00Z", deletion_time: "", destroyed: false },
        },
      },
    });
    // Numeric order, not string order: 10 comes before 9.
    expect(metadata.versions.map((v) => [v.version, v.deleted, v.destroyed])).toEqual([
      [10, true, false],
      [9, false, false],
      [2, false, true],
    ]);
    expect(metadata).toMatchObject({ currentVersion: 10, maxVersions: 5, casRequired: true, customMetadata: { owner: "jakob" } });
    expect(parseMetadata({ data: { custom_metadata: null } }).customMetadata).toEqual({});
  });

  test("acts on chosen versions through their own paths", () => {
    const v2 = { path: "secret/", version: 2 as const, description: "" };
    expect(kvVersionsPath(v2, "a/b", "destroy")).toBe("secret/destroy/a/b");
    expect(kvVersionsPath(v2, "a/b", "delete")).toBe("secret/delete/a/b");
  });

  test("says Never for a zero duration only", () => {
    expect(formatDuration("0s")).toBe("Never");
    expect(formatDuration("")).toBe("Never");
    expect(formatDuration("720h0m0s")).toBe("720h0m0s");
    expect(formatDuration("10s")).toBe("10s");
  });
});

describe("account", () => {
  test("finds the login mount and username in a token's path", () => {
    expect(loginFromTokenPath("auth/userpass/login/jakob")).toEqual({ mount: "userpass", username: "jakob" });
    expect(loginFromTokenPath("auth/team/userpass/login/j.k")).toEqual({ mount: "team/userpass", username: "j.k" });
    expect(loginFromTokenPath("auth/token/create")).toBeNull();
    expect(loginFromTokenPath("auth/approle/login")).toBeNull();
  });

  test("generates passwords from the whole alphabet without bias", () => {
    // Bytes at or above the cutoff (256 - 256 % 66 = 198) are skipped instead of wrapping around.
    let call = 0;
    const fake = (bytes: Uint8Array) => {
      bytes.fill(call++ === 0 ? 250 : 0);
      bytes[0] = 65;
      return bytes;
    };
    const fixed = generatePassword(4, fake);
    expect(fixed).toBe("==AA");
    const real = generatePassword(64);
    expect(real).toHaveLength(64);
    expect(real).toMatch(/^[A-Za-z0-9\-_.!@#%+=]+$/);
    expect(new Set(generatePassword(4000)).size).toBe(66);
  });
});

describe("openbao:// links", () => {
  test("opens a folder, a secret or a key, with or without the // form", () => {
    expect(parseLink("openbao://open?path=secret/apps/")).toEqual({ action: "open", path: "secret/apps/", mount: undefined, version: undefined, server: undefined, namespace: undefined, key: undefined });
    const key = parseLink("openbao:open?mount=/kv/&path=db/creds&key=password&kv=1");
    expect(key).toMatchObject({ action: "open", mount: "kv/", path: "db/creds", key: "password", version: 1 });
  });

  test("collects write keys in order, with prefilled and generated values", () => {
    const link = parseLink(
      "openbao://write?path=secret/apps/db&prefill.username=app%20user&key=password&generate.token=40&generate.salt&mode=create&note=For%20the%20API",
    );
    if (link.action !== "write") throw new Error("expected a write link");
    expect(link.fields).toEqual([
      { key: "username", value: "app user" },
      { key: "password" },
      { key: "token", generate: 40 },
      { key: "salt", generate: 32 },
    ]);
    expect(link.mode).toBe("create");
    expect(link.note).toBe("For the API");
    expect(parseLink("openbao://write?path=a/b&key=x")).toMatchObject({ mode: "any" });
  });

  test("a prefill and key for the same name are one field", () => {
    const link = parseLink("openbao://write?path=a/b&key=user&prefill.user=bob");
    expect(link.action === "write" && link.fields).toEqual([{ key: "user", value: "bob" }]);
  });

  test("reads delete links for a secret or one version", () => {
    expect(parseLink("openbao://delete?server=bao.example.com:8200&path=secret/apps/db&note=Old%20creds")).toMatchObject({
      action: "delete",
      path: "secret/apps/db",
      server: "bao.example.com:8200",
      secretVersion: undefined,
      note: "Old creds",
    });
    expect(parseLink("openbao://delete?mount=secret&path=apps/db&version=3")).toMatchObject({ action: "delete", mount: "secret/", path: "apps/db", secretVersion: 3 });
    // A delete link without key deletes the secret, so it must not carry an (empty) key list.
    expect(parseLink("openbao://delete?path=secret/apps/db")).not.toHaveProperty("keys");
  });

  test("reads delete links that name keys to remove, in the link's order", () => {
    expect(parseLink("openbao://delete?mount=secret&kv=2&path=apps/db&key=B_TOKEN&key=%20A_KEY%20&note=Unused")).toMatchObject({
      action: "delete",
      path: "apps/db",
      keys: ["B_TOKEN", "A_KEY"],
      secretVersion: undefined,
      note: "Unused",
    });
  });

  test("refuses links that are wrong or ambiguous", () => {
    const fails = (url: string, text: RegExp) => expect(() => parseLink(url)).toThrow(text);
    fails("https://example.com/open?path=a", /openbao:\/\//);
    fails("openbao://remove?path=a/b", /Unknown link action/);
    fails("openbao://delete?path=secret/apps/", /not a folder/);
    fails("openbao://delete?mount=secret", /not a folder/);
    fails("openbao://delete?path=a/b&version=0", /version must/);
    fails("openbao://delete?path=a/b&version=2.5", /version must/);
    fails("openbao://delete?path=a/b&version=1&version=2", /more than once/);
    fails("openbao://delete?mount=kv&kv=1&path=a/b&version=2", /no versions/);
    fails("openbao://delete?path=a/b&key=x&key=x", /"x" more than once/);
    fails("openbao://delete?path=a/b&key=", /no name/);
    fails("openbao://delete?path=a/b&key=x&version=2", /can't name a version/);
    fails("openbao://delete?path=a/b&keys=x", /unknown parameter "keys"/);
    fails("openbao://delete?path=a/b&confirm=yes", /unknown parameter "confirm"/);
    fails("openbao://open", /needs a path/);
    fails("openbao://open?path=secret/../sys/x", /\.\./);
    fails("openbao://open?path=a/b&path=a/c", /more than once/);
    fails("openbao://open?path=a/b/&key=x", /folder can't name a key/);
    fails("openbao://write?path=secret/apps/", /not a folder/);
    fails("openbao://write?path=a/b", /at least one key/);
    fails("openbao://write?path=a/b&prefill.x=1&generate.x=20", /both/);
    fails("openbao://write?path=a/b&generate.x=4", /8 to 256/);
    fails("openbao://write?path=a/b&key=x&mode=replace", /mode must/);
    fails("openbao://write?path=a/b&key=x&value.x=1", /unknown parameter "value.x"/);
    fails("openbao://open?path=a&kv=3", /kv must/);
  });

  test("matches servers by host and port, not scheme or path", () => {
    expect(sameServer("bao.example.com:8200", "https://bao.example.com:8200")).toBe(true);
    expect(sameServer("https://BAO.example.com:8200/ui", "https://bao.example.com:8200")).toBe(true);
    expect(sameServer("bao.example.com", "https://bao.example.com:8200")).toBe(false);
    expect(sameServer("evil.example.com", "https://bao.example.com")).toBe(false);
  });

  test("finds the longest mount a path is in", () => {
    const mounts = [
      { path: "secret/", version: 2 as const, description: "" },
      { path: "secret/team/", version: 1 as const, description: "" },
      { path: "secrets/", version: 2 as const, description: "" },
    ];
    expect(mountFor(mounts, "secret/team/db")?.path).toBe("secret/team/");
    expect(mountFor(mounts, "secret/teams/db")?.path).toBe("secret/");
    expect(mountFor(mounts, "secrets")?.path).toBe("secrets/");
    expect(mountFor(mounts, "other/x")).toBeUndefined();
  });
});

describe("times", () => {
  test("counts calendar days, not 24-hour spans", () => {
    const now = new Date(2026, 10, 28, 0, 30);
    expect(formatWhen(new Date(2026, 10, 28, 0, 5), now, "en-GB")).toBe("today, 00:05");
    expect(formatWhen(new Date(2026, 10, 27, 23, 50), now, "en-GB")).toBe("yesterday, 23:50");
    expect(formatWhen(new Date(2026, 10, 22, 12, 0), now, "en-GB")).toBe("6 days ago");
    expect(formatWhen(new Date(2026, 10, 21, 12, 0), now, "en-GB")).toBe("21 Nov");
    expect(formatWhen(new Date(2025, 11, 30, 12, 0), now, "en-GB")).toBe("30 Dec 2025");
    expect(formatWhen("not a date", now)).toBe("");
  });
});

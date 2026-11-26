import { describe, expect, test } from "bun:test";
import {
  apiUrl,
  BaoError,
  fromFields,
  isMissingMount,
  kvDeletePath,
  kvPath,
  kvUndeletePath,
  normalizeAddress,
  parseKeys,
  parseMounts,
  parseReply,
  parseSecret,
  readSecret,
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
    expect(apiUrl("https://bao", "secret/data/a b/c?d", false)).toBe("https://bao/v1/secret/data/a%20b/c%3Fd");
    expect(apiUrl("https://bao", "secret/metadata/x/", true)).toBe("https://bao/v1/secret/metadata/x/?list=true");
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

  test("keeps only KV mounts and reads their version", () => {
    const mounts = parseMounts({
      data: {
        secret: {
          "secret/": { type: "kv", options: { version: "2" }, description: "key/value secret storage" },
          "cubbyhole/": { type: "cubbyhole" },
          "legacy/": { type: "kv", options: null },
        },
      },
    });
    expect(mounts.map((m) => [m.path, m.version])).toEqual([
      ["legacy/", 1],
      ["secret/", 2],
    ]);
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

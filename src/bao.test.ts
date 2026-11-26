import { describe, expect, test } from "bun:test";
import { apiUrl, BaoError, kvPath, normalizeAddress, parseKeys, parseMounts, parseReply, parseSecret } from "./bao";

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

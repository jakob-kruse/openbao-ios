# openbao:// links

OpenBao for iOS (0.6 and later) opens `openbao://` links. An agent or a script can send one to show a folder, a secret or one key, or to ask the person for values and save them at a given path. Tapping the link opens the app. If the app isn't signed in or is locked, it opens the link after sign-in or Face ID.

There are two actions:

- `openbao://open?…` opens a folder, a secret, or a secret with one key highlighted (to Show or Copy it). It never changes anything.
- `openbao://write?…` opens a form for one secret. The form says which server, namespace and path it writes to and whether it creates the secret or updates an existing one. Nothing is saved until the person taps Create or Update.

## Parameters

Encode every value with URL encoding (`encodeURIComponent`). Spaces become `%20` and `/` may stay as it is.

| Parameter | Actions | Meaning |
|---|---|---|
| `path` | both | Required. The full path including the mount, such as `secret/apps/db/creds`. A trailing `/` means a folder (`open` only). `.`, `..` and empty segments are refused. |
| `mount` | both | Optional. The mount, such as `secret`. `path` is then relative to it. Without `mount`, the app asks the server which mount `path` is in, which works with nested mounts too. |
| `kv` | both | Optional, `1` or `2`. With `mount`, it skips the lookup. Normally leave it out. |
| `server` | both | Optional. The server's host and port, such as `bao.example.com:8200` (a full address also works). If it doesn't match the signed-in server, the app refuses the link. Set it whenever you know it. |
| `namespace` | both | Optional. The namespace the link is for. When it's given and differs from the session's namespace, the app refuses the link. Leave it out to use whatever namespace the app is signed in to. |
| `key` | both | `open`: the key to highlight. `write`: a key the person types or pastes. Repeat it for several keys. |
| `prefill.<key>=<value>` | write | A key with a value the person can check and change. **Only for values that aren't secret** (usernames, hosts, ports, URLs). |
| `generate.<key>=<length>` | write | A key whose value is a random password generated on the device (8 to 256 characters, 32 when the length is empty). The person can regenerate or replace it. |
| `mode` | write | `any` (default): create, or update when the secret exists. `create`: refuse when it exists. `update`: refuse when it doesn't exist. |
| `note` | write | Optional short text shown above the form, such as what the secret is for. The app shows it as the link's text, not something it checked. |

The form lists the keys in the order the link names them. Unknown parameters and the same parameter twice make the app refuse the link, so a typo doesn't go unnoticed.

## What saving does

- **Create**: writes the keys from the form. On KV v2 it uses check-and-set `cas=0`, so it never replaces a secret someone created meanwhile. On KV v1 it checks again right before writing.
- **Update**: keeps the secret's other keys and replaces or adds only the keys in the link. The form lists the keys that stay. On KV v2 it writes a new version with check-and-set against the version the form read, so nothing someone wrote meanwhile is overwritten (the app asks to open the link again). On KV v1, which has no history, the form says that saving replaces the secret.
- After saving, the app shows the secret.

The link can't delete anything, can't remove keys, and can't write outside the one secret at `path`. The person's token decides what's allowed, as everywhere else in the app.

## Safety rules for agents

- Never put a secret value in a link. Links end up in chat logs, clipboard history and browser history. Use `key=` for values the person types and `generate.` for random ones; `prefill.` only for values that may be public.
- Set `server` (and `namespace` if one is used) so a link can't write to the wrong server.
- Use `mode=create` for a new secret and `mode=update` for changing one you know exists, so a wrong path fails instead of doing the other thing.
- Tell the person what the link does in the same message. The app shows it again before saving.

## Examples

Ask for a database password, with the username prefilled and a generated API key, for a new secret:

```
openbao://write?server=bao.example.com:8200&path=secret/apps/billing/db&mode=create&prefill.username=billing&key=password&generate.api_key=40&note=Credentials%20for%20the%20billing%20service
```

Rotate one key in an existing secret and keep the others:

```
openbao://write?server=bao.example.com:8200&path=secret/apps/billing/db&mode=update&key=password
```

Open a secret with the key to copy highlighted:

```
openbao://open?server=bao.example.com:8200&path=secret/apps/billing/db&key=password
```

Open a folder:

```
openbao://open?path=secret/apps/billing/
```

Build a link in a shell (here with `jq` for the encoding):

```sh
enc() { jq -rn --arg v "$1" '$v|@uri'; }
echo "openbao://write?server=$(enc bao.example.com:8200)&path=secret/apps/billing/db&mode=create&key=password&note=$(enc 'DB password for billing')"
```

`@uri` also encodes `/` and `:`, which the app reads the same way.

## Trying links

- On a device or the Simulator: `xcrun simctl openurl booted 'openbao://open?path=secret/'`, or tap the link in Notes or Messages.
- In the browser UI (`bun run dev`): `http://localhost:5173/?link=` followed by the URL-encoded link.

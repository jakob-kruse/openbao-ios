# openbao:// links

OpenBao for iOS (0.6 and later) and the macOS and Windows apps open `openbao://` links. An agent or a script can send one to show a folder, a secret or one key, to ask the person for values and save them at a given path, (0.7 and later) to ask the person to delete a secret or one version, or (0.11 and later) to delete one or more keys from a secret. Tapping the link opens the app. If the app isn't signed in or is locked, it opens the link after sign-in or Face ID.

## https links

Many chat apps, including Amp, don't make `openbao://` links tappable. Every link also works as an https link on `openbao.j4k4.dev`: replace `openbao://` with `https://openbao.j4k4.dev/`, such as `https://openbao.j4k4.dev/open?path=secret/`. Send this form in chats. With the app installed (0.8 and later), iOS opens the app directly (universal link). Otherwise, and always on macOS and Windows, the page forwards to the `openbao://` link and shows a button for it. The page is a Cloudflare Worker (`links/worker.js`) that stores and logs nothing; it also serves the `apple-app-site-association` file.

There are three actions:

- `openbao://open?…` opens a folder, a secret, or a secret with one key highlighted (to Show or Copy it). It never changes anything.
- `openbao://write?…` opens a form for one secret. The form says which server, namespace and path it writes to and whether it creates the secret or updates an existing one. Nothing is saved until the person taps Create or Update.
- `openbao://delete?…` opens the same delete confirmation as Delete… on a secret, for the whole secret or, with `version`, for one KV v2 version. The screen says that a link asks for it and shows the server, namespace, path, version and engine. Nothing is deleted until the person taps a delete button there; a permanent delete also asks a second time ("Are you really sure?") before anything is deleted. With `key`, it instead asks to delete those keys from the secret and keep the rest (see What deleting keys does).

## Parameters

Encode every value with URL encoding (`encodeURIComponent`). Spaces become `%20` and `/` may stay as it is.

| Parameter | Actions | Meaning |
|---|---|---|
| `path` | all | Required. The full path including the mount, such as `secret/apps/db/creds`. A trailing `/` means a folder (`open` only). `.`, `..` and empty segments are refused. |
| `mount` | all | Optional. The mount, such as `secret`. `path` is then relative to it. Without `mount`, the app asks the server which mount `path` is in, which works with nested mounts too. |
| `kv` | all | Optional, `1` or `2`. With `mount`, it skips the lookup. Set both when you know the mount, so the link doesn't depend on the lookup. |
| `server` | all | Optional. The server's host and port, such as `bao.example.com:8200` (a full address also works). If it doesn't match the signed-in server, the app refuses the link. Set it whenever you know it. |
| `namespace` | all | Optional. The namespace the link is for. When it's given and differs from the session's namespace, the app refuses the link. Leave it out to use whatever namespace the app is signed in to. |
| `key` | open, write, delete | `open`: the key to highlight. `write`: a key the person types or pastes. `delete`: a key to remove from the secret. For write and delete, repeat it for several keys. |
| `prefill.<key>=<value>` | write | A key with a value the person can check and change. **Only for values that aren't secret** (usernames, hosts, ports, URLs). |
| `generate.<key>=<length>` | write | A key whose value is a random password generated on the device (8 to 256 characters, 32 when the length is empty). The person can regenerate or replace it. |
| `mode` | write | `any` (default): create, or update when the secret exists. `create`: refuse when it exists. `update`: refuse when it doesn't exist. |
| `version` | delete | Optional. One KV v2 version to delete, such as `3`. Without it, the confirmation offers to delete the latest version (recoverable) or all versions (permanent). Refused on KV v1, which has no versions, and together with `key`. |
| `note` | write, delete | Optional short text shown above the form or confirmation, such as what the secret is for or why it should go. The app shows it as the link's text, not something it checked. |

The form lists the keys in the order the link names them. Unknown parameters, the same parameter twice (other than `key`) and the same key twice make the app refuse the link, so a typo doesn't go unnoticed.

## What saving does

- **Create**: writes the keys from the form. On KV v2 it uses check-and-set `cas=0`, so it never replaces a secret someone created meanwhile. On KV v1 it checks again right before writing.
- **Update**: keeps the secret's other keys and replaces or adds only the keys in the link. The form lists the keys that stay. On KV v2 it writes a new version with check-and-set against the version the form read, so nothing someone wrote meanwhile is overwritten (the app asks to open the link again). On KV v1, which has no history, the form says that saving replaces the secret.
- After saving, the app shows the secret.

A write link can't delete anything, can't remove keys, and can't write outside the one secret at `path`. The person's token decides what's allowed, as everywhere else in the app.

## What deleting does

A delete link only opens the confirmation; the person chooses there, exactly as when they tap Delete… in the app:

- **Without `version`, KV v2**: *Delete version N* hides the latest version N (it can be restored from the secret's screen), or *Delete all versions permanently* removes the secret and its history after the person confirms a second time ("Are you really sure?"). The soft delete names version N, so a version written after the screen opened isn't touched.
- **With `version`, KV v2**: *Delete version N* hides that version (restorable), or *Destroy version N permanently* destroys its data after the person confirms a second time. Other versions stay.
- **KV v1**: *Delete permanently*, after the person confirms a second time.

The app refuses the link without deleting anything when the server or namespace doesn't match, when nothing is at `path`, when the version doesn't exist, or when it is already destroyed. Back leaves everything as it was. After a delete, the app shows the secret (or version) for a recoverable delete. After a permanent delete it shows the nearest folder above that still has something in it, because folders that held only this secret are gone with it.

## What deleting keys does

A delete link with one or more `key=` parameters opens a confirmation that lists exactly the keys it deletes and the keys that stay. Nothing changes until the person taps *Delete N keys*. Then the app writes the secret again without those keys:

- **KV v2**: a new version, with check-and-set against the version the screen read, so a version written meanwhile is never overwritten (the app asks to open the link again). The previous version still holds the deleted keys and can be restored from Version history; nothing is destroyed.
- **KV v1**: the secret is replaced without the keys. There is no history, so the app asks a second time first.

The app refuses the link without changing anything when nothing is at `path`, when the latest version is deleted, when any named key isn't in the secret (it lists them), or when the link names every key of the secret (use a delete link without `key` to delete the whole secret). After deleting, the app shows the secret.

## Safety rules for agents

- Never put a secret value in a link. Links end up in chat logs, clipboard history and browser history. Use `key=` for values the person types and `generate.` for random ones; `prefill.` only for values that may be public.
- Set `server` (and `namespace` if one is used) so a link can't write to the wrong server.
- Use `mode=create` for a new secret and `mode=update` for changing one you know exists, so a wrong path fails instead of doing the other thing.
- Tell the person what the link does in the same message. The app shows it again before saving or deleting.
- For a delete, name the `version` when you mean one version, or the `key`s when only some keys should go, and say in `note` why.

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

Ask to delete one leaked version of a secret:

```
openbao://delete?server=bao.example.com:8200&path=secret/apps/billing/db&version=2&note=Version%202%20has%20the%20leaked%20password
```

Ask to delete two keys from a secret and keep the others:

```
openbao://delete?server=bao.example.com:8200&mount=secret&kv=2&path=apps/billing/db&key=old_password&key=legacy_api_key&note=Replaced%20by%20the%20new%20credentials
```

Ask to delete a secret that is no longer used:

```
openbao://delete?server=bao.example.com:8200&path=secret/apps/old-service/api&note=old-service%20was%20shut%20down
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

- On a device or the Simulator: `xcrun simctl openurl booted 'openbao://open?path=secret/'`, or tap the link in Notes or Messages. https links: `xcrun simctl openurl booted 'https://openbao.j4k4.dev/open?path=secret/'`.
- In the browser UI (`bun run dev`): `http://localhost:5173/?link=` followed by the URL-encoded link.

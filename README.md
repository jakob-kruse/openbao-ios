# OpenBao

A client for [OpenBao](https://openbao.org) (and HashiCorp Vault) servers on iPhone, iPad, macOS and Windows. It uses the same stack as Crow for iOS: a [Tauri 2](https://v2.tauri.app) shell that runs a small Vite + TypeScript web UI (`src/`) in the system web view (WKWebView, WebView2), with a Rust core (`src-tauri/`). The app is bundle ID `dev.j4k4.openbao`, team `5UY97HW88N`, and needs iOS 18 or later on iPhone and iPad.

<p>
  <img src="docs/screenshots/sign-in.png" width="200" alt="Sign in with a username and password">
  <img src="docs/screenshots/engines.png" width="200" alt="The secret engines the token can see">
  <img src="docs/screenshots/secret.png" width="200" alt="A KV v2 secret with masked values">
  <img src="docs/screenshots/history.png" width="200" alt="A secret's version history">
</p>

## What it does (0.11.0)

- Four tabs: Secrets, Policies, Tools and Account, each with its own navigation stack. Each screen's main action (New secret, Edit, Save, +) sits at the top right; other actions are rows, and destructive ones are red rows that ask first. Sign out is on the Account tab and asks before revoking the token. The accent is the icon's teal; icons are a small set of inline SVG line icons in `src/icons.ts` (based on Lucide).
- Connect to a server by address, with an optional namespace.
- Sign in with a token, or with a username and password through a userpass or LDAP auth mount (the mount path can be changed). When the server enforces login MFA, such as TOTP, the app asks for the code.
- See the token's name, policies and remaining TTL.
- Browse the KV mounts the token can see (from `sys/internal/ui/mounts`), or open a mount by path when the token can't list mounts. KV v1 and v2 both work.
- Browse folders and read secrets. Values are masked until you tap the eye; the copy button (or tapping the row) puts one on the clipboard. KV v2 shows the version and when it was written, and says when the latest version is deleted.
- The session (address, namespace, token) is kept in the iOS Keychain, so the app stays signed in. Sign out deletes it and revokes tokens the app got from a password login; a pasted token stays valid. When the token expires or is revoked, the app asks to sign in again.
- Stay signed in with Face ID (a switch when signing in, on by default when the device has Face ID or Touch ID). The Keychain item then needs Face ID, or the passcode as a fallback, to read; it never leaves the device and is deleted when the passcode is removed. The app asks for Face ID when it starts and when it comes back after more than a minute in the background, and covers its screen while in the background. A token from a password login is renewed right after sign-in and at each unlock with a large increment, which the server caps at the token's maximum TTL, so the session lasts until that maximum (`token_max_ttl` / `token_explicit_max_ttl` of the auth mount or user) instead of the shorter default TTL. After that the app asks to sign in again and fills in the method, mount and username. To stay signed in longer, give the server a token role `openbao-ios` that issues periodic tokens, such as `bao write auth/token/roles/openbao-ios allowed_policies=<your policies> orphan=true renewable=true token_period=168h`: with Face ID on, the app then swaps the password login's token for one from this role (with the login token's policies) and revokes the login token. Each unlock renews it for another period, so Face ID is enough as long as the app is opened within the period. Sign out revokes it. Without the role, or without permission to use it, the app keeps the login token.

- Create a secret in a folder (New secret; the name may contain folders, such as `db/password`) and edit a secret's keys and values (Edit). KV v2 writes use check-and-set: a new secret never replaces an existing one, and an edit fails instead of overwriting a version someone wrote after you opened the secret. On KV v1, which has no history, the app checks that a new name is free first, and saving an edit replaces the secret. Values that aren't strings (numbers, objects) are edited as JSON.

- Delete a secret (Delete… on a secret). On KV v2 you can delete only the latest version, which hides it and can be restored from the secret's screen, or delete all versions permanently, which asks a second time ("Are you really sure?") before it deletes. On KV v1, which has no history, deleting is permanent and also asks a second time. After a permanent delete, the app opens the nearest folder that still has something in it, since folders that held only that secret disappear with it.
- Opening a path where nothing is mounted (for example through "Open a mount by path") says so and offers to create a KV mount there, after a confirmation. This needs a token allowed to update `sys/mounts`.

- Lists every secret engine the token can see. KV v1, KV v2 and cubbyhole open as folders; other engines (transit, PKI, …) show their settings. Enable a secret engine (KV v2, KV v1, transit, TOTP, PKI, SSH, database or another type) at a path with a description, change an engine's description and, for KV v2, its versions to keep, auto-delete and check-and-set, and disable an engine after typing its path.
- KV v2 history: Version history lists every version with its state (current, deleted, destroyed). An older version can be opened, restored as a new current version, deleted, restored or destroyed (after a second confirmation). Secret settings edits a secret's versions to keep, auto-delete, check-and-set and custom metadata.
- Share a secret, or any value under Tools, through response wrapping: the app returns a single-use wrapping token that expires. Tools also unwraps and looks up wrapping tokens, gets random bytes and SHA-2/SHA-3 hashes from the server, and generates passwords on the device (also in the secret editor, the regenerate button on empty or secret-looking values, with Undo).
- Policies: list, read, create, edit and delete ACL policies (root is read-only, default can't be deleted).
- Token & account: the token's details, renew it, copy its accessor, create a child token with chosen policies, TTL and number of uses, and change the own password after a userpass login (needs update on `auth/<mount>/users/<name>/password`).
- Long lists have a filter field.
- `openbao://` links ([docs/deep-links.md](docs/deep-links.md)) open a folder, a secret or one key of a secret, or open a form that asks for values (typed, prefilled with non-secret values, or generated on the device) and creates or updates one secret. The form shows the server, path and engine, whether it creates or updates (and which keys stay), and saves only when you tap the button. A delete link opens the delete confirmation for a secret or one KV v2 version and says a link asked for it; nothing is deleted until you confirm there. A delete link that names keys lists exactly those keys and the keys that stay, and on confirmation writes a new version without them (check-and-set), so the previous version still has them. Agents can send such links instead of asking you to type paths. Each link also works as `https://openbao.j4k4.dev/<action>?…`, which chats make tappable: a universal link that opens the app directly, with a forwarding page (`links/worker.js`, a Cloudflare Worker) as fallback.

Not in this version: using transit, PKI, TOTP or other non-KV engines, managing auth methods, entities and groups, leases, and OIDC, AppRole or certificate login.

## How it is built

- `src/bao.ts` has the pure parts of the OpenBao API (addresses, KV paths, parsing replies and errors), tested in `src/bao.test.ts` (`bun test`). `src/main.ts` is the UI.
- Requests go through the Rust command `bao_request` (`src-tauri/src/lib.rs`, reqwest with the system TLS), because OpenBao doesn't send CORS headers for the app's origin. In a plain browser (`bun run dev`) the UI uses `fetch` and keeps the session in `sessionStorage`, which needs CORS enabled on the server.
- `save_session`, `load_session` and `clear_session` keep the session in the Keychain (`security-framework`); with Face ID on, the item has a user-presence access control, so reading it shows the Face ID prompt (off the main thread). `biometry` reports Face ID, Touch ID or Optic ID through LocalAuthentication. The iOS Simulator returns such items without a prompt, so check Face ID on a device.
- iOS hands `openbao://` links to a running app as `RunEvent::Opened`. Universal links arrive the same way. tao doesn't report a link that launches the app (it comes in the scene's connection options), so `gen/apple/Sources/openbao/main.mm` wraps tao's `scene:willConnectToSession:options:` and passes those links to `openbao_open_url` in `lib.rs`. `lib.rs` keeps the links until the web view takes them with `take_links` (after a `links` event). Regenerating the Xcode project with `tauri ios init` would drop the `main.mm` change. On macOS and Windows, `tauri-plugin-deep-link` registers the `openbao` scheme (in `tauri.macos.conf.json` and `tauri.windows.conf.json`) and hands links to the same `keep_link`; on Windows, `tauri-plugin-single-instance` passes a link from the second instance Windows starts to the open window. `parseLink` in `bao.ts` checks the link, `renderLink` in `main.ts` finds the mount and shows the screen.
- `src-tauri/Info.ios.plist` adds the `openbao` URL scheme, `ITSAppUsesNonExemptEncryption: false` (TestFlight's export compliance question), the Face ID usage text and allows plain HTTP to local network addresses.
- `src-tauri/gen/apple` is the Xcode project `tauri ios init` generated, committed so builds are reproducible. `app-icon.png` is the icon source: `bun run tauri icon app-icon.png`, then delete everything it adds under `src-tauri/icons` except `icon.png`, and remove the alpha channel the App Store refuses: `for f in src-tauri/gen/apple/Assets.xcassets/AppIcon.appiconset/*.png; do magick "$f" -background '#14213d' -alpha remove -alpha off "PNG24:$f"; done`.

To try the UI locally against a dev server: `bao server -dev -dev-root-token-id=root`, enable CORS (`bao write sys/config/cors enabled=true allowed_origins='*' allowed_headers='X-Vault-Request,X-Vault-Token,X-Vault-Namespace,X-Vault-Wrap-TTL,Content-Type'`), then `bun run dev` and sign in to `http://127.0.0.1:8200` with the token `root`.

## macOS and Windows

The same app also builds for the desktop. Pushing a tag `desktop-v<version>` runs `.github/workflows/desktop-release.yml`, which builds a universal macOS `.dmg` and Windows `.msi` and `-setup.exe` installers and publishes them as a GitHub release. The builds aren't code signed, so macOS and Windows warn before the first launch. On macOS the session stays in the login Keychain (without Face ID); on Windows it is kept only while the app runs. Both register `openbao://`, so links open the app, and an open window takes the link. https links on `openbao.j4k4.dev` open a browser tab first, which forwards to the app.

## TestFlight

Builds run on an Amp Mac satellite, like Crow's satellite fallback (Xcode Cloud isn't set up for this repository):

1. `mac_sidecar start` (installs the App Store Connect key; otherwise `mac_sidecar signing`).
2. One `mac_shell` with a long timeout: `scripts/testflight <version> <build>`, such as `scripts/testflight 0.1.0 $(git rev-list --count HEAD)` run with the number from the orb. The build number is the commit count of the released commit, and Apple takes each one only once.
3. `mac_sidecar stop`.
4. Once App Store Connect has processed the build, add it to the internal group "Team" and set What to Test with the `app_store_connect` tool.

Signing uses Xcode's automatic signing with the Admin API key, and `manageAppVersionAndBuildNumber` is off in `ExportOptions.plist`, so the export never changes the build number. Tag each published version as `ios-v<version>`.

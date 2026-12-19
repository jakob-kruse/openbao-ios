use std::time::Duration;

use serde::Serialize;

/// The app talks to OpenBao from Rust rather than from the web view, because
/// OpenBao servers do not send CORS headers for the app's origin.
#[derive(Serialize)]
pub struct Reply {
    status: u16,
    body: String,
}

#[tauri::command]
async fn bao_request(
    method: String,
    url: String,
    token: Option<String>,
    namespace: Option<String>,
    body: Option<String>,
    wrap_ttl: Option<String>,
) -> Result<Reply, String> {
    let method = reqwest::Method::from_bytes(method.as_bytes()).map_err(|error| error.to_string())?;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()
        .map_err(|error| error.to_string())?;
    let mut request = client.request(method, &url).header("X-Vault-Request", "true");
    if let Some(token) = token.filter(|token| !token.is_empty()) {
        request = request.header("X-Vault-Token", token);
    }
    if let Some(namespace) = namespace.filter(|namespace| !namespace.is_empty()) {
        request = request.header("X-Vault-Namespace", namespace);
    }
    // Asks the server to wrap the reply in a single-use token (response wrapping).
    if let Some(ttl) = wrap_ttl.filter(|ttl| !ttl.is_empty()) {
        request = request.header("X-Vault-Wrap-TTL", ttl);
    }
    if let Some(body) = body {
        request = request.header("Content-Type", "application/json").body(body);
    }
    let response = request.send().await.map_err(describe)?;
    let status = response.status().as_u16();
    let body = response.text().await.map_err(describe)?;
    Ok(Reply { status, body })
}

fn describe(error: reqwest::Error) -> String {
    use std::error::Error;
    let mut message = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        message.push_str(": ");
        message.push_str(&cause.to_string());
        source = cause.source();
    }
    message
}

/// The session (address, namespace and token as JSON) lives in the Keychain.
/// With Face ID on, the Keychain item needs Face ID (or the passcode) to read,
/// so iOS shows the prompt when the app loads it.
mod session {
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    mod store {
        use security_framework::access_control::{ProtectionMode, SecAccessControl};
        use security_framework::passwords::{
            delete_generic_password, generic_password, set_generic_password_options,
            AccessControlOptions, PasswordOptions,
        };

        const SERVICE: &str = "dev.j4k4.openbao";
        const ACCOUNT: &str = "session";
        const NOT_FOUND: i32 = -25300;
        const USER_CANCELED: i32 = -128;
        // Face ID can't be shown yet, such as while the app is still coming to the foreground.
        const INTERACTION_NOT_ALLOWED: i32 = -25308;

        pub fn save(text: &str, face_id: bool) -> Result<(), String> {
            // An item with access control can't be updated without Face ID, so replace it.
            clear()?;
            let mut options = PasswordOptions::new_generic_password(SERVICE, ACCOUNT);
            if face_id {
                // Face ID, falling back to the passcode; never synced or restored to another device,
                // and gone when the passcode is removed.
                let access = SecAccessControl::create_with_protection(
                    Some(ProtectionMode::AccessibleWhenPasscodeSetThisDeviceOnly),
                    AccessControlOptions::USER_PRESENCE.bits(),
                )
                .map_err(|error| error.to_string())?;
                options.set_access_control(access);
            }
            set_generic_password_options(text.as_bytes(), options).map_err(|error| error.to_string())
        }

        pub fn load() -> Result<Option<String>, String> {
            match generic_password(PasswordOptions::new_generic_password(SERVICE, ACCOUNT)) {
                Ok(bytes) => Ok(Some(String::from_utf8_lossy(&bytes).into_owned())),
                Err(error) if error.code() == NOT_FOUND => Ok(None),
                Err(error) if error.code() == USER_CANCELED || error.code() == INTERACTION_NOT_ALLOWED => {
                    Err("canceled".into())
                }
                Err(error) => Err(error.to_string()),
            }
        }

        pub fn clear() -> Result<(), String> {
            match delete_generic_password(SERVICE, ACCOUNT) {
                Err(error) if error.code() != NOT_FOUND => Err(error.to_string()),
                _ => Ok(()),
            }
        }
    }

    // Other platforms only keep the session while the app runs.
    #[cfg(not(any(target_os = "ios", target_os = "macos")))]
    mod store {
        use std::sync::Mutex;

        static SESSION: Mutex<Option<String>> = Mutex::new(None);

        pub fn save(text: &str, _face_id: bool) -> Result<(), String> {
            *SESSION.lock().unwrap() = Some(text.to_owned());
            Ok(())
        }

        pub fn load() -> Result<Option<String>, String> {
            Ok(SESSION.lock().unwrap().clone())
        }

        pub fn clear() -> Result<(), String> {
            *SESSION.lock().unwrap() = None;
            Ok(())
        }
    }

    // Reading a Face ID item blocks until the person answers the prompt, so the
    // Keychain is used off the main thread.
    async fn blocking<T: Send + 'static>(
        work: impl FnOnce() -> Result<T, String> + Send + 'static,
    ) -> Result<T, String> {
        tauri::async_runtime::spawn_blocking(work).await.map_err(|error| error.to_string())?
    }

    #[tauri::command]
    pub async fn save_session(session: String, face_id: bool) -> Result<(), String> {
        blocking(move || store::save(&session, face_id)).await
    }

    /// Fails with "canceled" when the person cancels Face ID.
    #[tauri::command]
    pub async fn load_session() -> Result<Option<String>, String> {
        blocking(store::load).await
    }

    /// "Face ID", "Touch ID" or "Optic ID" when the device can use it, otherwise null.
    #[tauri::command]
    pub fn biometry() -> Option<&'static str> {
        #[cfg(target_os = "ios")]
        unsafe {
            use objc2_local_authentication::{LABiometryType, LAContext, LAPolicy};
            let context = LAContext::new();
            if context
                .canEvaluatePolicy_error(LAPolicy::DeviceOwnerAuthenticationWithBiometrics)
                .is_err()
            {
                return None;
            }
            match context.biometryType() {
                LABiometryType::FaceID => Some("Face ID"),
                LABiometryType::TouchID => Some("Touch ID"),
                LABiometryType::OpticID => Some("Optic ID"),
                _ => None,
            }
        }
        #[cfg(not(target_os = "ios"))]
        None
    }

    #[tauri::command]
    pub fn clear_session() -> Result<(), String> {
        store::clear()
    }
}

/// openbao:// links iOS opened the app with, kept until the web view takes them,
/// so a link that launched the app isn't lost before the page listens for it.
static LINKS: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// Keeps openbao:// links and universal links (https://openbao.j4k4.dev/<action>?…), which
/// become the same openbao://<action>?… link.
fn keep_link(url: &str) {
    if url.starts_with("openbao:") {
        LINKS.lock().unwrap().push(url.to_owned());
    } else if let Some(rest) = url.strip_prefix("https://openbao.j4k4.dev/") {
        LINKS.lock().unwrap().push(format!("openbao://{rest}"));
    }
}

/// Called from main.mm with a link that launched the app, which tao doesn't report.
#[no_mangle]
pub extern "C" fn openbao_open_url(url: *const std::ffi::c_char) {
    if !url.is_null() {
        keep_link(&unsafe { std::ffi::CStr::from_ptr(url) }.to_string_lossy());
    }
}

#[tauri::command]
fn take_links() -> Vec<String> {
    std::mem::take(&mut *LINKS.lock().unwrap())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let builder = tauri::Builder::default();

    // On macOS and Windows, the deep-link plugin hands over openbao:// links (the scheme is in
    // tauri.macos.conf.json and tauri.windows.conf.json). Windows starts a second instance with
    // the link as its argument; single-instance passes it to the running one and closes it.
    #[cfg(any(target_os = "macos", windows))]
    let builder = builder
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            use tauri::Manager;
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.unminimize();
                let _ = window.set_focus();
            }
        }))
        .plugin(tauri_plugin_deep_link::init())
        .setup(|app| {
            use tauri::Emitter;
            use tauri_plugin_deep_link::DeepLinkExt;
            // A link that started the app on Windows arrived before this listener existed.
            for url in app.deep_link().get_current()?.unwrap_or_default() {
                keep_link(url.as_str());
            }
            let handle = app.handle().clone();
            app.deep_link().on_open_url(move |event| {
                for url in event.urls() {
                    keep_link(url.as_str());
                }
                let _ = handle.emit("links", ());
            });
            Ok(())
        });

    builder
        .invoke_handler(tauri::generate_handler![
            take_links,
            bao_request,
            session::save_session,
            session::load_session,
            session::clear_session,
            session::biometry
        ])
        .build(tauri::generate_context!())
        .expect("OpenBao could not start its window")
        .run(|_app, _event| {
            #[cfg(target_os = "ios")]
            if let tauri::RunEvent::Opened { urls } = _event {
                use tauri::Emitter;
                for url in &urls {
                    keep_link(url.as_str());
                }
                let _ = _app.emit("links", ());
            }
        });
}

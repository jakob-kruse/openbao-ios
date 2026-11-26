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
mod session {
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    mod store {
        use security_framework::passwords::{
            delete_generic_password, get_generic_password, set_generic_password,
        };

        const SERVICE: &str = "dev.j4k4.openbao";
        const ACCOUNT: &str = "session";
        const NOT_FOUND: i32 = -25300;

        pub fn save(text: &str) -> Result<(), String> {
            set_generic_password(SERVICE, ACCOUNT, text.as_bytes()).map_err(|error| error.to_string())
        }

        pub fn load() -> Result<Option<String>, String> {
            match get_generic_password(SERVICE, ACCOUNT) {
                Ok(bytes) => Ok(Some(String::from_utf8_lossy(&bytes).into_owned())),
                Err(error) if error.code() == NOT_FOUND => Ok(None),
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

        pub fn save(text: &str) -> Result<(), String> {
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

    #[tauri::command]
    pub fn save_session(session: String) -> Result<(), String> {
        store::save(&session)
    }

    #[tauri::command]
    pub fn load_session() -> Result<Option<String>, String> {
        store::load()
    }

    #[tauri::command]
    pub fn clear_session() -> Result<(), String> {
        store::clear()
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            bao_request,
            session::save_session,
            session::load_session,
            session::clear_session
        ])
        .run(tauri::generate_context!())
        .expect("OpenBao could not start its window");
}

//! GhostPrompt desktop app: window, tray and commands around the proxy.

pub mod body;
pub mod ca;
pub mod guard;
pub mod mock;
pub mod pdf;
pub mod proto;
pub mod proxy;
pub mod sql;
pub mod state;
pub mod stream;
pub mod system;
pub mod upload;
pub mod vault;

use ca::Ca;
use state::{Config, Record, Shared, Snapshot};
use std::{
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
};
use tauri::{
    AppHandle, Emitter, Manager, RunEvent, State, WindowEvent,
    async_runtime::spawn_blocking,
    menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
};
use tauri_plugin_notification::NotificationExt;
use vault::Held;

type Core<'a> = State<'a, Arc<Shared>>;

/// `%LOCALAPPDATA%\GhostPrompt` on Windows, `~/.ghostprompt` on a dev machine.
pub(crate) fn data_dir() -> PathBuf {
    match std::env::var_os("LOCALAPPDATA") {
        Some(base) => PathBuf::from(base).join("GhostPrompt"),
        None => PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".ghostprompt"),
    }
}

/// Undoes every change to the system. The Windows uninstaller runs this as `ghostprompt.exe --cleanup`.
pub fn cleanup() {
    let _ = system::set_pac(false);
    let _ = system::untrust_ca(&data_dir().join("certs"));
}

fn set_shield_state(state: &Shared, on: bool) -> Result<(), String> {
    if on && let Some(error) = state.proxy_error.lock().held().clone() {
        return Err(error);
    }
    // The PAC file must already list the hosts when Windows fetches it.
    let before = state.shield.swap(on, Relaxed);
    let result = system::set_pac(on);
    if result.is_err() && on {
        state.shield.store(before, Relaxed);
    }
    state.changed();
    result
}

#[tauri::command]
fn get_state(state: Core) -> Snapshot {
    state.snapshot()
}

#[tauri::command]
fn get_record(state: Core, id: u64) -> Option<Record> {
    state.record(id)
}

#[tauri::command]
fn set_shield(state: Core, on: bool) -> Result<(), String> {
    set_shield_state(&state, on)
}

#[tauri::command]
async fn set_ca_trust(state: Core<'_>, on: bool) -> Result<(), String> {
    let state = state.inner().clone();
    spawn_blocking(move || {
        let ca = Ca::load_or_create(&data_dir()).map_err(|e| e.to_string())?;
        let result = if on { system::trust_ca(&ca.dir, &ca.cert_pem) } else { system::untrust_ca(&ca.dir) };
        state.ca_trusted.store(system::is_trusted(&ca.dir, &ca.cert_pem), Relaxed);
        // Hosts that refused the untrusted certificate deserve another try.
        state.clear_bypass(None);
        result
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
fn save_config(state: Core, config: Config) -> Result<(), String> {
    state.save_config(config)?;
    // Windows caches the PAC file, so a changed host list needs a new address.
    if state.shield.load(Relaxed) { system::set_pac(true) } else { Ok(()) }
}

#[tauri::command]
fn clear_vault(state: Core) {
    state.clear_vault();
}

#[tauri::command]
fn inspect_again(state: Core, host: String) {
    state.clear_bypass(Some(&host));
}

#[tauri::command]
fn let_through(state: Core, host: String) {
    state.let_through(host);
}

#[tauri::command]
async fn ai_apps() -> Vec<system::AiApp> {
    spawn_blocking(system::ai_apps).await.unwrap_or_default()
}

#[tauri::command]
async fn open_app(name: String) -> Result<(), String> {
    spawn_blocking(move || system::open_app(&name)).await.map_err(|e| e.to_string())?
}

#[tauri::command]
async fn run_demo() -> Result<(), String> {
    let ca = Ca::load_or_create(&data_dir()).map_err(|e| e.to_string())?;
    let proxy = SocketAddr::from((Ipv4Addr::LOCALHOST, state::port()));
    mock::run_demo(proxy, ca::der(&ca.cert_pem)).await.map(drop).map_err(|e| format!("The simulation failed: {e}"))
}

fn show_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

fn build_tray(app: &AppHandle, state: &Arc<Shared>) -> tauri::Result<CheckMenuItem<tauri::Wry>> {
    let shield = CheckMenuItem::with_id(app, "shield", "Shield on", true, false, None::<&str>)?;
    let open = MenuItem::with_id(app, "open", "Open dashboard", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Quit GhostPrompt", true, None::<&str>)?;
    let line = PredefinedMenuItem::separator(app)?;
    let (state, item) = (state.clone(), shield.clone());
    let mut tray = TrayIconBuilder::with_id("tray")
        .tooltip("GhostPrompt")
        .menu(&Menu::with_items(app, &[&shield, &open, &line, &quit])?)
        .show_menu_on_left_click(false)
        .on_menu_event(move |app, event| match event.id().as_ref() {
            "shield" => {
                if let Err(error) = set_shield_state(&state, !state.shield.load(Relaxed)) {
                    let _ = app.notification().builder().title("GhostPrompt").body(error).show();
                }
                // The menu ticks itself on a click, even when switching failed.
                let _ = item.set_checked(state.shield.load(Relaxed));
            }
            "open" => show_window(app),
            "quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = event {
                show_window(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon() {
        tray = tray.icon(icon.clone());
    }
    tray.build(app)?;
    Ok(shield)
}

/// Starts the proxy. The port is taken before this returns, so a conflict is known at once.
fn start_proxy(state: &Arc<Shared>) -> Result<(), String> {
    let ca = Ca::load_or_create(&data_dir()).map_err(|e| format!("The local CA could not be prepared: {e}"))?;
    state.ca_trusted.store(system::is_trusted(&ca.dir, &ca.cert_pem), Relaxed);
    let listener = state::listen().map_err(|e| {
        format!("Ports 8787 to 8796 are not available. Close a program that uses one and restart GhostPrompt. ({e})")
    })?;
    let running = tauri::async_runtime::block_on(async {
        let listener = tokio::net::TcpListener::from_std(listener).map_err(|e| e.to_string())?;
        proxy::prepare(state.clone(), listener, &ca).await
    })
    .map_err(|e| format!("The proxy could not start: {e}"))?;
    let state = state.clone();
    tauri::async_runtime::spawn(async move {
        let error = match tauri::async_runtime::spawn(running).await {
            Ok(Err(error)) => error,
            Ok(Ok(())) => "it ended".into(),
            Err(error) => error.to_string(),
        };
        // The proxy also serves the PAC file. Without it the system connects directly, so the shield
        // must not look as if it were on.
        let _ = set_shield_state(&state, false);
        *state.proxy_error.lock().held() =
            Some(format!("The proxy stopped, so AI apps now connect without masking. Restart GhostPrompt. ({error})"));
        state.notify("AI apps are not protected", "The proxy stopped. Close your AI apps and restart GhostPrompt.");
    });
    Ok(())
}

/// An error in one task stops that task only, and the shield stays on. When the whole app goes down,
/// `restore` puts the proxy setting back, or AI hosts would stay unreachable. Call this on the main thread.
pub fn watch_crashes(state: &Arc<Shared>, restore: impl Fn() + Send + Sync + 'static) {
    let (state, main) = (state.clone(), std::thread::current().id());
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        // Rust ends the process after an error in a function that cannot unwind, on any thread.
        let fatal = info.payload_as_str().is_some_and(|m| m.contains("cannot unwind"));
        if fatal || std::thread::current().id() == main {
            // Only the switch and the setting: any other lock may be held by this thread.
            state.shield.store(false, Relaxed);
            restore();
        } else {
            let state = state.clone();
            let _ = std::thread::Builder::new().spawn(move || state.crashed());
        }
        default_hook(info);
    }));
}

pub fn run() {
    if cfg!(debug_assertions) {
        tracing_subscriber::fmt().init();
    } else {
        system::protect_memory();
    }
    let state = Shared::new(data_dir());

    watch_crashes(&state, || {
        let _ = system::set_pac(false);
    });

    let shared = state.clone();
    tauri::Builder::default()
        // First, so that a second launch exits before it can touch the proxy setting.
        .plugin(tauri_plugin_single_instance::init(|app, _, _| show_window(app)))
        .plugin(tauri_plugin_notification::init())
        .manage(state.clone())
        .invoke_handler(tauri::generate_handler![
            get_state,
            get_record,
            set_shield,
            set_ca_trust,
            save_config,
            clear_vault,
            inspect_again,
            let_through,
            ai_apps,
            open_app,
            run_demo
        ])
        .setup(move |app| {
            // A previous run that was killed may have left its PAC address behind.
            let _ = system::set_pac(false);

            let tray_shield = build_tray(app.handle(), &shared)?;
            let (handle, watched, ticked) = (app.handle().clone(), shared.clone(), AtomicBool::new(false));
            shared.on_change(move |note| {
                // This runs for every streamed chunk; the menu only needs real changes.
                let on = watched.shield.load(Relaxed);
                if ticked.swap(on, Relaxed) != on {
                    let _ = tray_shield.set_checked(on);
                }
                let _ = handle.emit("changed", ());
                if let Some((title, body)) = note {
                    let _ = handle.notification().builder().title(title).body(body).show();
                }
            });

            if let Err(error) = start_proxy(&shared) {
                *shared.proxy_error.lock().held() = Some(error);
            } else if shared.ca_trusted.load(Relaxed) {
                // Without a trusted CA, routing traffic here would only cause certificate errors.
                let _ = set_shield_state(&shared, true);
            }

            // Ctrl+C in `tauri dev`, `kill` and a forced logout must restore the proxy as well.
            let handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                #[cfg(unix)]
                {
                    use tokio::signal::unix::{SignalKind, signal};
                    let (Ok(mut term), Ok(mut hangup)) =
                        (signal(SignalKind::terminate()), signal(SignalKind::hangup()))
                    else {
                        return;
                    };
                    tokio::select! {
                        _ = tokio::signal::ctrl_c() => {}
                        _ = term.recv() => {}
                        _ = hangup.recv() => {}
                    }
                }
                #[cfg(not(unix))]
                if tokio::signal::ctrl_c().await.is_err() {
                    return;
                }
                handle.exit(0);
            });
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .build(tauri::generate_context!())
        .expect("GhostPrompt could not start")
        .run(|_app, event| match event {
            RunEvent::Exit => {
                let _ = system::set_pac(false);
            }
            // A click on the Dock icon after the window was closed.
            #[cfg(target_os = "macos")]
            RunEvent::Reopen { .. } => show_window(_app),
            _ => {}
        });
}

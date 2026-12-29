mod commands;
mod models;
mod network;
mod state;
mod storage;
mod tray;
mod updater;

use tauri::{Manager, WindowEvent};

use crate::state::AppState;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_process::init())
        .setup(|app| {
            let app_data_dir = app.path().app_data_dir()?;
            let database = storage::initialize(&app_data_dir)?;
            app.manage(AppState::new(database));
            tray::setup(app.handle())?;

            if let Some(window) = app.get_webview_window("main") {
                let window_to_hide = window.clone();
                window.on_window_event(move |event| {
                    if let WindowEvent::CloseRequested { api, .. } = event {
                        api.prevent_close();
                        let _ = window_to_hide.hide();
                    }
                });
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::list_snippets,
            commands::copy_snippet,
            commands::create_snippet,
            commands::update_snippet,
            commands::duplicate_snippet,
            commands::toggle_pinned,
            commands::delete_snippet,
            network::commands::get_local_network_info,
            network::commands::start_network_scan,
            network::commands::cancel_network_scan,
            network::commands::list_network_scans,
            network::commands::get_network_scan,
            network::commands::delete_network_scan,
            network::commands::reaudit_network_host,
            network::commands::create_network_report_snippet,
            network::commands::get_network_report_snippet,
            network::commands::list_network_report_snippet_ids,
            network::commands::save_network_export,
            network::commands::export_network_scan_xlsx,
            updater::is_appimage
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

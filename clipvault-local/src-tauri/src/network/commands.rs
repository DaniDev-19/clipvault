use std::{
    path::Path,
    sync::{
        Arc, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use rusqlite::Connection;
use tauri::{AppHandle, Emitter, State};
use uuid::Uuid;

use crate::{
    models::{Snippet, SnippetInput},
    network::{audit, exports, models::*, netinfo, scan, storage as network_storage, wifi},
    state::AppState,
};

fn database(state: &AppState) -> Result<MutexGuard<'_, Connection>, String> {
    state
        .database
        .lock()
        .map_err(|error| format!("No se pudo bloquear la base de datos: {error}"))
}

#[tauri::command]
pub async fn get_local_network_info() -> Result<LocalNetworkInfo, String> {
    let mut info = netinfo::local_info();
    let available = wifi::is_available().await;
    info.wifi_available = available;
    if available {
        match wifi::list_networks().await {
            Ok(networks) => info.ssid = wifi::in_use_ssid(&networks),
            Err(error) => info.wifi_error = Some(error),
        }
    } else {
        info.wifi_error = Some(wifi::unavailable_reason().to_string());
    }
    Ok(info)
}

#[tauri::command]
pub async fn start_network_scan(
    app: AppHandle,
    state: State<'_, AppState>,
    request: ScanRequest,
) -> Result<NetworkScan, String> {
    request.validate()?;

    let scan_id = Uuid::new_v4().to_string();
    let cancel = Arc::new(AtomicBool::new(false));
    {
        let mut active = state
            .active_network_scans
            .lock()
            .map_err(|error| format!("No se pudo bloquear el estado de escaneos: {error}"))?;
        if !active.is_empty() {
            return Err("Ya hay un escaneo de red en curso.".into());
        }
        active.insert(scan_id.clone(), cancel.clone());
    }

    let progress_app = app.clone();
    let result = scan::run_scan(scan_id.clone(), request, cancel, move |progress| {
        let _ = progress_app.emit("network-scan-progress", &progress);
    })
    .await;

    if let Ok(mut active) = state.active_network_scans.lock() {
        active.remove(&scan_id);
    }

    let scan = result?;
    {
        let connection = database(&state)?;
        network_storage::save_scan(&connection, &scan)?;
    }
    Ok(scan)
}

#[tauri::command]
pub fn cancel_network_scan(
    scan_id: Option<String>,
    state: State<'_, AppState>,
) -> Result<bool, String> {
    let active = state
        .active_network_scans
        .lock()
        .map_err(|error| format!("No se pudo bloquear el estado de escaneos: {error}"))?;
    match scan_id {
        Some(scan_id) => Ok(active.get(&scan_id).is_some_and(|flag| {
            flag.store(true, Ordering::Relaxed);
            true
        })),
        None => {
            let mut cancelled = false;
            for flag in active.values() {
                flag.store(true, Ordering::Relaxed);
                cancelled = true;
            }
            Ok(cancelled)
        }
    }
}

#[tauri::command]
pub fn list_network_scans(state: State<'_, AppState>) -> Result<Vec<NetworkScanSummary>, String> {
    let connection = database(&state)?;
    network_storage::list_scans(&connection)
}

#[tauri::command]
pub fn get_network_scan(id: String, state: State<'_, AppState>) -> Result<NetworkScan, String> {
    let connection = database(&state)?;
    network_storage::get_scan(&connection, &id)?
        .ok_or_else(|| "Escaneo de red no encontrado.".to_string())
}

#[tauri::command]
pub fn delete_network_scan(id: String, state: State<'_, AppState>) -> Result<(), String> {
    let connection = database(&state)?;
    network_storage::delete_scan(&connection, &id)
}

#[tauri::command]
pub async fn reaudit_network_host(
    scan_id: String,
    host_ip: String,
    state: State<'_, AppState>,
) -> Result<HostAudit, String> {
    let (host, is_gateway) = {
        let connection = database(&state)?;
        let scan = network_storage::get_scan(&connection, &scan_id)?
            .ok_or_else(|| "Escaneo de red no encontrado.".to_string())?;
        let host = scan
            .hosts
            .into_iter()
            .find(|host| host.ip == host_ip)
            .ok_or_else(|| "Equipo no encontrado en el escaneo.".to_string())?;
        let is_gateway = scan.gateway_ip.as_deref() == Some(host.ip.as_str());
        (host, is_gateway)
    };

    let audit = audit::audit_single_host(&host, is_gateway, Arc::new(AtomicBool::new(false))).await;
    let connection = database(&state)?;
    network_storage::update_host_audit(&connection, &scan_id, &host_ip, &audit)?;
    Ok(audit)
}

#[tauri::command]
pub fn create_network_report_snippet(
    scan_id: String,
    input: SnippetInput,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<Snippet, String> {
    input.validate()?;
    let (title, content, _tag, pinned) = input.normalized();
    let snippet = Snippet {
        id: Uuid::new_v4().to_string(),
        title,
        content,
        tag: Some("red".into()),
        pinned,
        created_at: netinfo::now_ms(),
    };

    {
        let connection = database(&state)?;
        let scan = network_storage::get_scan(&connection, &scan_id)?.ok_or_else(|| {
            "El escaneo ya no está en el historial; vuelve a cargarlo antes de guardar el informe."
                .to_string()
        })?;
        let transaction = connection
            .unchecked_transaction()
            .map_err(|error| format!("No se pudo iniciar la transacción del informe: {error}"))?;
        crate::storage::insert(&transaction, &snippet)?;
        network_storage::insert_report_snippet(
            &transaction,
            &snippet.id,
            Some(&scan.id),
            &scan,
            snippet.created_at,
        )?;
        transaction
            .commit()
            .map_err(|error| format!("No se pudo confirmar el informe guardado: {error}"))?;
    }

    crate::tray::refresh_menu(&app)
        .map_err(|error| format!("No se pudo actualizar la bandeja: {error}"))?;
    Ok(snippet)
}

#[tauri::command]
pub fn get_network_report_snippet(
    snippet_id: String,
    state: State<'_, AppState>,
) -> Result<NetworkScan, String> {
    let connection = database(&state)?;
    network_storage::get_report_snippet(&connection, &snippet_id)?
        .ok_or_else(|| "Este snippet no tiene un informe de red asociado.".to_string())
}

#[tauri::command]
pub fn list_network_report_snippet_ids(state: State<'_, AppState>) -> Result<Vec<String>, String> {
    let connection = database(&state)?;
    network_storage::list_report_snippet_ids(&connection)
}

#[tauri::command]
pub fn save_network_export(path: String, content_base64: String) -> Result<String, String> {
    let target = Path::new(&path);
    let extension = target
        .extension()
        .and_then(|value| value.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    if !matches!(extension.as_str(), "png" | "jpg" | "jpeg" | "pdf" | "json") {
        return Err("Formato de exportación no permitido.".into());
    }
    if path.trim().is_empty() {
        return Err("La ruta de destino está vacía.".into());
    }
    if content_base64.len() > 96 * 1024 * 1024 {
        return Err("La exportación supera el tamaño máximo permitido.".into());
    }
    let bytes = BASE64
        .decode(content_base64.as_bytes())
        .map_err(|error| format!("La exportación está dañada: {error}"))?;
    if bytes.len() > 64 * 1024 * 1024 {
        return Err("La exportación supera el tamaño máximo permitido.".into());
    }
    if let Some(parent) = target.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|error| format!("No se pudo preparar la carpeta de destino: {error}"))?;
    }
    std::fs::write(target, bytes)
        .map_err(|error| format!("No se pudo guardar la exportación en {path}: {error}"))?;
    Ok(path)
}

#[tauri::command]
pub fn export_network_scan_xlsx(path: String, scan: NetworkScan) -> Result<String, String> {
    let target = Path::new(&path);
    let extension = target
        .extension()
        .and_then(|value| value.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    if extension != "xlsx" {
        return Err("La extensión del archivo Excel debe ser .xlsx.".into());
    }
    exports::write_scan_xlsx(&path, &scan)?;
    Ok(path)
}

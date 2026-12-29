use std::path::Path;

use rust_xlsxwriter::{Color, Format, FormatAlign, FormatBorder, Workbook, XlsxError};

use crate::network::models::{NetworkHost, NetworkScan, SecurityFinding};

enum Cell {
    Text(String),
    Int(i64),
    Empty,
}

impl Cell {
    fn text(value: impl Into<String>) -> Self {
        Cell::Text(value.into())
    }

    fn opt_text(value: Option<String>) -> Self {
        match value {
            Some(value) if !value.trim().is_empty() => Cell::Text(value),
            _ => Cell::Empty,
        }
    }

    fn int(value: i64) -> Self {
        Cell::Int(value)
    }
}

fn severity_label(severity: &str) -> &'static str {
    match severity {
        "critical" => "Crítica",
        "high" => "Alta",
        "medium" => "Media",
        "low" => "Baja",
        _ => "Informativa",
    }
}

fn severity_rank(severity: &str) -> u8 {
    match severity {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        "low" => 3,
        _ => 4,
    }
}

fn format_timestamp(timestamp_ms: i64) -> String {
    let total_seconds = timestamp_ms.div_euclid(1000);
    let days = total_seconds.div_euclid(86_400);
    let seconds = total_seconds.rem_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    };
    let year = if month <= 2 { year + 1 } else { year };
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        seconds / 3600,
        (seconds % 3600) / 60,
        seconds % 60
    )
}

fn host_name(host: &NetworkHost) -> String {
    if host.is_local && host.hostname.is_none() {
        return "Este equipo".into();
    }
    host.hostname
        .clone()
        .filter(|name| !name.trim().is_empty())
        .unwrap_or_else(|| host.ip.clone())
}

fn device_type_label(host: &NetworkHost) -> &'static str {
    if host.is_local {
        return "Este equipo";
    }
    match host.device_type.as_str() {
        "router" => "Router / Gateway",
        "computer" => "Computadora",
        "printer" => "Impresora",
        "camera" => "Cámara",
        "nas" => "NAS",
        "server" => "Servidor",
        "mobile" => "Móvil",
        "iot" => "IoT",
        "device" => "Dispositivo",
        _ => "Desconocido",
    }
}

fn header_format() -> Format {
    Format::new()
        .set_bold()
        .set_font_color(Color::RGB(0xE2E8F0))
        .set_background_color(Color::RGB(0x1E293B))
        .set_align(FormatAlign::Center)
        .set_text_wrap()
        .set_border(FormatBorder::Thin)
        .set_border_color(Color::RGB(0x334155))
}

fn wrap_format() -> Format {
    Format::new().set_text_wrap()
}

fn write_sheet(
    workbook: &mut Workbook,
    name: &str,
    widths: &[f64],
    headers: &[&str],
    rows: &[Vec<Cell>],
) -> Result<(), String> {
    let worksheet = workbook.add_worksheet();
    worksheet
        .set_name(name)
        .map_err(|error| format!("No se pudo crear la hoja {name}: {error}"))?;
    let header = header_format();
    let wrap = wrap_format();

    for (col, width) in widths.iter().enumerate() {
        worksheet
            .set_column_width(col as u16, *width)
            .map_err(|error| format!("No se pudo ajustar la hoja {name}: {error}"))?;
    }
    for (col, title) in headers.iter().enumerate() {
        worksheet
            .write_string_with_format(0, col as u16, *title, &header)
            .map_err(|error| format!("No se pudo escribir la cabecera de {name}: {error}"))?;
    }

    for (row_index, row) in rows.iter().enumerate() {
        let row_number = (row_index + 1) as u32;
        for (col_index, cell) in row.iter().enumerate() {
            let col = col_index as u16;
            match cell {
                Cell::Text(value) => {
                    if value.chars().count() > 28 {
                        worksheet
                            .write_string_with_format(row_number, col, value, &wrap)
                            .map_err(|error| {
                                format!("No se pudo escribir una celda de {name}: {error}")
                            })?;
                    } else {
                        worksheet
                            .write_string(row_number, col, value)
                            .map_err(|error| {
                                format!("No se pudo escribir una celda de {name}: {error}")
                            })?;
                    }
                }
                Cell::Int(value) => {
                    worksheet
                        .write_number(row_number, col, *value as f64)
                        .map_err(|error| {
                            format!("No se pudo escribir una celda de {name}: {error}")
                        })?;
                }
                Cell::Empty => {}
            }
        }
    }

    if !headers.is_empty() && !rows.is_empty() {
        worksheet
            .autofilter(0, 0, rows.len() as u32, (headers.len() - 1) as u16)
            .map_err(|error| format!("No se pudo activar el filtro de {name}: {error}"))?;
    }
    worksheet
        .set_freeze_panes(1, 0)
        .map_err(|error: XlsxError| format!("No se pudo fijar la cabecera de {name}: {error}"))?;
    Ok(())
}

fn write_simple_sheet(
    workbook: &mut Workbook,
    name: &str,
    widths: &[f64],
    headers: &[&str],
    rows: &[Vec<String>],
) -> Result<(), String> {
    let cells: Vec<Vec<Cell>> = rows
        .iter()
        .map(|row| row.iter().cloned().map(Cell::Text).collect())
        .collect();
    write_sheet(workbook, name, widths, headers, &cells)
}

pub fn build_scan_xlsx(scan: &NetworkScan) -> Result<Vec<u8>, String> {
    let mut workbook = Workbook::new();

    let mut findings: Vec<(&str, &str, &SecurityFinding)> = Vec::new();
    for finding in &scan.audit.findings {
        findings.push(("Red", "Escaneo", finding));
    }
    for host in &scan.hosts {
        for finding in &host.audit.findings {
            findings.push((host.ip.as_str(), "", finding));
        }
    }
    // Se resuelve el nombre del equipo después de recolectar para evitar prestatarios largos.
    let mut finding_rows: Vec<(&str, String, &SecurityFinding)> =
        Vec::with_capacity(findings.len());
    for (ip, fallback_name, finding) in findings {
        let name = if fallback_name.is_empty() {
            scan.hosts
                .iter()
                .find(|host| host.ip == ip)
                .map(host_name)
                .unwrap_or_else(|| ip.to_string())
        } else {
            fallback_name.to_string()
        };
        finding_rows.push((ip, name, finding));
    }
    finding_rows.sort_by(|left, right| {
        severity_rank(&left.2.severity)
            .cmp(&severity_rank(&right.2.severity))
            .then_with(|| left.0.cmp(right.0))
            .then_with(|| left.2.title.cmp(&right.2.title))
    });

    let total_ports: usize = scan.hosts.iter().map(|host| host.services.len()).sum();
    let total_tunnels: usize = scan.hosts.iter().map(|host| host.audit.tunnels.len()).sum();
    let critical = finding_rows
        .iter()
        .filter(|item| item.2.severity == "critical")
        .count();
    let high = finding_rows
        .iter()
        .filter(|item| item.2.severity == "high")
        .count();
    let medium = finding_rows
        .iter()
        .filter(|item| item.2.severity == "medium")
        .count();
    let low = finding_rows
        .iter()
        .filter(|item| item.2.severity == "low")
        .count();

    let resumen_rows: Vec<Vec<String>> = vec![
        vec!["Fecha".into(), format_timestamp(scan.started_at)],
        vec![
            "Estado".into(),
            if scan.status == "cancelled" {
                "Cancelado (resultados parciales)".into()
            } else {
                "Completado".into()
            },
        ],
        vec![
            "Interfaz".into(),
            format!(
                "{}{}",
                scan.interface_name.clone().unwrap_or_else(|| "-".into()),
                scan.local_ip
                    .as_ref()
                    .map(|ip| format!(" ({ip})"))
                    .unwrap_or_default()
            ),
        ],
        vec![
            "Subred".into(),
            scan.subnet.clone().unwrap_or_else(|| "-".into()),
        ],
        vec![
            "Gateway".into(),
            scan.gateway_ip.clone().unwrap_or_else(|| "-".into()),
        ],
        vec![
            "Wi-Fi".into(),
            scan.ssid.clone().unwrap_or_else(|| "-".into()),
        ],
        vec!["Equipos detectados".into(), scan.hosts.len().to_string()],
        vec!["Puertos abiertos".into(), total_ports.to_string()],
        vec!["Hallazgos".into(), finding_rows.len().to_string()],
        vec!["Hallazgos críticos".into(), critical.to_string()],
        vec!["Hallazgos altos".into(), high.to_string()],
        vec!["Hallazgos medios".into(), medium.to_string()],
        vec!["Hallazgos bajos".into(), low.to_string()],
        vec![
            "Indicadores de túneles/accesos remotos".into(),
            total_tunnels.to_string(),
        ],
    ];
    write_simple_sheet(
        &mut workbook,
        "Resumen",
        &[36.0, 70.0],
        &["Campo", "Valor"],
        &resumen_rows,
    )?;

    let mut device_rows: Vec<Vec<Cell>> = Vec::with_capacity(scan.hosts.len());
    for host in &scan.hosts {
        let max_severity = host
            .audit
            .findings
            .iter()
            .min_by_key(|finding| severity_rank(&finding.severity))
            .map(|finding| severity_label(&finding.severity).to_string());
        let shares = host
            .shares
            .iter()
            .map(|share| share.name.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        let admin_urls = host.audit.admin_urls.join(", ");
        let tunnels = host
            .audit
            .tunnels
            .iter()
            .map(|tunnel| tunnel.name.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        device_rows.push(vec![
            Cell::text(&host.ip),
            Cell::text(host_name(host)),
            Cell::text(device_type_label(host)),
            Cell::opt_text(host.mac.clone()),
            Cell::opt_text(host.vendor.clone()),
            Cell::text(if host.is_gateway { "Sí" } else { "No" }),
            Cell::text(if host.is_local { "Sí" } else { "No" }),
            host.latency_ms
                .map(|value| Cell::int(i64::from(value)))
                .unwrap_or(Cell::Empty),
            Cell::text(&host.discovery),
            Cell::int(host.services.len() as i64),
            Cell::opt_text((!shares.is_empty()).then_some(shares)),
            Cell::int(host.audit.findings.len() as i64),
            Cell::opt_text(max_severity),
            Cell::opt_text((!admin_urls.is_empty()).then_some(admin_urls)),
            Cell::opt_text((!tunnels.is_empty()).then_some(tunnels)),
        ]);
    }
    write_sheet(
        &mut workbook,
        "Dispositivos",
        &[
            15.0, 24.0, 18.0, 20.0, 22.0, 10.0, 9.0, 12.0, 16.0, 10.0, 26.0, 11.0, 13.0, 34.0, 28.0,
        ],
        &[
            "IP",
            "Nombre",
            "Tipo",
            "MAC",
            "Fabricante",
            "¿Gateway?",
            "¿Local?",
            "Latencia (ms)",
            "Detección",
            "Puertos abiertos",
            "Recursos SMB",
            "Hallazgos",
            "Severidad máxima",
            "URLs de administración",
            "Túneles / acceso remoto",
        ],
        &device_rows,
    )?;

    let mut service_rows: Vec<Vec<Cell>> = Vec::new();
    for host in &scan.hosts {
        for service in &host.services {
            service_rows.push(vec![
                Cell::text(&host.ip),
                Cell::text(host_name(host)),
                Cell::int(i64::from(service.port)),
                Cell::text(&service.protocol),
                Cell::text(&service.service),
                Cell::opt_text(service.banner.clone()),
            ]);
        }
    }
    write_sheet(
        &mut workbook,
        "Servicios",
        &[15.0, 24.0, 10.0, 11.0, 18.0, 62.0],
        &["IP", "Equipo", "Puerto", "Protocolo", "Servicio", "Banner"],
        &service_rows,
    )?;

    let finding_sheet_rows: Vec<Vec<Cell>> = finding_rows
        .iter()
        .map(|(ip, name, finding)| {
            vec![
                Cell::text(*ip),
                Cell::text(name.clone()),
                Cell::text(severity_label(&finding.severity)),
                Cell::text(&finding.category),
                Cell::text(&finding.title),
                Cell::text(&finding.description),
                Cell::opt_text(finding.evidence.clone()),
                Cell::text(&finding.recommendation),
            ]
        })
        .collect();
    write_sheet(
        &mut workbook,
        "Hallazgos",
        &[15.0, 22.0, 13.0, 16.0, 34.0, 60.0, 42.0, 60.0],
        &[
            "IP",
            "Equipo",
            "Severidad",
            "Categoría",
            "Título",
            "Descripción",
            "Evidencia",
            "Recomendación",
        ],
        &finding_sheet_rows,
    )?;

    let mut tunnel_rows: Vec<Vec<Cell>> = Vec::new();
    for host in &scan.hosts {
        for tunnel in &host.audit.tunnels {
            tunnel_rows.push(vec![
                Cell::text(&host.ip),
                Cell::text(host_name(host)),
                Cell::text(&tunnel.name),
                Cell::text(&tunnel.kind),
                Cell::text(&tunnel.scope),
                Cell::text(severity_label(&tunnel.risk)),
                tunnel
                    .port
                    .map(|port| Cell::int(i64::from(port)))
                    .unwrap_or(Cell::Empty),
                Cell::opt_text(tunnel.interface.clone()),
                Cell::text(&tunnel.detail),
            ]);
        }
    }
    write_sheet(
        &mut workbook,
        "Tuneles",
        &[15.0, 22.0, 28.0, 14.0, 11.0, 12.0, 9.0, 16.0, 70.0],
        &[
            "IP", "Equipo", "Nombre", "Tipo", "Alcance", "Riesgo", "Puerto", "Interfaz", "Detalle",
        ],
        &tunnel_rows,
    )?;

    let mut share_rows: Vec<Vec<Cell>> = Vec::new();
    for host in &scan.hosts {
        for share in &host.shares {
            share_rows.push(vec![
                Cell::text(&host.ip),
                Cell::text(host_name(host)),
                Cell::text(&share.name),
                Cell::opt_text(share.comment.clone()),
            ]);
        }
    }
    write_sheet(
        &mut workbook,
        "Recursos SMB",
        &[15.0, 24.0, 26.0, 48.0],
        &["IP", "Equipo", "Recurso", "Comentario"],
        &share_rows,
    )?;

    let wifi_rows: Vec<Vec<Cell>> = scan
        .wifi_networks
        .iter()
        .map(|network| {
            vec![
                Cell::text(&network.ssid),
                Cell::opt_text(network.bssid.clone()),
                network
                    .signal
                    .map(|value| Cell::int(i64::from(value)))
                    .unwrap_or(Cell::Empty),
                Cell::opt_text(network.frequency.clone()),
                Cell::opt_text(network.security.clone()),
                Cell::text(if network.in_use { "Sí" } else { "No" }),
            ]
        })
        .collect();
    write_sheet(
        &mut workbook,
        "WiFi",
        &[30.0, 20.0, 9.0, 16.0, 18.0, 9.0],
        &[
            "SSID",
            "BSSID",
            "Señal (%)",
            "Frecuencia",
            "Seguridad",
            "En uso",
        ],
        &wifi_rows,
    )?;

    workbook
        .save_to_buffer()
        .map_err(|error| format!("No se pudo generar el archivo Excel: {error}"))
}

pub fn write_scan_xlsx(path: &str, scan: &NetworkScan) -> Result<(), String> {
    let bytes = build_scan_xlsx(scan)?;
    std::fs::write(Path::new(path), bytes)
        .map_err(|error| format!("No se pudo escribir el archivo Excel en {path}: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::models::{
        HostAudit, NetworkHost, NetworkScan, NetworkService, NetworkShare, PortProfile, ScanAudit,
        ScanRequest, TunnelIndicator, WifiNetwork,
    };

    #[test]
    fn builds_xlsx_with_multiple_sheets() {
        let scan = NetworkScan {
            id: "scan-1".into(),
            started_at: 1_700_000_000_000,
            finished_at: Some(1_700_000_001_000),
            status: "completed".into(),
            interface_name: Some("wlan0".into()),
            local_ip: Some("192.168.1.10".into()),
            subnet: Some("192.168.1.0/24".into()),
            gateway_ip: Some("192.168.1.1".into()),
            ssid: Some("Casa".into()),
            request: ScanRequest {
                port_profile: PortProfile::Quick,
                custom_ports: vec![],
                include_wifi: true,
                include_shares: true,
            },
            hosts: vec![NetworkHost {
                ip: "192.168.1.1".into(),
                mac: Some("AA:BB:CC:DD:EE:01".into()),
                hostname: Some("router".into()),
                vendor: Some("Marca".into()),
                device_type: "router".into(),
                is_gateway: true,
                is_local: false,
                latency_ms: Some(4),
                discovery: "gateway".into(),
                services: vec![NetworkService {
                    port: 80,
                    protocol: "tcp".into(),
                    service: "http".into(),
                    banner: Some("HTTP/1.1 200 OK".into()),
                }],
                shares: vec![NetworkShare {
                    name: "Public".into(),
                    comment: Some("Compartida".into()),
                }],
                audit: HostAudit {
                    checked_at: Some(1_700_000_001_000),
                    admin_urls: vec!["http://192.168.1.1".into()],
                    findings: vec![SecurityFinding {
                        code: "service-80".into(),
                        severity: "medium".into(),
                        category: "web".into(),
                        title: "HTTP".into(),
                        description: "Sin cifrar".into(),
                        recommendation: "Usa HTTPS".into(),
                        evidence: None,
                    }],
                    tunnels: vec![TunnelIndicator {
                        name: "SSH".into(),
                        kind: "remote-access".into(),
                        scope: "port".into(),
                        detail: "Detalle".into(),
                        interface: None,
                        port: Some(22),
                        risk: "low".into(),
                    }],
                },
            }],
            wifi_networks: vec![WifiNetwork {
                ssid: "Casa".into(),
                bssid: None,
                signal: Some(80),
                frequency: Some("5180 MHz".into()),
                security: Some("WPA2".into()),
                in_use: true,
            }],
            topology: Default::default(),
            audit: ScanAudit {
                checked_at: Some(1_700_000_001_000),
                findings: vec![],
            },
            warnings: vec![],
        };

        let bytes = build_scan_xlsx(&scan).unwrap();
        assert!(bytes.starts_with(b"PK"));
        assert!(bytes.len() > 1000);
        assert_eq!(format_timestamp(0), "1970-01-01 00:00:00 UTC");
    }
}

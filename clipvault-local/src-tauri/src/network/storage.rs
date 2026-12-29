use std::collections::HashMap;

use rusqlite::{Connection, OptionalExtension, params};

use crate::network::{
    models::{
        HostAudit, NetworkHost, NetworkScan, NetworkScanSummary, NetworkService, NetworkShare,
        ScanAudit, ScanRequest, TopologyGraph, WifiNetwork,
    },
    topology,
};

fn ensure_column(
    connection: &Connection,
    table: &str,
    column: &str,
    definition: &str,
) -> Result<(), String> {
    let exists = {
        let mut statement = connection
            .prepare(&format!("PRAGMA table_info({table})"))
            .map_err(|error| format!("No se pudo consultar el esquema de {table}: {error}"))?;
        let names = statement
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(|error| format!("No se pudo consultar el esquema de {table}: {error}"))?;
        let mut found = false;
        for name in names {
            let name =
                name.map_err(|error| format!("No se pudo leer el esquema de {table}: {error}"))?;
            if name == column {
                found = true;
                break;
            }
        }
        found
    };
    if !exists {
        connection
            .execute_batch(&format!(
                "ALTER TABLE {table} ADD COLUMN {column} {definition}"
            ))
            .map_err(|error| format!("No se pudo actualizar la tabla {table}: {error}"))?;
    }
    Ok(())
}

fn parse_host_audit(json: &str) -> HostAudit {
    serde_json::from_str(json).unwrap_or_default()
}

fn parse_scan_audit(json: &str) -> ScanAudit {
    serde_json::from_str(json).unwrap_or_default()
}

pub fn initialize_schema(connection: &Connection) -> Result<(), String> {
    connection
        .execute_batch(
            "
            CREATE TABLE IF NOT EXISTS network_scans (
                id TEXT PRIMARY KEY NOT NULL,
                started_at INTEGER NOT NULL,
                finished_at INTEGER,
                status TEXT NOT NULL,
                interface_name TEXT,
                local_ip TEXT,
                subnet TEXT,
                gateway_ip TEXT,
                ssid TEXT,
                request_json TEXT NOT NULL,
                warnings_json TEXT NOT NULL DEFAULT '[]',
                audit_json TEXT NOT NULL DEFAULT '{}'
            );

            CREATE INDEX IF NOT EXISTS idx_network_scans_started
                ON network_scans (started_at DESC);

            CREATE TABLE IF NOT EXISTS network_hosts (
                scan_id TEXT NOT NULL,
                ip TEXT NOT NULL,
                mac TEXT,
                hostname TEXT,
                vendor TEXT,
                device_type TEXT NOT NULL,
                is_gateway INTEGER NOT NULL DEFAULT 0,
                is_local INTEGER NOT NULL DEFAULT 0,
                latency_ms INTEGER,
                discovery TEXT NOT NULL,
                audit_json TEXT NOT NULL DEFAULT '{}',
                PRIMARY KEY (scan_id, ip),
                FOREIGN KEY (scan_id) REFERENCES network_scans (id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS network_services (
                scan_id TEXT NOT NULL,
                host_ip TEXT NOT NULL,
                port INTEGER NOT NULL,
                protocol TEXT NOT NULL,
                service TEXT NOT NULL,
                banner TEXT,
                PRIMARY KEY (scan_id, host_ip, port),
                FOREIGN KEY (scan_id, host_ip)
                    REFERENCES network_hosts (scan_id, ip) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS network_shares (
                scan_id TEXT NOT NULL,
                host_ip TEXT NOT NULL,
                name TEXT NOT NULL,
                comment TEXT,
                PRIMARY KEY (scan_id, host_ip, name),
                FOREIGN KEY (scan_id, host_ip)
                    REFERENCES network_hosts (scan_id, ip) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS network_wifi_networks (
                scan_id TEXT NOT NULL,
                ssid TEXT NOT NULL,
                bssid TEXT,
                signal INTEGER,
                frequency TEXT,
                security TEXT,
                in_use INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (scan_id, ssid),
                FOREIGN KEY (scan_id) REFERENCES network_scans (id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS network_report_snippets (
                snippet_id TEXT PRIMARY KEY NOT NULL,
                scan_id TEXT,
                snapshot_json TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                FOREIGN KEY (snippet_id) REFERENCES snippets (id) ON DELETE CASCADE
            );
            ",
        )
        .map_err(|error| format!("No se pudo inicializar el esquema de red: {error}"))?;

    ensure_column(
        connection,
        "network_scans",
        "audit_json",
        "TEXT NOT NULL DEFAULT '{}'",
    )?;
    ensure_column(
        connection,
        "network_hosts",
        "audit_json",
        "TEXT NOT NULL DEFAULT '{}'",
    )?;
    Ok(())
}

pub fn save_scan(connection: &Connection, scan: &NetworkScan) -> Result<(), String> {
    let transaction = connection
        .unchecked_transaction()
        .map_err(|error| format!("No se pudo iniciar la transacción del escaneo: {error}"))?;

    let request_json = serde_json::to_string(&scan.request)
        .map_err(|error| format!("No se pudo serializar la configuración del escaneo: {error}"))?;
    let warnings_json = serde_json::to_string(&scan.warnings)
        .map_err(|error| format!("No se pudieron serializar los avisos del escaneo: {error}"))?;
    let scan_audit_json = serde_json::to_string(&scan.audit)
        .map_err(|error| format!("No se pudo serializar la auditoría del escaneo: {error}"))?;

    transaction
        .execute(
            "INSERT INTO network_scans (
                id, started_at, finished_at, status, interface_name, local_ip, subnet,
                gateway_ip, ssid, request_json, warnings_json, audit_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                scan.id,
                scan.started_at,
                scan.finished_at,
                scan.status,
                scan.interface_name,
                scan.local_ip,
                scan.subnet,
                scan.gateway_ip,
                scan.ssid,
                request_json,
                warnings_json,
                scan_audit_json
            ],
        )
        .map_err(|error| format!("No se pudo guardar el escaneo de red: {error}"))?;

    for host in &scan.hosts {
        let host_audit_json = serde_json::to_string(&host.audit)
            .map_err(|error| format!("No se pudo serializar la auditoría del equipo: {error}"))?;
        transaction
            .execute(
                "INSERT INTO network_hosts (
                    scan_id, ip, mac, hostname, vendor, device_type, is_gateway, is_local,
                    latency_ms, discovery, audit_json
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    scan.id,
                    host.ip,
                    host.mac,
                    host.hostname,
                    host.vendor,
                    host.device_type,
                    host.is_gateway,
                    host.is_local,
                    host.latency_ms.map(i64::from),
                    host.discovery,
                    host_audit_json
                ],
            )
            .map_err(|error| format!("No se pudo guardar el equipo {}: {error}", host.ip))?;

        for service in &host.services {
            transaction
                .execute(
                    "INSERT INTO network_services (
                        scan_id, host_ip, port, protocol, service, banner
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        scan.id,
                        host.ip,
                        i64::from(service.port),
                        service.protocol,
                        service.service,
                        service.banner
                    ],
                )
                .map_err(|error| {
                    format!(
                        "No se pudo guardar el puerto {} de {}: {error}",
                        service.port, host.ip
                    )
                })?;
        }

        for share in &host.shares {
            transaction
                .execute(
                    "INSERT INTO network_shares (scan_id, host_ip, name, comment)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![scan.id, host.ip, share.name, share.comment],
                )
                .map_err(|error| {
                    format!(
                        "No se pudo guardar el recurso {} de {}: {error}",
                        share.name, host.ip
                    )
                })?;
        }
    }

    for network in &scan.wifi_networks {
        transaction
            .execute(
                "INSERT OR REPLACE INTO network_wifi_networks (
                    scan_id, ssid, bssid, signal, frequency, security, in_use
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    scan.id,
                    network.ssid,
                    network.bssid,
                    network.signal,
                    network.frequency,
                    network.security,
                    network.in_use
                ],
            )
            .map_err(|error| {
                format!("No se pudo guardar la red Wi-Fi {}: {error}", network.ssid)
            })?;
    }

    transaction
        .commit()
        .map_err(|error| format!("No se pudo confirmar el escaneo de red: {error}"))
}

pub fn get_scan(connection: &Connection, id: &str) -> Result<Option<NetworkScan>, String> {
    type ScanRow = (
        String,
        i64,
        Option<i64>,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        String,
        String,
        String,
    );

    let row = connection
        .query_row(
            "SELECT id, started_at, finished_at, status, interface_name, local_ip, subnet,
                    gateway_ip, ssid, request_json, warnings_json, audit_json
             FROM network_scans WHERE id = ?1",
            [id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, Option<i64>>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, Option<String>>(5)?,
                    row.get::<_, Option<String>>(6)?,
                    row.get::<_, Option<String>>(7)?,
                    row.get::<_, Option<String>>(8)?,
                    row.get::<_, String>(9)?,
                    row.get::<_, String>(10)?,
                    row.get::<_, String>(11)?,
                ))
            },
        )
        .optional()
        .map_err(|error| format!("No se pudo consultar el escaneo de red: {error}"))?;

    let Some((
        id,
        started_at,
        finished_at,
        status,
        interface_name,
        local_ip,
        subnet,
        gateway_ip,
        ssid,
        request_json,
        warnings_json,
        audit_json,
    )): Option<ScanRow> = row
    else {
        return Ok(None);
    };

    let request: ScanRequest = serde_json::from_str(&request_json)
        .map_err(|error| format!("La configuración del escaneo está dañada: {error}"))?;
    let warnings: Vec<String> = serde_json::from_str(&warnings_json)
        .map_err(|error| format!("Los avisos del escaneo están dañados: {error}"))?;
    let audit = parse_scan_audit(&audit_json);

    let mut services_by_host: HashMap<String, Vec<NetworkService>> = HashMap::new();
    let mut statement = connection
        .prepare(
            "SELECT host_ip, port, protocol, service, banner
             FROM network_services WHERE scan_id = ?1
             ORDER BY host_ip, port",
        )
        .map_err(|error| format!("No se pudieron consultar los puertos del escaneo: {error}"))?;
    let rows = statement
        .query_map([&id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                NetworkService {
                    port: row.get::<_, i64>(1)? as u16,
                    protocol: row.get(2)?,
                    service: row.get(3)?,
                    banner: row.get(4)?,
                },
            ))
        })
        .map_err(|error| format!("No se pudieron consultar los puertos del escaneo: {error}"))?;
    for row in rows {
        let (host_ip, service) =
            row.map_err(|error| format!("No se pudo leer un puerto del escaneo: {error}"))?;
        services_by_host.entry(host_ip).or_default().push(service);
    }

    let mut shares_by_host: HashMap<String, Vec<NetworkShare>> = HashMap::new();
    let mut statement = connection
        .prepare(
            "SELECT host_ip, name, comment
             FROM network_shares WHERE scan_id = ?1
             ORDER BY host_ip, name",
        )
        .map_err(|error| format!("No se pudieron consultar los recursos compartidos: {error}"))?;
    let rows = statement
        .query_map([&id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                NetworkShare {
                    name: row.get(1)?,
                    comment: row.get(2)?,
                },
            ))
        })
        .map_err(|error| format!("No se pudieron consultar los recursos compartidos: {error}"))?;
    for row in rows {
        let (host_ip, share) =
            row.map_err(|error| format!("No se pudo leer un recurso compartido: {error}"))?;
        shares_by_host.entry(host_ip).or_default().push(share);
    }

    let mut hosts: Vec<NetworkHost> = Vec::new();
    let mut statement = connection
        .prepare(
            "SELECT ip, mac, hostname, vendor, device_type, is_gateway, is_local, latency_ms,
                    discovery, audit_json
             FROM network_hosts WHERE scan_id = ?1",
        )
        .map_err(|error| format!("No se pudieron consultar los equipos del escaneo: {error}"))?;
    let rows = statement
        .query_map([&id], |row| {
            let ip: String = row.get(0)?;
            Ok(NetworkHost {
                ip,
                mac: row.get(1)?,
                hostname: row.get(2)?,
                vendor: row.get(3)?,
                device_type: row.get(4)?,
                is_gateway: row.get(5)?,
                is_local: row.get(6)?,
                latency_ms: row
                    .get::<_, Option<i64>>(7)?
                    .map(|value| value.max(0) as u32),
                discovery: row.get(8)?,
                services: Vec::new(),
                shares: Vec::new(),
                audit: parse_host_audit(&row.get::<_, String>(9)?),
            })
        })
        .map_err(|error| format!("No se pudieron consultar los equipos del escaneo: {error}"))?;
    for row in rows {
        let mut host =
            row.map_err(|error| format!("No se pudo leer un equipo del escaneo: {error}"))?;
        host.services = services_by_host.remove(&host.ip).unwrap_or_default();
        host.shares = shares_by_host.remove(&host.ip).unwrap_or_default();
        hosts.push(host);
    }
    hosts.sort_by_key(|host| topology::ip_key(&host.ip));

    let mut wifi_networks: Vec<WifiNetwork> = Vec::new();
    let mut statement = connection
        .prepare(
            "SELECT ssid, bssid, signal, frequency, security, in_use
             FROM network_wifi_networks WHERE scan_id = ?1
             ORDER BY in_use DESC, signal DESC, ssid",
        )
        .map_err(|error| {
            format!("No se pudieron consultar las redes Wi-Fi del escaneo: {error}")
        })?;
    let rows = statement
        .query_map([&id], |row| {
            Ok(WifiNetwork {
                ssid: row.get(0)?,
                bssid: row.get(1)?,
                signal: row.get(2)?,
                frequency: row.get(3)?,
                security: row.get(4)?,
                in_use: row.get(5)?,
            })
        })
        .map_err(|error| {
            format!("No se pudieron consultar las redes Wi-Fi del escaneo: {error}")
        })?;
    for row in rows {
        wifi_networks.push(row.map_err(|error| format!("No se pudo leer una red Wi-Fi: {error}"))?);
    }

    let mut scan = NetworkScan {
        id,
        started_at,
        finished_at,
        status,
        interface_name,
        local_ip,
        subnet,
        gateway_ip,
        ssid,
        request,
        hosts,
        wifi_networks,
        topology: TopologyGraph::default(),
        audit,
        warnings,
    };
    let graph = topology::build(&scan);
    scan.topology = graph;
    Ok(Some(scan))
}

pub fn update_host_audit(
    connection: &Connection,
    scan_id: &str,
    host_ip: &str,
    audit: &HostAudit,
) -> Result<(), String> {
    let audit_json = serde_json::to_string(audit)
        .map_err(|error| format!("No se pudo serializar la auditoría del equipo: {error}"))?;
    let changed = connection
        .execute(
            "UPDATE network_hosts SET audit_json = ?3 WHERE scan_id = ?1 AND ip = ?2",
            params![scan_id, host_ip, audit_json],
        )
        .map_err(|error| format!("No se pudo guardar la auditoría del equipo: {error}"))?;
    if changed == 0 {
        return Err("Equipo no encontrado en el escaneo.".into());
    }
    Ok(())
}

pub fn insert_report_snippet(
    connection: &Connection,
    snippet_id: &str,
    scan_id: Option<&str>,
    scan: &NetworkScan,
    created_at: i64,
) -> Result<(), String> {
    let snapshot_json = serde_json::to_string(scan)
        .map_err(|error| format!("No se pudo serializar el informe de red: {error}"))?;
    connection
        .execute(
            "INSERT OR REPLACE INTO network_report_snippets (
                snippet_id, scan_id, snapshot_json, created_at
             ) VALUES (?1, ?2, ?3, ?4)",
            params![snippet_id, scan_id, snapshot_json, created_at],
        )
        .map_err(|error| format!("No se pudo guardar el informe de red: {error}"))?;
    Ok(())
}

pub fn get_report_snippet(
    connection: &Connection,
    snippet_id: &str,
) -> Result<Option<NetworkScan>, String> {
    let snapshot: Option<String> = connection
        .query_row(
            "SELECT snapshot_json FROM network_report_snippets WHERE snippet_id = ?1",
            [snippet_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| format!("No se pudo consultar el informe de red: {error}"))?;
    let Some(snapshot) = snapshot else {
        return Ok(None);
    };
    let mut scan: NetworkScan = serde_json::from_str(&snapshot)
        .map_err(|error| format!("El informe de red guardado está dañado: {error}"))?;
    if scan.topology.nodes.is_empty() && !scan.hosts.is_empty() {
        scan.topology = topology::build(&scan);
    }
    Ok(Some(scan))
}

pub fn list_report_snippet_ids(connection: &Connection) -> Result<Vec<String>, String> {
    let mut statement = connection
        .prepare(
            "SELECT snippet_id FROM network_report_snippets
             ORDER BY created_at DESC, rowid DESC",
        )
        .map_err(|error| format!("No se pudieron consultar los informes guardados: {error}"))?;
    let rows = statement
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|error| format!("No se pudieron consultar los informes guardados: {error}"))?;
    rows.map(|row| row.map_err(|error| format!("No se pudo leer un informe guardado: {error}")))
        .collect()
}

pub fn copy_report_snippet(
    connection: &Connection,
    from_snippet_id: &str,
    to_snippet_id: &str,
    created_at: i64,
) -> Result<(), String> {
    connection
        .execute(
            "INSERT OR REPLACE INTO network_report_snippets (
                snippet_id, scan_id, snapshot_json, created_at
             )
             SELECT ?2, scan_id, snapshot_json, ?3
             FROM network_report_snippets WHERE snippet_id = ?1",
            params![from_snippet_id, to_snippet_id, created_at],
        )
        .map_err(|error| format!("No se pudo duplicar el informe de red: {error}"))?;
    Ok(())
}

pub fn list_scans(connection: &Connection) -> Result<Vec<NetworkScanSummary>, String> {
    let mut statement = connection
        .prepare(
            "SELECT s.id, s.started_at, s.finished_at, s.status, s.subnet, s.gateway_ip, s.ssid,
                    (SELECT COUNT(*) FROM network_hosts h WHERE h.scan_id = s.id),
                    (SELECT COUNT(*) FROM network_services v WHERE v.scan_id = s.id)
             FROM network_scans s
             ORDER BY s.started_at DESC, s.rowid DESC",
        )
        .map_err(|error| format!("No se pudo consultar el historial de escaneos: {error}"))?;
    let rows = statement
        .query_map([], |row| {
            Ok(NetworkScanSummary {
                id: row.get(0)?,
                started_at: row.get(1)?,
                finished_at: row.get(2)?,
                status: row.get(3)?,
                subnet: row.get(4)?,
                gateway_ip: row.get(5)?,
                ssid: row.get(6)?,
                host_count: row.get::<_, i64>(7)?.max(0) as usize,
                open_port_count: row.get::<_, i64>(8)?.max(0) as usize,
            })
        })
        .map_err(|error| format!("No se pudo consultar el historial de escaneos: {error}"))?;
    rows.map(|row| row.map_err(|error| format!("No se pudo leer un resumen de escaneo: {error}")))
        .collect()
}

pub fn delete_scan(connection: &Connection, id: &str) -> Result<(), String> {
    let deleted = connection
        .execute("DELETE FROM network_scans WHERE id = ?1", [id])
        .map_err(|error| format!("No se pudo eliminar el escaneo de red: {error}"))?;
    if deleted == 0 {
        return Err("Escaneo de red no encontrado.".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::models::PortProfile;

    fn sample_scan() -> NetworkScan {
        NetworkScan {
            id: "scan-test".into(),
            started_at: 100,
            finished_at: Some(200),
            status: "completed".into(),
            interface_name: Some("wlan0".into()),
            local_ip: Some("192.168.1.20".into()),
            subnet: Some("192.168.1.0/24".into()),
            gateway_ip: Some("192.168.1.1".into()),
            ssid: Some("MiWiFi".into()),
            request: ScanRequest {
                port_profile: PortProfile::Quick,
                custom_ports: vec![],
                include_wifi: true,
                include_shares: true,
            },
            hosts: vec![
                NetworkHost {
                    ip: "192.168.1.50".into(),
                    mac: Some("AA:BB:CC:DD:EE:50".into()),
                    hostname: Some("impresora".into()),
                    vendor: Some("Brother Industries".into()),
                    device_type: "printer".into(),
                    is_gateway: false,
                    is_local: false,
                    latency_ms: Some(12),
                    discovery: "tcp".into(),
                    services: vec![NetworkService {
                        port: 9100,
                        protocol: "tcp".into(),
                        service: "jetdirect".into(),
                        banner: Some("ok".into()),
                    }],
                    shares: vec![NetworkShare {
                        name: "Public".into(),
                        comment: Some("Sala".into()),
                    }],
                    audit: HostAudit {
                        checked_at: Some(150),
                        admin_urls: vec![],
                        findings: vec![crate::network::models::SecurityFinding {
                            code: "service-9100".into(),
                            severity: "medium".into(),
                            category: "servicios".into(),
                            title: "Prueba".into(),
                            description: "Descripción".into(),
                            recommendation: "Recomendación".into(),
                            evidence: None,
                        }],
                        tunnels: vec![],
                    },
                },
                NetworkHost {
                    ip: "192.168.1.1".into(),
                    mac: Some("AA:BB:CC:DD:EE:01".into()),
                    hostname: Some("router".into()),
                    vendor: Some("TP-Link".into()),
                    device_type: "router".into(),
                    is_gateway: true,
                    is_local: false,
                    latency_ms: Some(3),
                    discovery: "gateway".into(),
                    services: vec![],
                    shares: vec![],
                    audit: HostAudit::default(),
                },
            ],
            wifi_networks: vec![WifiNetwork {
                ssid: "MiWiFi".into(),
                bssid: Some("11:22:33:44:55:66".into()),
                signal: Some(80),
                frequency: Some("2437 MHz".into()),
                security: Some("WPA2".into()),
                in_use: true,
            }],
            topology: TopologyGraph::default(),
            audit: ScanAudit {
                checked_at: Some(150),
                findings: vec![],
            },
            warnings: vec!["aviso de prueba".into()],
        }
    }

    fn initialized_connection() -> (tempfile::TempDir, Connection) {
        let directory = tempfile::tempdir().unwrap();
        let connection = crate::storage::initialize(directory.path()).unwrap();
        (directory, connection)
    }

    #[test]
    fn saves_and_loads_scan_with_topology() {
        let (_directory, connection) = initialized_connection();
        let scan = sample_scan();

        save_scan(&connection, &scan).unwrap();
        let loaded = get_scan(&connection, "scan-test").unwrap().unwrap();

        assert_eq!(loaded.id, scan.id);
        assert_eq!(loaded.request, scan.request);
        assert_eq!(loaded.warnings, scan.warnings);
        assert_eq!(loaded.hosts.len(), 2);
        assert_eq!(loaded.hosts[0].ip, "192.168.1.1");
        assert_eq!(loaded.hosts[1].services.len(), 1);
        assert_eq!(loaded.hosts[1].shares.len(), 1);
        assert_eq!(loaded.wifi_networks, scan.wifi_networks);
        assert!(!loaded.topology.nodes.is_empty());
        assert_eq!(loaded.audit.checked_at, Some(150));
        assert_eq!(loaded.hosts[1].audit.findings.len(), 1);
        assert_eq!(loaded.hosts[1].audit.findings[0].code, "service-9100");
        assert!(
            loaded
                .topology
                .nodes
                .iter()
                .any(|node| node.id == "service:host:192.168.1.50:9100")
        );
        assert!(
            loaded
                .topology
                .edges
                .iter()
                .any(|edge| edge.source == "gateway")
        );
        assert_eq!(loaded.topology, topology::build(&scan));
    }

    #[test]
    fn lists_summaries_and_deletes_scan_cascade() {
        let (_directory, connection) = initialized_connection();
        save_scan(&connection, &sample_scan()).unwrap();

        let summaries = list_scans(&connection).unwrap();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].host_count, 2);
        assert_eq!(summaries[0].open_port_count, 1);
        assert_eq!(summaries[0].subnet.as_deref(), Some("192.168.1.0/24"));

        delete_scan(&connection, "scan-test").unwrap();
        assert!(get_scan(&connection, "scan-test").unwrap().is_none());
        assert!(list_scans(&connection).unwrap().is_empty());
        assert!(delete_scan(&connection, "scan-test").is_err());

        let hosts: i64 = connection
            .query_row("SELECT COUNT(*) FROM network_hosts", [], |row| row.get(0))
            .unwrap();
        let services: i64 = connection
            .query_row("SELECT COUNT(*) FROM network_services", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(hosts, 0);
        assert_eq!(services, 0);
    }

    #[test]
    fn updates_host_audit_and_manages_report_snippets() {
        let (_directory, connection) = initialized_connection();
        save_scan(&connection, &sample_scan()).unwrap();

        let audit = HostAudit {
            checked_at: Some(999),
            admin_urls: vec!["http://192.168.1.50".into()],
            ..HostAudit::default()
        };
        update_host_audit(&connection, "scan-test", "192.168.1.50", &audit).unwrap();
        let loaded = get_scan(&connection, "scan-test").unwrap().unwrap();
        assert_eq!(loaded.hosts[1].audit.checked_at, Some(999));
        assert_eq!(
            loaded.hosts[1].audit.admin_urls,
            vec!["http://192.168.1.50".to_string()]
        );
        assert!(update_host_audit(&connection, "scan-test", "10.0.0.99", &audit).is_err());

        let snippet = crate::models::Snippet {
            id: "report-1".into(),
            title: "Informe".into(),
            content: "contenido".into(),
            tag: Some("red".into()),
            pinned: false,
            created_at: 123,
        };
        crate::storage::insert(&connection, &snippet).unwrap();
        insert_report_snippet(&connection, &snippet.id, Some("scan-test"), &loaded, 123).unwrap();
        assert_eq!(
            list_report_snippet_ids(&connection).unwrap(),
            vec!["report-1".to_string()]
        );
        let snapshot = get_report_snippet(&connection, "report-1")
            .unwrap()
            .unwrap();
        assert_eq!(snapshot.id, "scan-test");
        assert_eq!(snapshot.hosts.len(), 2);

        let duplicate = crate::models::Snippet {
            id: "report-2".into(),
            title: "Informe (copia)".into(),
            content: "contenido".into(),
            tag: Some("red".into()),
            pinned: false,
            created_at: 124,
        };
        crate::storage::insert(&connection, &duplicate).unwrap();
        copy_report_snippet(&connection, "report-1", "report-2", 124).unwrap();
        assert!(
            get_report_snippet(&connection, "report-2")
                .unwrap()
                .is_some()
        );

        crate::storage::delete(&connection, "report-1").unwrap();
        assert!(
            get_report_snippet(&connection, "report-1")
                .unwrap()
                .is_none()
        );
        assert_eq!(
            list_report_snippet_ids(&connection).unwrap(),
            vec!["report-2"]
        );
    }
}

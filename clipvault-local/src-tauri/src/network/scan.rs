use std::{
    collections::{BTreeMap, HashMap, HashSet},
    net::Ipv4Addr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use tokio::{sync::Semaphore, task::JoinSet};

use crate::network::{
    audit, discovery,
    models::{
        NetworkHost, NetworkScan, NetworkService, NetworkShare, ScanAudit, ScanProgress,
        ScanRequest, TopologyGraph, WifiNetwork,
    },
    netinfo, ports, topology, wifi,
};

const HOST_PROBE_CONCURRENCY: usize = 64;
const IDENTIFY_CONCURRENCY: usize = 16;
const PORT_SCAN_HOST_CONCURRENCY: usize = 6;
const MAX_SHARE_ERRORS: usize = 3;

#[derive(Debug, Clone)]
struct HostDraft {
    latency_ms: Option<u32>,
    discovery: String,
    is_gateway: bool,
    is_local: bool,
}

pub async fn run_scan(
    scan_id: String,
    request: ScanRequest,
    cancel: Arc<AtomicBool>,
    on_progress: impl Fn(ScanProgress) + Send + Sync,
) -> Result<NetworkScan, String> {
    request.validate()?;

    let started_at = netinfo::now_ms();
    let progress_id = scan_id.clone();
    let emit = |phase: &str, message: String, percent: u8, hosts_found: usize| {
        on_progress(ScanProgress {
            scan_id: progress_id.clone(),
            phase: phase.into(),
            message,
            percent,
            hosts_found,
        });
    };

    emit(
        "preparing",
        "Analizando interfaces y ruta por defecto...".into(),
        2,
        0,
    );

    let target = netinfo::detect_target()?;
    if !netinfo::is_private_ipv4(target.local_ip) {
        return Err(
            "El escaneo solo está permitido en redes IPv4 privadas (10/8, 172.16/12, 192.168/16, 100.64/10 o link-local)."
                .into(),
        );
    }

    let ports_to_scan = ports::resolve_ports(request.port_profile, &request.custom_ports)?;
    let gateway = target
        .gateway
        .filter(|gateway| netinfo::is_private_ipv4(*gateway));
    let target_set: HashSet<Ipv4Addr> = target.targets.iter().copied().collect();

    let mut warnings: Vec<String> = Vec::new();
    if target.truncated {
        warnings.push(format!(
            "La subred {} es más grande de lo permitido; se limitó el escaneo a {} direcciones cercanas a este equipo.",
            target.subnet,
            target.targets.len()
        ));
    }

    let mut drafts: BTreeMap<Ipv4Addr, HostDraft> = BTreeMap::new();
    drafts.insert(
        target.local_ip,
        HostDraft {
            latency_ms: None,
            discovery: "local".into(),
            is_gateway: gateway == Some(target.local_ip),
            is_local: true,
        },
    );
    if let Some(gateway_ip) = gateway {
        drafts.entry(gateway_ip).or_insert(HostDraft {
            latency_ms: None,
            discovery: "gateway".into(),
            is_gateway: true,
            is_local: gateway_ip == target.local_ip,
        });
    }

    // Fase 1: descubrimiento de hosts mediante TCP connect a la subred local.
    let probe_targets: Vec<Ipv4Addr> = target
        .targets
        .iter()
        .copied()
        .filter(|ip| netinfo::is_private_ipv4(*ip) && *ip != target.local_ip)
        .collect();

    if !cancel.load(Ordering::Relaxed) && !probe_targets.is_empty() {
        let semaphore = Arc::new(Semaphore::new(HOST_PROBE_CONCURRENCY));
        let mut tasks = JoinSet::new();
        let mut total = 0usize;

        for ip in probe_targets {
            let Ok(permit) = semaphore.clone().acquire_owned().await else {
                break;
            };
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            total += 1;
            let cancel_flag = cancel.clone();
            tasks.spawn(async move {
                let _permit = permit;
                if cancel_flag.load(Ordering::Relaxed) {
                    return (ip, None);
                }
                (ip, discovery::probe_host(ip).await)
            });
        }

        let mut completed = 0usize;
        let mut last_percent = 0u8;
        while let Some(result) = tasks.join_next().await {
            completed += 1;
            if let Ok((ip, Some(latency))) = result {
                drafts
                    .entry(ip)
                    .and_modify(|draft| {
                        if draft.latency_ms.is_none() {
                            draft.latency_ms = Some(latency);
                        }
                    })
                    .or_insert(HostDraft {
                        latency_ms: Some(latency),
                        discovery: "tcp".into(),
                        is_gateway: gateway == Some(ip),
                        is_local: false,
                    });
            }

            let fraction = completed as f32 / total.max(1) as f32;
            let percent = 5 + (fraction * 35.0) as u8;
            if percent > last_percent && (percent >= last_percent + 3 || completed == total) {
                last_percent = percent;
                emit(
                    "discovering",
                    format!("Sondeando {completed} de {total} direcciones de la red local..."),
                    percent,
                    drafts.len(),
                );
            }

            if cancel.load(Ordering::Relaxed) {
                tasks.abort_all();
                break;
            }
        }
    }

    // La tabla ARP complementa el descubrimiento con MACs y equipos que solo responden a ARP.
    let arp_entries = netinfo::read_arp_table();
    let mut arp_by_ip: HashMap<Ipv4Addr, String> = HashMap::new();
    for entry in arp_entries {
        if !target_set.contains(&entry.ip) || !netinfo::is_private_ipv4(entry.ip) {
            continue;
        }
        arp_by_ip.insert(entry.ip, entry.mac);
        drafts.entry(entry.ip).or_insert(HostDraft {
            latency_ms: None,
            discovery: "arp".into(),
            is_gateway: gateway == Some(entry.ip),
            is_local: entry.ip == target.local_ip,
        });
    }

    // Fase 2: resolución de nombres (DNS inverso, NetBIOS y nombre local).
    let mut hostnames: HashMap<Ipv4Addr, String> = HashMap::new();
    let identify_hosts: Vec<Ipv4Addr> = drafts.keys().copied().collect();
    if !cancel.load(Ordering::Relaxed) && !identify_hosts.is_empty() {
        let total = identify_hosts.len();
        let semaphore = Arc::new(Semaphore::new(IDENTIFY_CONCURRENCY));
        let local_name = discovery::local_hostname();
        let mut tasks = JoinSet::new();

        for ip in identify_hosts {
            let Ok(permit) = semaphore.clone().acquire_owned().await else {
                break;
            };
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            let is_local = ip == target.local_ip;
            let local_name = local_name.clone();
            tasks.spawn(async move {
                let _permit = permit;
                if is_local {
                    return (ip, local_name);
                }
                let (reverse, netbios) =
                    tokio::join!(discovery::resolve_hostname(ip), discovery::netbios_name(ip));
                (ip, reverse.or(netbios))
            });
        }

        let mut completed = 0usize;
        let mut last_percent = 0u8;
        while let Some(result) = tasks.join_next().await {
            completed += 1;
            if let Ok((ip, Some(name))) = result {
                hostnames.insert(ip, name);
            }
            let percent = 40 + ((completed as f32 / total.max(1) as f32) * 15.0) as u8;
            if percent > last_percent {
                last_percent = percent;
                emit(
                    "identifying",
                    format!("Identificando equipos ({completed}/{total})..."),
                    percent,
                    drafts.len(),
                );
            }
            if cancel.load(Ordering::Relaxed) {
                tasks.abort_all();
                break;
            }
        }
    }

    // Fase 3: escaneo TCP de puertos y banners básicos.
    let mut services_by_host: HashMap<Ipv4Addr, Vec<NetworkService>> = HashMap::new();
    let host_ips: Vec<Ipv4Addr> = drafts.keys().copied().collect();
    if !cancel.load(Ordering::Relaxed) && !host_ips.is_empty() {
        let total = host_ips.len();
        let semaphore = Arc::new(Semaphore::new(PORT_SCAN_HOST_CONCURRENCY));
        let mut tasks = JoinSet::new();

        for ip in host_ips {
            let Ok(permit) = semaphore.clone().acquire_owned().await else {
                break;
            };
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            let ports = ports_to_scan.clone();
            let cancel_flag = cancel.clone();
            tasks.spawn(async move {
                let _permit = permit;
                let services = ports::scan_host(ip, &ports, &cancel_flag).await;
                (ip, services)
            });
        }

        let mut completed = 0usize;
        let mut last_percent = 0u8;
        while let Some(result) = tasks.join_next().await {
            completed += 1;
            if let Ok((ip, services)) = result {
                services_by_host.insert(ip, services);
            }
            let percent = 55 + ((completed as f32 / total.max(1) as f32) * 30.0) as u8;
            if percent > last_percent || completed == total {
                last_percent = percent;
                emit(
                    "ports",
                    format!("Escaneando puertos ({completed}/{total} equipos)..."),
                    percent.min(85),
                    drafts.len(),
                );
            }
            if cancel.load(Ordering::Relaxed) {
                tasks.abort_all();
                break;
            }
        }
    }

    // Fase 4: recursos compartidos SMB anónimos (opcional, solo metadatos).
    let mut shares_by_host: HashMap<Ipv4Addr, Vec<NetworkShare>> = HashMap::new();
    if request.include_shares && !cancel.load(Ordering::Relaxed) {
        emit(
            "shares",
            "Consultando recursos compartidos SMB visibles...".into(),
            87,
            drafts.len(),
        );
        if ports::smbclient_available().await {
            let candidates: Vec<Ipv4Addr> = drafts
                .keys()
                .copied()
                .filter(|ip| {
                    services_by_host.get(ip).is_some_and(|services| {
                        services
                            .iter()
                            .any(|service| service.port == 445 || service.port == 139)
                    })
                })
                .collect();
            let total = candidates.len().max(1);
            let mut share_errors = 0usize;

            for (index, ip) in candidates.into_iter().enumerate() {
                if cancel.load(Ordering::Relaxed) {
                    break;
                }
                match ports::list_anonymous_shares(ip).await {
                    Ok(shares) if !shares.is_empty() => {
                        shares_by_host.insert(ip, shares);
                    }
                    Ok(_) => {}
                    Err(error) => {
                        if share_errors < MAX_SHARE_ERRORS {
                            warnings.push(error);
                        }
                        share_errors += 1;
                    }
                }
                let percent = 87 + (((index + 1) as f32 / total as f32) * 5.0) as u8;
                emit(
                    "shares",
                    format!(
                        "Consultando recursos compartidos ({}/{})...",
                        index + 1,
                        total
                    ),
                    percent.min(92),
                    drafts.len(),
                );
            }
        } else {
            warnings.push(
                "No se listaron recursos compartidos: 'smbclient' no está instalado o no está disponible en PATH."
                    .into(),
            );
        }
    }

    // Fase 5: redes Wi-Fi cercanas (opcional).
    let mut wifi_networks: Vec<WifiNetwork> = Vec::new();
    let mut ssid: Option<String> = None;
    if request.include_wifi && !cancel.load(Ordering::Relaxed) {
        emit(
            "wifi",
            "Listando redes Wi-Fi cercanas...".into(),
            94,
            drafts.len(),
        );
        match wifi::list_networks().await {
            Ok(networks) => {
                ssid = wifi::in_use_ssid(&networks);
                wifi_networks = networks;
            }
            Err(error) => warnings.push(error),
        }
    }

    let mut hosts: Vec<NetworkHost> = Vec::with_capacity(drafts.len());
    for (ip, draft) in &drafts {
        let mac = arp_by_ip.get(ip).cloned();
        let hostname = hostnames.get(ip).cloned();
        let vendor = discovery::vendor_for(mac.as_deref());
        let mut host = NetworkHost {
            ip: ip.to_string(),
            mac,
            hostname,
            vendor,
            device_type: String::new(),
            is_gateway: draft.is_gateway,
            is_local: draft.is_local,
            latency_ms: draft.latency_ms,
            discovery: draft.discovery.clone(),
            services: services_by_host.remove(ip).unwrap_or_default(),
            shares: shares_by_host.remove(ip).unwrap_or_default(),
            audit: Default::default(),
        };
        host.device_type = discovery::classify_host(&host);
        hosts.push(host);
    }
    hosts.sort_by_key(|host| topology::ip_key(&host.ip));

    let cancelled = cancel.load(Ordering::Relaxed);
    let mut scan = NetworkScan {
        id: scan_id,
        started_at,
        finished_at: Some(netinfo::now_ms()),
        status: if cancelled { "cancelled" } else { "completed" }.into(),
        interface_name: Some(target.interface.clone()),
        local_ip: Some(target.local_ip.to_string()),
        subnet: Some(target.subnet.clone()),
        gateway_ip: gateway.map(|gateway| gateway.to_string()),
        ssid,
        request,
        hosts,
        wifi_networks,
        topology: TopologyGraph::default(),
        audit: ScanAudit::default(),
        warnings,
    };
    let graph = topology::build(&scan);
    scan.topology = graph;

    if !cancel.load(Ordering::Relaxed) {
        emit(
            "audit",
            "Evaluando exposición, cabeceras web y accesos remotos...".into(),
            97,
            scan.hosts.len(),
        );
        audit::enrich_scan(&mut scan, cancel.clone()).await;
    }

    emit(
        "done",
        if cancelled {
            "Escaneo cancelado; se guardaron los resultados parciales.".into()
        } else {
            "Escaneo completado.".into()
        },
        100,
        scan.hosts.len(),
    );

    Ok(scan)
}

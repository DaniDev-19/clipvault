use crate::network::models::{
    NetworkHost, NetworkScan, NetworkService, TopologyEdge, TopologyGraph, TopologyNode,
};

pub(crate) fn ip_key(ip: &str) -> u32 {
    ip.parse::<std::net::Ipv4Addr>()
        .map(u32::from)
        .unwrap_or(u32::MAX)
}

fn host_node_id(host: &NetworkHost, gateway_ip: Option<&str>) -> String {
    if gateway_ip == Some(host.ip.as_str()) {
        "gateway".into()
    } else if host.is_local {
        "local".into()
    } else {
        format!("host:{}", host.ip)
    }
}

/// Construye el grafo de topología a partir de los datos observados en un escaneo.
///
/// - Las aristas `service` son observadas (puerto TCP abierto).
/// - Las aristas `lan` y `wan` son inferidas a partir de la subred y la puerta de enlace,
///   y se marcan como tales para no presentar suposiciones como hechos.
pub fn build(scan: &NetworkScan) -> TopologyGraph {
    let mut nodes: Vec<TopologyNode> = Vec::new();
    let mut edges: Vec<TopologyEdge> = Vec::new();

    nodes.push(TopologyNode {
        id: "internet".into(),
        kind: "internet".into(),
        label: "Internet".into(),
        subtitle: Some("Salida WAN".into()),
        ip: None,
        port: None,
    });

    let gateway_ip = scan.gateway_ip.as_deref();
    let gateway_host =
        gateway_ip.and_then(|gateway| scan.hosts.iter().find(|host| host.ip == gateway));

    if let Some(gateway) = gateway_ip {
        let label = gateway_host
            .and_then(|host| host.hostname.clone())
            .unwrap_or_else(|| "Router / Gateway".into());
        let subtitle = match &scan.ssid {
            Some(ssid) => Some(format!("{gateway} · Wi-Fi {ssid}")),
            None => Some(gateway.to_string()),
        };
        nodes.push(TopologyNode {
            id: "gateway".into(),
            kind: "router".into(),
            label,
            subtitle,
            ip: Some(gateway.to_string()),
            port: None,
        });
        edges.push(TopologyEdge {
            id: "edge:internet:gateway".into(),
            source: "internet".into(),
            target: "gateway".into(),
            label: "WAN".into(),
            kind: "wan".into(),
            confidence: "inferred".into(),
            evidence: "Puerta de enlace por defecto detectada en la tabla de rutas del sistema."
                .into(),
        });
    }

    let mut hosts: Vec<&NetworkHost> = scan.hosts.iter().collect();
    hosts.sort_by_key(|host| ip_key(&host.ip));

    let mut has_local_node = false;

    for host in hosts {
        let node_id = host_node_id(host, gateway_ip);
        let is_gateway_node = node_id == "gateway";

        if !is_gateway_node {
            if node_id == "local" {
                has_local_node = true;
            }
            let label = host.hostname.clone().unwrap_or_else(|| {
                if host.is_local {
                    "Este equipo".into()
                } else {
                    host.ip.clone()
                }
            });
            let subtitle = if host.is_local {
                Some(format!("{} · este equipo", host.ip))
            } else {
                Some(host.ip.clone())
            };
            nodes.push(TopologyNode {
                id: node_id.clone(),
                kind: if host.is_local {
                    "local".into()
                } else {
                    "device".into()
                },
                label,
                subtitle,
                ip: Some(host.ip.clone()),
                port: None,
            });

            if gateway_ip.is_some() {
                let evidence = if host.mac.is_some() {
                    "Misma subred local; MAC observada en la tabla ARP."
                } else {
                    "Misma subred local; el equipo respondió a un sondeo TCP directo."
                };
                edges.push(TopologyEdge {
                    id: format!("edge:gateway:{node_id}"),
                    source: "gateway".into(),
                    target: node_id.clone(),
                    label: "LAN".into(),
                    kind: "lan".into(),
                    confidence: "inferred".into(),
                    evidence: evidence.into(),
                });
            }
        }

        let mut services: Vec<&NetworkService> = host.services.iter().collect();
        services.sort_by_key(|service| service.port);
        for service in services {
            let service_id = format!("service:{}:{}", node_id, service.port);
            nodes.push(TopologyNode {
                id: service_id.clone(),
                kind: "service".into(),
                label: format!("{}/{}", service.port, service.protocol),
                subtitle: Some(service.service.clone()),
                ip: Some(host.ip.clone()),
                port: Some(service.port),
            });
            edges.push(TopologyEdge {
                id: format!("edge:{}:{}", node_id, service.port),
                source: node_id.clone(),
                target: service_id,
                label: service.service.clone(),
                kind: "service".into(),
                confidence: "observed".into(),
                evidence: format!(
                    "Puerto {} abierto: la conexión TCP se completó correctamente.",
                    service.port
                ),
            });
        }
    }

    if gateway_ip.is_none() && has_local_node {
        edges.push(TopologyEdge {
            id: "edge:internet:local".into(),
            source: "internet".into(),
            target: "local".into(),
            label: "Red local".into(),
            kind: "uplink".into(),
            confidence: "inferred".into(),
            evidence: "No se detectó puerta de enlace por defecto; se muestra la interfaz local."
                .into(),
        });
    }

    TopologyGraph { nodes, edges }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::models::{PortProfile, ScanRequest};

    fn sample_scan(gateway_ip: Option<&str>) -> NetworkScan {
        let mut gateway = NetworkHost {
            ip: "192.168.1.1".into(),
            mac: Some("AA:BB:CC:DD:EE:01".into()),
            hostname: Some("router-casa".into()),
            vendor: Some("TP-Link".into()),
            device_type: "router".into(),
            is_gateway: true,
            is_local: false,
            latency_ms: Some(3),
            discovery: "gateway".into(),
            services: vec![NetworkService {
                port: 443,
                protocol: "tcp".into(),
                service: "https".into(),
                banner: None,
            }],
            shares: vec![],
            audit: Default::default(),
        };
        if gateway_ip.is_none() {
            gateway.is_gateway = false;
            gateway.hostname = None;
        }
        let local = NetworkHost {
            ip: "192.168.1.20".into(),
            mac: Some("AA:BB:CC:DD:EE:20".into()),
            hostname: Some("mi-pc".into()),
            vendor: Some("Intel".into()),
            device_type: "computer".into(),
            is_gateway: false,
            is_local: true,
            latency_ms: None,
            discovery: "local".into(),
            services: vec![],
            shares: vec![],
            audit: Default::default(),
        };
        let printer = NetworkHost {
            ip: "192.168.1.50".into(),
            mac: None,
            hostname: None,
            vendor: Some("Brother Industries".into()),
            device_type: "printer".into(),
            is_gateway: false,
            is_local: false,
            latency_ms: Some(8),
            discovery: "tcp".into(),
            services: vec![NetworkService {
                port: 9100,
                protocol: "tcp".into(),
                service: "jetdirect".into(),
                banner: None,
            }],
            shares: vec![],
            audit: Default::default(),
        };
        NetworkScan {
            id: "scan-1".into(),
            started_at: 1,
            finished_at: Some(2),
            status: "completed".into(),
            interface_name: Some("wlan0".into()),
            local_ip: Some("192.168.1.20".into()),
            subnet: Some("192.168.1.0/24".into()),
            gateway_ip: gateway_ip.map(str::to_string),
            ssid: Some("MiWiFi".into()),
            request: ScanRequest {
                port_profile: PortProfile::Quick,
                custom_ports: vec![],
                include_wifi: false,
                include_shares: false,
            },
            hosts: vec![local, gateway, printer],
            wifi_networks: vec![],
            topology: TopologyGraph::default(),
            audit: Default::default(),
            warnings: vec![],
        }
    }

    #[test]
    fn builds_star_topology_with_services() {
        let scan = sample_scan(Some("192.168.1.1"));
        let graph = build(&scan);

        let ids: Vec<&str> = graph.nodes.iter().map(|node| node.id.as_str()).collect();
        assert!(ids.contains(&"internet"));
        assert!(ids.contains(&"gateway"));
        assert!(ids.contains(&"local"));
        assert!(ids.contains(&"host:192.168.1.50"));
        assert!(!ids.contains(&"service:local:0"));
        assert!(ids.contains(&"service:gateway:443"));
        assert!(ids.contains(&"service:host:192.168.1.50:9100"));

        assert!(graph.edges.iter().any(|edge| {
            edge.source == "internet" && edge.target == "gateway" && edge.kind == "wan"
        }));
        assert!(graph.edges.iter().any(|edge| {
            edge.source == "gateway"
                && edge.target == "host:192.168.1.50"
                && edge.kind == "lan"
                && edge.confidence == "inferred"
        }));
        assert!(graph.edges.iter().any(|edge| {
            edge.source == "gateway"
                && edge.target == "service:gateway:443"
                && edge.kind == "service"
                && edge.confidence == "observed"
        }));
    }

    #[test]
    fn handles_missing_gateway() {
        let scan = sample_scan(None);
        let graph = build(&scan);
        assert!(graph.nodes.iter().all(|node| node.kind != "router"));
        assert!(graph.edges.iter().any(|edge| {
            edge.source == "internet" && edge.target == "local" && edge.kind == "uplink"
        }));
    }
}

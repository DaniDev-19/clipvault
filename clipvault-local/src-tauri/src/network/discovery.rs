use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::{Duration, Instant},
};

use tokio::{
    net::{TcpStream, UdpSocket},
    task::JoinSet,
    time::timeout,
};

use crate::network::{models::NetworkHost, vendor};

const DISCOVERY_PORTS: &[u16] = &[80, 443, 445, 22, 3389];
const PROBE_TIMEOUT: Duration = Duration::from_millis(600);
const DNS_TIMEOUT: Duration = Duration::from_millis(1200);
const NETBIOS_TIMEOUT: Duration = Duration::from_millis(350);

/// Comprueba si un host acepta conexiones TCP o responde con RST en la subred local.
/// Es un sondeo TCP connect estándar: no usa ICMP crudo ni técnicas de evasión.
pub async fn probe_host(ip: Ipv4Addr) -> Option<u32> {
    let mut tasks = JoinSet::new();
    for port in DISCOVERY_PORTS {
        tasks.spawn(async move {
            let address = SocketAddr::from((ip, *port));
            let started = Instant::now();
            match timeout(PROBE_TIMEOUT, TcpStream::connect(address)).await {
                Ok(Ok(_stream)) => Some(started.elapsed().as_millis() as u32),
                Ok(Err(error)) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                    Some(started.elapsed().as_millis() as u32)
                }
                _ => None,
            }
        });
    }

    let mut best: Option<u32> = None;
    while let Some(result) = tasks.join_next().await {
        if let Ok(Some(latency)) = result {
            best = Some(best.map_or(latency, |current| current.min(latency)));
            tasks.abort_all();
            break;
        }
    }
    best
}

pub async fn resolve_hostname(ip: Ipv4Addr) -> Option<String> {
    let address = IpAddr::V4(ip);
    let lookup = tokio::task::spawn_blocking(move || dns_lookup::lookup_addr(&address));
    match timeout(DNS_TIMEOUT, lookup).await {
        Ok(Ok(Ok(name))) => clean_hostname(&name, ip),
        _ => None,
    }
}

/// Consulta NetBIOS node status (UDP 137) para obtener el nombre de equipos Windows/Samba.
pub async fn netbios_name(ip: Ipv4Addr) -> Option<String> {
    let socket = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    socket.connect(SocketAddr::from((ip, 137))).await.ok()?;
    socket.send(&build_netbios_query()).await.ok()?;

    let mut buffer = [0u8; 512];
    let length = timeout(NETBIOS_TIMEOUT, socket.recv(&mut buffer))
        .await
        .ok()?
        .ok()?;
    parse_netbios_response(&buffer[..length], ip)
}

fn build_netbios_query() -> Vec<u8> {
    let mut packet = vec![
        0x13, 0x37, // transaction id
        0x00, 0x00, // flags: query
        0x00, 0x01, // questions: 1
        0x00, 0x00, // answers
        0x00, 0x00, // authority
        0x00, 0x00, // additional
    ];
    packet.push(0x20);
    packet.push(b'*');
    packet.extend_from_slice(&[0u8; 31]);
    packet.push(0x00);
    packet.extend_from_slice(&[0x00, 0x21, 0x00, 0x01]); // NBSTAT, IN
    packet
}

fn parse_netbios_response(packet: &[u8], ip: Ipv4Addr) -> Option<String> {
    if packet.len() < 12 {
        return None;
    }
    let transaction_id = u16::from_be_bytes([packet[0], packet[1]]);
    if transaction_id != 0x1337 {
        return None;
    }
    let question_count = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let answer_count = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    if answer_count == 0 {
        return None;
    }

    let mut offset = 12;
    for _ in 0..question_count {
        offset = skip_dns_name(packet, offset)?;
        offset = offset.checked_add(4)?;
        if offset > packet.len() {
            return None;
        }
    }

    offset = skip_dns_name(packet, offset)?;
    if offset + 10 > packet.len() {
        return None;
    }
    let record_type = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
    let data_length = u16::from_be_bytes([packet[offset + 8], packet[offset + 9]]) as usize;
    offset += 10;
    if record_type != 0x0021 || offset + data_length > packet.len() {
        return None;
    }

    let data = &packet[offset..offset + data_length];
    let count = *data.first()? as usize;
    let mut names = Vec::new();
    for index in 0..count {
        let start = 1 + index * 18;
        if start + 18 > data.len() {
            break;
        }
        let suffix = data[start + 15];
        if let Some(name) = decode_netbios_name(&data[start..start + 15]) {
            names.push((name, suffix));
        }
    }

    let chosen = names
        .iter()
        .find(|(_, suffix)| *suffix == 0x00)
        .map(|(name, _)| name.clone())
        .or_else(|| names.into_iter().next().map(|(name, _)| name))?;
    clean_hostname(&chosen, ip)
}

fn skip_dns_name(packet: &[u8], mut offset: usize) -> Option<usize> {
    loop {
        let length = *packet.get(offset)?;
        if length == 0 {
            return Some(offset + 1);
        }
        if length & 0xc0 == 0xc0 {
            return Some(offset + 2);
        }
        offset += 1 + length as usize;
        if offset > packet.len() {
            return None;
        }
    }
}

fn decode_netbios_name(raw: &[u8]) -> Option<String> {
    let end = raw.iter().position(|byte| *byte == 0).unwrap_or(raw.len());
    let name: String = raw[..end]
        .iter()
        .filter(|byte| byte.is_ascii_graphic() || **byte == b' ')
        .map(|byte| *byte as char)
        .collect();
    let name = name.trim();
    if name.is_empty() {
        None
    } else {
        Some(name.to_string())
    }
}

fn clean_hostname(raw: &str, ip: Ipv4Addr) -> Option<String> {
    let name = raw.trim().trim_end_matches('.').trim();
    if name.is_empty() || name.len() > 253 {
        return None;
    }
    if name == ip.to_string()
        || name.eq_ignore_ascii_case("localhost")
        || name.eq_ignore_ascii_case("localhost.localdomain")
    {
        return None;
    }
    let valid = name
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.'));
    if valid { Some(name.to_string()) } else { None }
}

pub fn local_hostname() -> Option<String> {
    #[cfg(target_os = "linux")]
    if let Ok(content) = std::fs::read_to_string("/etc/hostname") {
        let name = content.trim();
        if !name.is_empty() {
            return Some(name.to_string());
        }
    }

    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .map(|name| name.trim().to_string())
        .filter(|name| !name.is_empty())
}

pub fn vendor_for(mac: Option<&str>) -> Option<String> {
    mac.and_then(vendor::lookup)
}

fn contains_any(text: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| text.contains(needle))
}

/// Heurística conservadora para etiquetar el tipo de dispositivo según nombre, fabricante y puertos.
pub fn classify_host(host: &NetworkHost) -> String {
    if host.is_gateway {
        return "router".into();
    }
    if host.is_local {
        return "computer".into();
    }

    let text = format!(
        "{} {}",
        host.hostname.as_deref().unwrap_or_default(),
        host.vendor.as_deref().unwrap_or_default()
    )
    .to_lowercase();
    let has_port = |port: u16| host.services.iter().any(|service| service.port == port);
    let any_port = |ports: &[u16]| ports.iter().any(|port| has_port(*port));

    if any_port(&[9100, 515])
        || contains_any(
            &text,
            &[
                "printer",
                "impresora",
                "epson",
                "brother",
                "lexmark",
                "xerox",
                "kyocera",
                "canon",
            ],
        )
    {
        return "printer".into();
    }
    if any_port(&[554, 8554])
        || contains_any(
            &text,
            &[
                "camera",
                "camara",
                "ipcam",
                "ipc",
                "hikvision",
                "dahua",
                "reolink",
                "webcam",
            ],
        )
    {
        return "camera".into();
    }
    if contains_any(
        &text,
        &[
            "nas",
            "synology",
            "qnap",
            "diskstation",
            "truenas",
            "freenas",
            "openmediavault",
        ],
    ) {
        return "nas".into();
    }
    if contains_any(
        &text,
        &[
            "iphone", "ipad", "android", "galaxy", "pixel", "oneplus", "xiaomi", "redmi",
            "motorola", "huawei",
        ],
    ) {
        return "mobile".into();
    }
    if contains_any(
        &text,
        &[
            "espressif",
            "tuya",
            "shelly",
            "sonoff",
            "philips",
            "signify",
            "aqara",
        ],
    ) || any_port(&[1883, 8883])
    {
        return "iot".into();
    }
    if contains_any(
        &text,
        &["server", "servidor", "proxmox", "unraid", "pve", "esxi"],
    ) || (any_port(&[22, 445])
        && contains_any(
            &text,
            &["srv", "ubuntu", "debian", "centos", "fedora", "alpine"],
        ))
    {
        return "server".into();
    }

    "device".into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::models::NetworkService;

    fn host(services: &[u16], hostname: Option<&str>) -> NetworkHost {
        NetworkHost {
            ip: "192.168.1.50".into(),
            mac: None,
            hostname: hostname.map(str::to_string),
            vendor: None,
            device_type: String::new(),
            is_gateway: false,
            is_local: false,
            latency_ms: None,
            discovery: "tcp".into(),
            services: services
                .iter()
                .map(|port| NetworkService {
                    port: *port,
                    protocol: "tcp".into(),
                    service: "test".into(),
                    banner: None,
                })
                .collect(),
            shares: vec![],
            audit: Default::default(),
        }
    }

    #[test]
    fn classifies_gateway_and_local_first() {
        let mut gateway = host(&[], None);
        gateway.is_gateway = true;
        assert_eq!(classify_host(&gateway), "router");

        let mut local = host(&[], None);
        local.is_local = true;
        assert_eq!(classify_host(&local), "computer");
    }

    #[test]
    fn classifies_by_ports_and_name() {
        assert_eq!(classify_host(&host(&[9100], None)), "printer");
        assert_eq!(classify_host(&host(&[554], None)), "camera");
        assert_eq!(classify_host(&host(&[], Some("Synology-NAS"))), "nas");
        assert_eq!(classify_host(&host(&[], Some("iPhone-de-Juan"))), "mobile");
        assert_eq!(classify_host(&host(&[1883], None)), "iot");
        assert_eq!(classify_host(&host(&[22], Some("srv-web"))), "server");
        assert_eq!(classify_host(&host(&[80], Some("desktop-abc"))), "device");
    }

    #[test]
    fn rejects_placeholder_hostnames() {
        let ip = Ipv4Addr::new(192, 168, 1, 20);
        assert_eq!(clean_hostname("192.168.1.20", ip), None);
        assert_eq!(clean_hostname("localhost", ip), None);
        assert_eq!(
            clean_hostname("pc-sala.local.", ip).as_deref(),
            Some("pc-sala.local")
        );
    }

    #[test]
    fn parses_netbios_node_status_answer() {
        let name = b"PC-PRUEBA      ";
        let mut packet = vec![
            0x13, 0x37, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];
        packet.extend_from_slice(&[0xc0, 0x0c]); // pointer al nombre de la respuesta
        packet.extend_from_slice(&[0x00, 0x21, 0x00, 0x01]); // NBSTAT, IN
        packet.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // TTL
        packet.extend_from_slice(&[0x00, 0x13]); // RDLENGTH = 19
        packet.push(0x01); // 1 nombre
        packet.extend_from_slice(name);
        packet.push(0x00); // suffix workstation
        packet.extend_from_slice(&[0x04, 0x00]); // flags

        assert_eq!(
            parse_netbios_response(&packet, Ipv4Addr::new(192, 168, 1, 50)).as_deref(),
            Some("PC-PRUEBA")
        );
    }

    #[test]
    fn ignores_netbios_packets_with_other_transaction_id() {
        let packet = vec![0u8; 40];
        assert_eq!(
            parse_netbios_response(&packet, Ipv4Addr::new(192, 168, 1, 50)),
            None
        );
    }

    #[test]
    fn builds_well_formed_netbios_query() {
        let query = build_netbios_query();
        assert_eq!(&query[..2], &[0x13, 0x37]);
        assert_eq!(query.len(), 50);
        assert_eq!(query[12], 0x20);
        assert_eq!(query[13], b'*');
        assert_eq!(&query[46..], &[0x00, 0x21, 0x00, 0x01]);
    }
}

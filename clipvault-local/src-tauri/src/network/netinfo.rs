use std::{
    net::Ipv4Addr,
    time::{SystemTime, UNIX_EPOCH},
};

use if_addrs::{IfAddr, get_if_addrs};

use crate::network::models::{InterfaceInfo, LocalNetworkInfo};

const MAX_TARGETS: usize = 1024;
const MIN_SCANNED_PREFIX: u8 = 22;

#[derive(Debug, Clone)]
pub struct TargetNetwork {
    pub interface: String,
    pub local_ip: Ipv4Addr,
    pub subnet: String,
    pub gateway: Option<Ipv4Addr>,
    pub targets: Vec<Ipv4Addr>,
    pub truncated: bool,
}

#[derive(Debug, Clone)]
struct InterfaceV4 {
    name: String,
    ip: Ipv4Addr,
    netmask: Ipv4Addr,
    prefix_len: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArpEntry {
    pub ip: Ipv4Addr,
    pub mac: String,
    pub interface: Option<String>,
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or_default()
}

pub fn is_private_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    ip.is_private() || ip.is_link_local() || (octets[0] == 100 && (octets[1] & 0xc0) == 64)
}

fn ipv4_interfaces() -> Vec<InterfaceV4> {
    let Ok(interfaces) = get_if_addrs() else {
        return Vec::new();
    };

    interfaces
        .into_iter()
        .filter_map(|interface| match interface.addr {
            IfAddr::V4(address) if !address.ip.is_loopback() && !address.ip.is_unspecified() => {
                let prefix_len = if address.prefixlen == 0 {
                    u32::from(address.netmask).count_ones() as u8
                } else {
                    address.prefixlen
                };
                Some(InterfaceV4 {
                    name: interface.name,
                    ip: address.ip,
                    netmask: address.netmask,
                    prefix_len,
                })
            }
            _ => None,
        })
        .collect()
}

#[cfg(target_os = "linux")]
fn default_route() -> Option<(String, Option<Ipv4Addr>)> {
    let content = std::fs::read_to_string("/proc/net/route").ok()?;
    for line in content.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 8 {
            continue;
        }
        let flags = u32::from_str_radix(fields[3], 16).unwrap_or(0);
        let is_default = fields[1] == "00000000" && fields[7] == "00000000" && flags & 0x1 != 0;
        if !is_default {
            continue;
        }
        let gateway = parse_gateway_hex(fields[2]).filter(|gateway| !gateway.is_unspecified());
        return Some((fields[0].to_string(), gateway));
    }
    None
}

#[cfg(not(target_os = "linux"))]
fn default_route() -> Option<(String, Option<Ipv4Addr>)> {
    None
}

pub(crate) fn parse_gateway_hex(value: &str) -> Option<Ipv4Addr> {
    let raw = u32::from_str_radix(value, 16).ok()?;
    Some(Ipv4Addr::from(raw.swap_bytes()))
}

fn mask_from_prefix(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix_len)
    }
}

fn network_address(ip: Ipv4Addr, prefix_len: u8) -> Ipv4Addr {
    Ipv4Addr::from(u32::from(ip) & mask_from_prefix(prefix_len))
}

fn enumerate_hosts(
    local_ip: Ipv4Addr,
    prefix_len: u8,
    gateway: Option<Ipv4Addr>,
) -> (Vec<Ipv4Addr>, bool) {
    let mut truncated = false;
    let effective_prefix = if prefix_len < MIN_SCANNED_PREFIX {
        truncated = true;
        24
    } else {
        prefix_len.min(32)
    };

    if effective_prefix >= 31 {
        let mut hosts = vec![local_ip];
        if let Some(gateway) = gateway
            && gateway != local_ip
        {
            hosts.push(gateway);
        }
        return (hosts, truncated);
    }

    let network = u32::from(network_address(local_ip, effective_prefix));
    let mask = mask_from_prefix(effective_prefix);
    let broadcast = network | !mask;
    let first = network.saturating_add(1);
    let last = broadcast.saturating_sub(1);

    let mut hosts = Vec::new();
    let mut current = first;
    while current <= last && hosts.len() < MAX_TARGETS {
        hosts.push(Ipv4Addr::from(current));
        current = current.saturating_add(1);
    }
    if current <= last {
        truncated = true;
    }

    (hosts, truncated)
}

/// Detecta la interfaz principal, su subred y el gateway por defecto.
pub fn detect_target() -> Result<TargetNetwork, String> {
    let interfaces = ipv4_interfaces();
    if interfaces.is_empty() {
        return Err("No se encontró ninguna interfaz IPv4 activa.".into());
    }

    let route = default_route();
    let selected = route
        .as_ref()
        .and_then(|(name, _)| interfaces.iter().find(|interface| &interface.name == name))
        .or_else(|| {
            interfaces
                .iter()
                .find(|interface| is_private_ipv4(interface.ip))
        })
        .unwrap_or(&interfaces[0]);

    let gateway = route
        .as_ref()
        .filter(|(name, _)| name == &selected.name)
        .and_then(|(_, gateway)| *gateway);

    let subnet = format!(
        "{}/{}",
        network_address(selected.ip, selected.prefix_len),
        selected.prefix_len
    );
    let (targets, truncated) = enumerate_hosts(selected.ip, selected.prefix_len, gateway);

    Ok(TargetNetwork {
        interface: selected.name.clone(),
        local_ip: selected.ip,
        subnet,
        gateway,
        targets,
        truncated,
    })
}

pub fn local_info() -> LocalNetworkInfo {
    let interfaces = ipv4_interfaces();
    let target = detect_target().ok();

    let interface_infos = interfaces
        .iter()
        .map(|interface| InterfaceInfo {
            name: interface.name.clone(),
            ip: interface.ip.to_string(),
            netmask: interface.netmask.to_string(),
            cidr: format!("{}/{}", interface.ip, interface.prefix_len),
            is_primary: target.as_ref().is_some_and(|target| {
                target.interface == interface.name && target.local_ip == interface.ip
            }),
            is_wireless: is_wireless_interface(&interface.name),
        })
        .collect();

    LocalNetworkInfo {
        interfaces: interface_infos,
        primary_interface: target.as_ref().map(|target| target.interface.clone()),
        local_ip: target.as_ref().map(|target| target.local_ip.to_string()),
        subnet: target.as_ref().map(|target| target.subnet.clone()),
        gateway_ip: target
            .as_ref()
            .and_then(|target| target.gateway)
            .map(|gateway| gateway.to_string()),
        ssid: None,
        wifi_available: false,
        wifi_error: None,
        scan_target_count: target.as_ref().map_or(0, |target| target.targets.len()),
    }
}

/// Normaliza una MAC a `AA:BB:CC:DD:EE:FF`. Devuelve `None` si no es válida.
pub fn normalize_mac(raw: &str) -> Option<String> {
    let hex: String = raw
        .chars()
        .filter(|character| character.is_ascii_hexdigit())
        .map(|character| character.to_ascii_uppercase())
        .collect();
    if hex.len() < 12 {
        return None;
    }
    let hex = &hex[..12];
    if hex == "000000000000" || hex == "FFFFFFFFFFFF" {
        return None;
    }
    let pairs: Vec<String> = (0..6)
        .map(|index| hex[index * 2..index * 2 + 2].to_string())
        .collect();
    Some(pairs.join(":"))
}

#[cfg(target_os = "linux")]
fn read_arp_table_raw() -> Vec<ArpEntry> {
    let Ok(content) = std::fs::read_to_string("/proc/net/arp") else {
        return Vec::new();
    };

    content
        .lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 6 {
                return None;
            }
            let flags = u32::from_str_radix(fields[2].trim_start_matches("0x"), 16).unwrap_or(0);
            if flags == 0 {
                return None;
            }
            let ip = fields[0].parse::<Ipv4Addr>().ok()?;
            let mac = normalize_mac(fields[3])?;
            let interface = Some(fields[5].to_string()).filter(|name| !name.is_empty());
            Some(ArpEntry { ip, mac, interface })
        })
        .collect()
}

#[cfg(not(target_os = "linux"))]
fn read_arp_table_raw() -> Vec<ArpEntry> {
    let Ok(output) = std::process::Command::new("arp").arg("-a").output() else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let mut entries = Vec::new();
    for line in text.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let Some(ip) = tokens.iter().find_map(|token| {
            let candidate = token.trim_matches(|character| matches!(character, '(' | ')'));
            candidate.parse::<Ipv4Addr>().ok()
        }) else {
            continue;
        };
        let Some(mac) = tokens.iter().find_map(|token| normalize_mac(token)) else {
            continue;
        };
        entries.push(ArpEntry {
            ip,
            mac,
            interface: None,
        });
    }
    entries
}

pub fn read_arp_table() -> Vec<ArpEntry> {
    let mut entries = read_arp_table_raw();
    entries.sort_by_key(|entry| u32::from(entry.ip));
    entries.dedup_by_key(|entry| entry.ip);
    entries
}

#[cfg(target_os = "linux")]
pub fn is_wireless_interface(name: &str) -> bool {
    let sysfs = std::path::Path::new("/sys/class/net")
        .join(name)
        .join("wireless");
    if sysfs.exists() {
        return true;
    }
    std::fs::read_to_string("/proc/net/wireless")
        .map(|content| {
            content.lines().skip(2).any(|line| {
                line.split(':')
                    .next()
                    .is_some_and(|interface| interface.trim() == name)
            })
        })
        .unwrap_or(false)
}

#[cfg(not(target_os = "linux"))]
pub fn is_wireless_interface(_name: &str) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_route_gateway_hex() {
        assert_eq!(
            parse_gateway_hex("0101A8C0"),
            Some(Ipv4Addr::new(192, 168, 1, 1))
        );
        assert_eq!(
            parse_gateway_hex("0100A8C0"),
            Some(Ipv4Addr::new(192, 168, 0, 1))
        );
        assert_eq!(parse_gateway_hex("no-es-hex"), None);
    }

    #[test]
    fn recognizes_private_and_public_ranges() {
        assert!(is_private_ipv4(Ipv4Addr::new(192, 168, 1, 10)));
        assert!(is_private_ipv4(Ipv4Addr::new(10, 0, 0, 5)));
        assert!(is_private_ipv4(Ipv4Addr::new(172, 16, 4, 1)));
        assert!(is_private_ipv4(Ipv4Addr::new(100, 64, 0, 1)));
        assert!(!is_private_ipv4(Ipv4Addr::new(8, 8, 8, 8)));
        assert!(!is_private_ipv4(Ipv4Addr::new(192, 0, 2, 1)));
    }

    #[test]
    fn normalizes_mac_addresses() {
        assert_eq!(
            normalize_mac("b8-27-eb-11-22-33").as_deref(),
            Some("B8:27:EB:11:22:33")
        );
        assert_eq!(normalize_mac("00:00:00:00:00:00"), None);
        assert_eq!(normalize_mac("invalida"), None);
    }

    #[test]
    fn enumerates_slash_24_hosts() {
        let local = Ipv4Addr::new(192, 168, 1, 20);
        let gateway = Some(Ipv4Addr::new(192, 168, 1, 1));
        let (hosts, truncated) = enumerate_hosts(local, 24, gateway);
        assert!(!truncated);
        assert_eq!(hosts.len(), 254);
        assert_eq!(hosts[0], Ipv4Addr::new(192, 168, 1, 1));
        assert_eq!(hosts[253], Ipv4Addr::new(192, 168, 1, 254));
        assert!(hosts.contains(&local));
    }

    #[test]
    fn truncates_large_networks_to_slash_24() {
        let local = Ipv4Addr::new(10, 0, 4, 20);
        let (hosts, truncated) = enumerate_hosts(local, 16, None);
        assert!(truncated);
        assert_eq!(hosts.len(), 254);
        assert_eq!(hosts[0], Ipv4Addr::new(10, 0, 4, 1));
    }

    #[test]
    fn handles_point_to_point_or_single_host_subnets() {
        let local = Ipv4Addr::new(192, 168, 50, 2);
        let gateway = Ipv4Addr::new(192, 168, 50, 1);
        let (hosts, truncated) = enumerate_hosts(local, 32, Some(gateway));
        assert!(!truncated);
        assert_eq!(hosts, vec![local, gateway]);
    }

    #[test]
    fn computes_network_and_mask() {
        assert_eq!(
            network_address(Ipv4Addr::new(192, 168, 1, 77), 24),
            Ipv4Addr::new(192, 168, 1, 0)
        );
        assert_eq!(
            network_address(Ipv4Addr::new(172, 16, 5, 9), 22),
            Ipv4Addr::new(172, 16, 4, 0)
        );
    }
}

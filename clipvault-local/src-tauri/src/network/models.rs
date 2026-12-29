use serde::{Deserialize, Serialize};

pub const MAX_CUSTOM_PORTS: usize = 2048;

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum PortProfile {
    Quick,
    #[default]
    Common,
    Custom,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ScanRequest {
    #[serde(default)]
    pub port_profile: PortProfile,
    #[serde(default)]
    pub custom_ports: Vec<u16>,
    #[serde(default = "default_true")]
    pub include_wifi: bool,
    #[serde(default)]
    pub include_shares: bool,
}

fn default_true() -> bool {
    true
}

impl ScanRequest {
    pub fn validate(&self) -> Result<(), String> {
        if self.port_profile == PortProfile::Custom {
            if self.custom_ports.is_empty() {
                return Err("Debes indicar al menos un puerto en el perfil personalizado.".into());
            }
            if self.custom_ports.len() > MAX_CUSTOM_PORTS {
                return Err(format!(
                    "El perfil personalizado admite como máximo {MAX_CUSTOM_PORTS} puertos."
                ));
            }
            if self.custom_ports.contains(&0) {
                return Err("El puerto 0 no es válido.".into());
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct InterfaceInfo {
    pub name: String,
    pub ip: String,
    pub netmask: String,
    pub cidr: String,
    pub is_primary: bool,
    pub is_wireless: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LocalNetworkInfo {
    pub interfaces: Vec<InterfaceInfo>,
    pub primary_interface: Option<String>,
    pub local_ip: Option<String>,
    pub subnet: Option<String>,
    pub gateway_ip: Option<String>,
    pub ssid: Option<String>,
    pub wifi_available: bool,
    pub wifi_error: Option<String>,
    pub scan_target_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NetworkService {
    pub port: u16,
    pub protocol: String,
    pub service: String,
    pub banner: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NetworkShare {
    pub name: String,
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SecurityFinding {
    pub code: String,
    pub severity: String,
    pub category: String,
    pub title: String,
    pub description: String,
    pub recommendation: String,
    #[serde(default)]
    pub evidence: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TunnelIndicator {
    pub name: String,
    pub kind: String,
    pub scope: String,
    pub detail: String,
    #[serde(default)]
    pub interface: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    pub risk: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HostAudit {
    #[serde(default)]
    pub checked_at: Option<i64>,
    #[serde(default)]
    pub admin_urls: Vec<String>,
    #[serde(default)]
    pub findings: Vec<SecurityFinding>,
    #[serde(default)]
    pub tunnels: Vec<TunnelIndicator>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ScanAudit {
    #[serde(default)]
    pub checked_at: Option<i64>,
    #[serde(default)]
    pub findings: Vec<SecurityFinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NetworkHost {
    pub ip: String,
    pub mac: Option<String>,
    pub hostname: Option<String>,
    pub vendor: Option<String>,
    pub device_type: String,
    pub is_gateway: bool,
    pub is_local: bool,
    pub latency_ms: Option<u32>,
    pub discovery: String,
    pub services: Vec<NetworkService>,
    pub shares: Vec<NetworkShare>,
    #[serde(default)]
    pub audit: HostAudit,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WifiNetwork {
    pub ssid: String,
    pub bssid: Option<String>,
    pub signal: Option<i32>,
    pub frequency: Option<String>,
    pub security: Option<String>,
    pub in_use: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TopologyNode {
    pub id: String,
    pub kind: String,
    pub label: String,
    pub subtitle: Option<String>,
    pub ip: Option<String>,
    pub port: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TopologyEdge {
    pub id: String,
    pub source: String,
    pub target: String,
    pub label: String,
    pub kind: String,
    pub confidence: String,
    pub evidence: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TopologyGraph {
    pub nodes: Vec<TopologyNode>,
    pub edges: Vec<TopologyEdge>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NetworkScan {
    pub id: String,
    pub started_at: i64,
    pub finished_at: Option<i64>,
    pub status: String,
    pub interface_name: Option<String>,
    pub local_ip: Option<String>,
    pub subnet: Option<String>,
    pub gateway_ip: Option<String>,
    pub ssid: Option<String>,
    pub request: ScanRequest,
    pub hosts: Vec<NetworkHost>,
    pub wifi_networks: Vec<WifiNetwork>,
    #[serde(default)]
    pub topology: TopologyGraph,
    #[serde(default)]
    pub audit: ScanAudit,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NetworkScanSummary {
    pub id: String,
    pub started_at: i64,
    pub finished_at: Option<i64>,
    pub status: String,
    pub subnet: Option<String>,
    pub gateway_ip: Option<String>,
    pub ssid: Option<String>,
    pub host_count: usize,
    pub open_port_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ScanProgress {
    pub scan_id: String,
    pub phase: String,
    pub message: String,
    pub percent: u8,
    pub hosts_found: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_empty_custom_ports() {
        let request = ScanRequest {
            port_profile: PortProfile::Custom,
            custom_ports: vec![],
            include_wifi: false,
            include_shares: false,
        };
        assert!(request.validate().is_err());
    }

    #[test]
    fn accepts_valid_custom_ports() {
        let request = ScanRequest {
            port_profile: PortProfile::Custom,
            custom_ports: vec![22, 80, 443],
            include_wifi: false,
            include_shares: false,
        };
        assert!(request.validate().is_ok());
    }
}

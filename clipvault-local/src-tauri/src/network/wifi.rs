#[cfg(target_os = "linux")]
use std::time::Duration;
#[cfg(target_os = "linux")]
use tokio::time::timeout;

use crate::network::models::WifiNetwork;

#[cfg(target_os = "linux")]
const UNAVAILABLE_REASON: &str = "El listado Wi-Fi requiere NetworkManager (nmcli) en Linux.";
#[cfg(not(target_os = "linux"))]
const UNAVAILABLE_REASON: &str = "El listado Wi-Fi solo está disponible en Linux por ahora.";

pub fn unavailable_reason() -> &'static str {
    UNAVAILABLE_REASON
}

#[cfg(target_os = "linux")]
pub async fn is_available() -> bool {
    matches!(
        timeout(
            Duration::from_secs(2),
            tokio::process::Command::new("nmcli")
                .arg("--version")
                .kill_on_drop(true)
                .output()
        )
        .await,
        Ok(Ok(output)) if output.status.success()
    )
}

#[cfg(not(target_os = "linux"))]
pub async fn is_available() -> bool {
    false
}

#[cfg(target_os = "linux")]
pub async fn list_networks() -> Result<Vec<WifiNetwork>, String> {
    if !is_available().await {
        return Err(UNAVAILABLE_REASON.into());
    }

    let output = timeout(
        Duration::from_secs(8),
        tokio::process::Command::new("nmcli")
            .env("LC_ALL", "C")
            .args([
                "-t",
                "-f",
                "IN-USE,SSID,BSSID,SIGNAL,FREQ,SECURITY",
                "device",
                "wifi",
                "list",
            ])
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| "nmcli tardó demasiado en listar las redes Wi-Fi.".to_string())?
    .map_err(|error| format!("No se pudo ejecutar nmcli: {error}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let detail = stderr
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty())
            .unwrap_or("error desconocido");
        return Err(format!("nmcli no pudo listar las redes Wi-Fi: {detail}"));
    }

    Ok(parse_nmcli_output(&String::from_utf8_lossy(&output.stdout)))
}

#[cfg(not(target_os = "linux"))]
pub async fn list_networks() -> Result<Vec<WifiNetwork>, String> {
    Err(UNAVAILABLE_REASON.into())
}

pub fn in_use_ssid(networks: &[WifiNetwork]) -> Option<String> {
    networks
        .iter()
        .find(|network| network.in_use)
        .map(|network| network.ssid.clone())
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_nmcli_output(output: &str) -> Vec<WifiNetwork> {
    let mut networks: Vec<WifiNetwork> = Vec::new();

    for line in output.lines() {
        let fields = split_terse_fields(line);
        if fields.len() < 6 {
            continue;
        }
        let in_use = fields[0].trim() == "*";
        let ssid = fields[1].trim().to_string();
        if ssid.is_empty() {
            continue;
        }
        let bssid = clean_optional(&fields[2]);
        let signal = fields[3].trim().parse::<i32>().ok();
        let frequency = clean_optional(&fields[4]);
        let security = clean_optional(&fields[5]);
        let entry = WifiNetwork {
            ssid,
            bssid,
            signal,
            frequency,
            security,
            in_use,
        };

        if let Some(existing) = networks
            .iter_mut()
            .find(|network| network.ssid == entry.ssid)
        {
            let stronger =
                !existing.in_use && entry.signal.unwrap_or(-1) > existing.signal.unwrap_or(-1);
            if entry.in_use || stronger {
                *existing = entry;
            }
        } else {
            networks.push(entry);
        }
    }

    networks.sort_by(|left, right| {
        right
            .in_use
            .cmp(&left.in_use)
            .then_with(|| right.signal.unwrap_or(-1).cmp(&left.signal.unwrap_or(-1)))
            .then_with(|| left.ssid.cmp(&right.ssid))
    });
    networks.truncate(40);
    networks
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn split_terse_fields(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut characters = line.chars();
    while let Some(character) = characters.next() {
        match character {
            '\\' => {
                if let Some(escaped) = characters.next() {
                    current.push(escaped);
                }
            }
            ':' => {
                fields.push(std::mem::take(&mut current));
            }
            _ => current.push(character),
        }
    }
    fields.push(current);
    fields
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn clean_optional(field: &str) -> Option<String> {
    let value = field.trim();
    if value.is_empty() || value == "--" {
        None
    } else {
        Some(value.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nmcli_terse_output_with_escaped_colons() {
        let output = "\
*:MiWiFi\\:Casa:AA\\:BB\\:CC\\:DD\\:EE\\:FF:85:2437 MHz:WPA2
 :Vecino:11\\:22\\:33\\:44\\:55\\:66:40:5180 MHz:WPA1 WPA2
 :MiWiFi\\:Casa:AA\\:BB\\:CC\\:DD\\:EE\\:00:20:2437 MHz:WPA2
 :Abierta:22\\:33\\:44\\:55\\:66\\:77:62:2462 MHz:
";
        let networks = parse_nmcli_output(output);
        assert_eq!(networks.len(), 3);
        assert_eq!(networks[0].ssid, "MiWiFi:Casa");
        assert!(networks[0].in_use);
        assert_eq!(networks[0].bssid.as_deref(), Some("AA:BB:CC:DD:EE:FF"));
        assert_eq!(networks[0].signal, Some(85));
        assert_eq!(networks[1].ssid, "Abierta");
        assert_eq!(networks[1].security, None);
        assert_eq!(networks[2].ssid, "Vecino");
    }

    #[test]
    fn keeps_strongest_access_point_per_ssid() {
        let output = "\
 :Red:AA\\:AA\\:AA\\:AA\\:AA\\:01:30:2412 MHz:WPA2
 :Red:AA\\:AA\\:AA\\:AA\\:AA\\:02:80:5180 MHz:WPA2
";
        let networks = parse_nmcli_output(output);
        assert_eq!(networks.len(), 1);
        assert_eq!(networks[0].signal, Some(80));
        assert_eq!(networks[0].bssid.as_deref(), Some("AA:AA:AA:AA:AA:02"));
    }
}

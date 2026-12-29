use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::Semaphore,
    task::JoinSet,
    time::timeout,
};

use crate::network::models::{NetworkService, NetworkShare, PortProfile};

pub const QUICK_PORTS: &[u16] = &[22, 53, 80, 139, 443, 445, 3389, 8080];

pub const COMMON_PORTS: &[u16] = &[
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 465, 587, 631, 993, 995, 1080, 1194,
    1433, 1521, 1701, 1723, 2049, 2375, 3000, 3128, 3306, 3389, 5000, 5432, 5900, 6379, 8000, 8008,
    8080, 8081, 8443, 8888, 9100, 9200, 27017,
];

const CONNECT_TIMEOUT: Duration = Duration::from_millis(700);
const BANNER_TIMEOUT: Duration = Duration::from_millis(600);
const PORT_CONCURRENCY: usize = 24;
const BANNER_CONCURRENCY: usize = 8;
const MAX_SHARES: usize = 50;

const HTTP_BANNER_PORTS: &[u16] = &[80, 3000, 5000, 8000, 8008, 8080, 8081, 8888];
const BANNER_READ_PORTS: &[u16] = &[21, 22, 23, 25, 110, 143, 587];

pub fn resolve_ports(profile: PortProfile, custom: &[u16]) -> Result<Vec<u16>, String> {
    let mut ports = match profile {
        PortProfile::Quick => QUICK_PORTS.to_vec(),
        PortProfile::Common => COMMON_PORTS.to_vec(),
        PortProfile::Custom => {
            if custom.is_empty() {
                return Err("Debes indicar al menos un puerto en el perfil personalizado.".into());
            }
            custom.to_vec()
        }
    };
    ports.sort_unstable();
    ports.dedup();
    Ok(ports)
}

pub fn service_name(port: u16) -> &'static str {
    match port {
        21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 => "smtp",
        53 => "dns",
        80 => "http",
        1080 => "socks",
        110 => "pop3",
        111 => "rpcbind",
        1194 => "openvpn",
        135 => "msrpc",
        139 => "netbios-ssn",
        143 => "imap",
        443 => "https",
        445 => "smb",
        465 => "smtps",
        515 => "lpd",
        554 => "rtsp",
        587 => "submission",
        631 => "ipp",
        993 => "imaps",
        995 => "pop3s",
        1433 => "mssql",
        1521 => "oracle",
        1701 => "l2tp",
        1723 => "pptp",
        1883 => "mqtt",
        2049 => "nfs",
        2375 => "docker",
        3000 => "http-alt",
        3128 => "squid",
        3306 => "mysql",
        3389 => "rdp",
        5000 => "http-alt",
        5432 => "postgresql",
        5900 => "vnc",
        6379 => "redis",
        8000 => "http-alt",
        8008 => "http-alt",
        8080 => "http-proxy",
        8081 => "http-alt",
        8443 => "https-alt",
        8554 => "rtsp-alt",
        8883 => "mqtt-tls",
        8888 => "http-alt",
        9100 => "jetdirect",
        9200 => "elasticsearch",
        27017 => "mongodb",
        _ => "tcp",
    }
}

/// Escanea los puertos TCP indicados sobre un host y obtiene banners básicos de los abiertos.
pub async fn scan_host(ip: Ipv4Addr, ports: &[u16], cancel: &AtomicBool) -> Vec<NetworkService> {
    let semaphore = Arc::new(Semaphore::new(PORT_CONCURRENCY));
    let mut tasks = JoinSet::new();

    for port in ports {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let Ok(permit) = semaphore.clone().acquire_owned().await else {
            break;
        };
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let port = *port;
        tasks.spawn(async move {
            let _permit = permit;
            let address = SocketAddr::from((ip, port));
            match timeout(CONNECT_TIMEOUT, TcpStream::connect(address)).await {
                Ok(Ok(stream)) => {
                    drop(stream);
                    Some(port)
                }
                _ => None,
            }
        });
    }

    let mut open_ports = Vec::new();
    while let Some(result) = tasks.join_next().await {
        if let Ok(Some(port)) = result {
            open_ports.push(port);
        }
    }
    open_ports.sort_unstable();

    if cancel.load(Ordering::Relaxed) {
        return open_ports
            .into_iter()
            .map(|port| NetworkService {
                port,
                protocol: "tcp".into(),
                service: service_name(port).into(),
                banner: None,
            })
            .collect();
    }

    let banner_semaphore = Arc::new(Semaphore::new(BANNER_CONCURRENCY));
    let mut banner_tasks = JoinSet::new();
    for port in open_ports {
        let Ok(permit) = banner_semaphore.clone().acquire_owned().await else {
            break;
        };
        banner_tasks.spawn(async move {
            let _permit = permit;
            let banner = grab_banner(ip, port).await;
            NetworkService {
                port,
                protocol: "tcp".into(),
                service: service_name(port).into(),
                banner,
            }
        });
    }

    let mut services = Vec::new();
    while let Some(result) = banner_tasks.join_next().await {
        if let Ok(service) = result {
            services.push(service);
        }
    }
    services.sort_by_key(|service| service.port);
    services
}

async fn grab_banner(ip: Ipv4Addr, port: u16) -> Option<String> {
    let address = SocketAddr::from((ip, port));
    let mut stream = timeout(BANNER_TIMEOUT, TcpStream::connect(address))
        .await
        .ok()?
        .ok()?;

    if HTTP_BANNER_PORTS.contains(&port) {
        let request = format!(
            "HEAD / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: ClipVault-Network/1.0\r\nConnection: close\r\n\r\n"
        );
        timeout(BANNER_TIMEOUT, stream.write_all(request.as_bytes()))
            .await
            .ok()?
            .ok()?;
        let mut buffer = [0u8; 1024];
        let read = timeout(BANNER_TIMEOUT, stream.read(&mut buffer))
            .await
            .ok()?
            .ok()?;
        return parse_http_banner(&buffer[..read]);
    }

    if BANNER_READ_PORTS.contains(&port) {
        let mut buffer = [0u8; 512];
        let read = timeout(BANNER_TIMEOUT, stream.read(&mut buffer))
            .await
            .ok()?
            .ok()?;
        return sanitize_banner(&buffer[..read]);
    }

    None
}

fn parse_http_banner(bytes: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(bytes);
    let mut lines = text.lines();
    let status = lines.next()?.trim();
    if !status.starts_with("HTTP/") {
        return sanitize_banner(bytes);
    }
    let server = lines.find_map(|line| {
        let (name, value) = line.split_once(':')?;
        if name.trim().eq_ignore_ascii_case("server") {
            Some(value.trim())
        } else {
            None
        }
    });
    let banner = match server {
        Some(server) if !server.is_empty() => format!("{status} - {server}"),
        _ => status.to_string(),
    };
    sanitize_banner(banner.as_bytes())
}

fn sanitize_banner(bytes: &[u8]) -> Option<String> {
    let text: String = bytes
        .iter()
        .map(|byte| {
            if byte.is_ascii_graphic() || *byte == b' ' {
                *byte as char
            } else {
                ' '
            }
        })
        .collect();
    let collapsed = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let trimmed = collapsed.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.chars().take(160).collect())
    }
}

pub async fn smbclient_available() -> bool {
    matches!(
        timeout(
            Duration::from_secs(2),
            tokio::process::Command::new("smbclient")
                .arg("--version")
                .output()
        )
        .await,
        Ok(Ok(output)) if output.status.success()
    )
}

/// Lista únicamente nombres de recursos compartidos visibles de forma anónima con `smbclient -L -N`.
/// No accede al contenido de los recursos ni prueba credenciales.
pub async fn list_anonymous_shares(ip: Ipv4Addr) -> Result<Vec<NetworkShare>, String> {
    let ip_text = ip.to_string();
    let command = tokio::process::Command::new("smbclient")
        .args(["-L", &ip_text, "-N", "-g"])
        .kill_on_drop(true)
        .output();
    let output = timeout(Duration::from_secs(5), command)
        .await
        .map_err(|_| format!("Tiempo de espera agotado al consultar recursos de {ip}."))?
        .map_err(|error| format!("No se pudo ejecutar smbclient: {error}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let detail = stderr
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty())
            .unwrap_or("smbclient devolvió un error");
        return Err(format!("No se pudieron listar recursos de {ip}: {detail}"));
    }

    Ok(parse_smbclient_shares(&String::from_utf8_lossy(
        &output.stdout,
    )))
}

fn parse_smbclient_shares(output: &str) -> Vec<NetworkShare> {
    let mut shares: Vec<NetworkShare> = Vec::new();
    for line in output.lines() {
        let parts: Vec<&str> = line.split('|').collect();
        if parts.len() < 3 {
            continue;
        }
        let kind = parts[0].trim();
        let name = parts[1].trim();
        let comment = parts[2].trim();
        if !matches!(kind, "Disk" | "Printer") || name.is_empty() {
            continue;
        }
        // Los recursos administrativos (C$, ADMIN$, IPC$, print$) no son carpetas públicas.
        if name.ends_with('$') || name.eq_ignore_ascii_case("IPC$") {
            continue;
        }
        if shares.iter().any(|share| share.name == name) {
            continue;
        }
        shares.push(NetworkShare {
            name: name.to_string(),
            comment: (!comment.is_empty()).then(|| comment.to_string()),
        });
        if shares.len() >= MAX_SHARES {
            break;
        }
    }
    shares.sort_by_key(|left| left.name.to_lowercase());
    shares
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_and_deduplicates_profiles() {
        let quick = resolve_ports(PortProfile::Quick, &[]).unwrap();
        assert_eq!(quick, QUICK_PORTS.to_vec());

        let custom = resolve_ports(PortProfile::Custom, &[443, 22, 443, 80]).unwrap();
        assert_eq!(custom, vec![22, 80, 443]);

        assert!(resolve_ports(PortProfile::Custom, &[]).is_err());
        assert!(COMMON_PORTS.contains(&445));
    }

    #[test]
    fn maps_common_service_names() {
        assert_eq!(service_name(22), "ssh");
        assert_eq!(service_name(445), "smb");
        assert_eq!(service_name(443), "https");
        assert_eq!(service_name(65533), "tcp");
    }

    #[test]
    fn parses_http_banner_status_and_server() {
        let raw = b"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nContent-Type: text/html\r\n\r\n";
        assert_eq!(
            parse_http_banner(raw).as_deref(),
            Some("HTTP/1.1 200 OK - nginx/1.24.0")
        );
        assert_eq!(
            parse_http_banner(b"HTTP/1.0 404 Not Found\r\n\r\n").as_deref(),
            Some("HTTP/1.0 404 Not Found")
        );
    }

    #[test]
    fn sanitizes_binary_banners() {
        let banner = sanitize_banner(b"SSH-2.0-OpenSSH_9.6\x00\x01\r\n");
        assert_eq!(banner.as_deref(), Some("SSH-2.0-OpenSSH_9.6"));
        assert_eq!(sanitize_banner(b"\x00\x01"), None);
    }

    #[test]
    fn parses_smbclient_output_and_hides_admin_shares() {
        let output = "Disk|Public|Carpeta publica\nDisk|C$|Default share\nIPC|IPC$|IPC Service\nPrinter|Impresora|Sala\nServer|NAS|NAS Server\nDisk|Public|Duplicado\n";
        let shares = parse_smbclient_shares(output);
        assert_eq!(
            shares,
            vec![
                NetworkShare {
                    name: "Impresora".into(),
                    comment: Some("Sala".into()),
                },
                NetworkShare {
                    name: "Public".into(),
                    comment: Some("Carpeta publica".into()),
                },
            ]
        );
    }
}

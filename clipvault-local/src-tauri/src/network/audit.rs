use std::{
    collections::{BTreeMap, HashSet},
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

use crate::network::{
    models::{
        HostAudit, NetworkHost, NetworkScan, NetworkService, ScanAudit, SecurityFinding,
        TunnelIndicator, WifiNetwork,
    },
    netinfo,
};

pub const WEB_PORTS: &[u16] = &[80, 443, 3000, 5000, 8000, 8008, 8080, 8081, 8443, 8888];
pub const PLAIN_HTTP_PORTS: &[u16] = &[80, 3000, 5000, 8000, 8008, 8080, 8081, 8888];
pub const TLS_PORTS: &[u16] = &[443, 8443];

const AUDIT_CONCURRENCY: usize = 8;
const HTTP_TIMEOUT: Duration = Duration::from_millis(900);
const HTTP_HEAD_LIMIT: usize = 8192;

fn severity_rank(severity: &str) -> u8 {
    match severity {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        "low" => 3,
        _ => 4,
    }
}

fn finding(
    code: impl Into<String>,
    severity: &str,
    category: &str,
    title: impl Into<String>,
    description: impl Into<String>,
    recommendation: impl Into<String>,
    evidence: Option<String>,
) -> SecurityFinding {
    SecurityFinding {
        code: code.into(),
        severity: severity.into(),
        category: category.into(),
        title: title.into(),
        description: description.into(),
        recommendation: recommendation.into(),
        evidence,
    }
}

pub fn is_web_port(port: u16) -> bool {
    WEB_PORTS.contains(&port)
}

fn admin_url(ip: &str, port: u16) -> String {
    let scheme = if TLS_PORTS.contains(&port) {
        "https"
    } else {
        "http"
    };
    if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
        format!("{scheme}://{ip}")
    } else {
        format!("{scheme}://{ip}:{port}")
    }
}

/// Añade auditoría defensiva (exposición, cabeceras HTTP, recursos anónimos y túneles)
/// a un escaneo recién completado. No ejecuta explotaciones ni prueba credenciales.
pub async fn enrich_scan(scan: &mut NetworkScan, cancel: Arc<AtomicBool>) {
    let local_tunnels = if cancel.load(Ordering::Relaxed) {
        Vec::new()
    } else {
        detect_local_tunnels()
    };
    let gateway_ip = scan.gateway_ip.clone();
    let hosts = scan.hosts.clone();
    let semaphore = Arc::new(Semaphore::new(AUDIT_CONCURRENCY));
    let mut tasks = JoinSet::new();

    for (index, host) in hosts.into_iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let Ok(permit) = semaphore.clone().acquire_owned().await else {
            break;
        };
        let is_gateway = gateway_ip.as_deref() == Some(host.ip.as_str());
        let tunnels = if host.is_local {
            local_tunnels.clone()
        } else {
            Vec::new()
        };
        let cancel_flag = cancel.clone();
        tasks.spawn(async move {
            let _permit = permit;
            let audit = if cancel_flag.load(Ordering::Relaxed) {
                HostAudit::default()
            } else {
                build_host_audit(&host, is_gateway, tunnels, &cancel_flag).await
            };
            (index, audit)
        });
    }

    while let Some(result) = tasks.join_next().await {
        if let Ok((index, audit)) = result
            && let Some(host) = scan.hosts.get_mut(index)
        {
            host.audit = audit;
        }
        if cancel.load(Ordering::Relaxed) {
            tasks.abort_all();
            break;
        }
    }

    scan.audit = ScanAudit {
        checked_at: Some(netinfo::now_ms()),
        findings: wifi_findings(&scan.wifi_networks),
    };
}

/// Reaudita un único equipo ya presente en un escaneo (sin salir de su IP privada).
pub async fn audit_single_host(
    host: &NetworkHost,
    is_gateway: bool,
    cancel: Arc<AtomicBool>,
) -> HostAudit {
    let tunnels = if host.is_local {
        detect_local_tunnels()
    } else {
        Vec::new()
    };
    build_host_audit(host, is_gateway, tunnels, &cancel).await
}

async fn build_host_audit(
    host: &NetworkHost,
    is_gateway: bool,
    local_tunnels: Vec<TunnelIndicator>,
    cancel: &AtomicBool,
) -> HostAudit {
    let mut admin_urls: Vec<String> = Vec::new();
    for service in &host.services {
        if is_web_port(service.port) {
            let url = admin_url(&host.ip, service.port);
            if !admin_urls.contains(&url) {
                admin_urls.push(url);
            }
        }
    }
    if is_gateway && admin_urls.is_empty() {
        admin_urls = probe_gateway_urls(&host.ip, cancel).await;
    }

    let mut findings: Vec<SecurityFinding> = Vec::new();
    for service in &host.services {
        service_findings(service, is_gateway, host.is_local, &mut findings);
    }

    if !host.shares.is_empty() {
        let names = host
            .shares
            .iter()
            .map(|share| share.name.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        findings.push(finding(
            "smb-anonymous-shares",
            "high",
            "acceso-anonimo",
            "Recursos SMB visibles de forma anónima",
            "El servidor permitió enumerar recursos compartidos sin credenciales; cualquier equipo de la red local puede descubrirlos.",
            "Desactiva el acceso anónimo a SMB, limita el protocolo a equipos de confianza y revisa los permisos de cada recurso.",
            Some(format!("Recursos visibles: {names}")),
        ));
    }

    let http_findings = inspect_web_services(host, cancel).await;
    findings.extend(http_findings);
    findings.sort_by(|left, right| {
        severity_rank(&left.severity)
            .cmp(&severity_rank(&right.severity))
            .then_with(|| left.title.cmp(&right.title))
    });
    findings.dedup_by(|left, right| left.code == right.code);

    let mut tunnels = local_tunnels;
    tunnels.extend(service_tunnel_indicator(host, is_gateway));
    let mut seen = HashSet::new();
    tunnels.retain(|tunnel| {
        seen.insert(format!(
            "{}|{}|{}|{:?}",
            tunnel.name, tunnel.kind, tunnel.scope, tunnel.port
        ))
    });
    tunnels.sort_by(|left, right| {
        severity_rank(&left.risk)
            .cmp(&severity_rank(&right.risk))
            .then_with(|| left.name.cmp(&right.name))
    });

    HostAudit {
        checked_at: Some(netinfo::now_ms()),
        admin_urls,
        findings,
        tunnels,
    }
}

fn service_findings(
    service: &NetworkService,
    is_gateway: bool,
    is_local: bool,
    findings: &mut Vec<SecurityFinding>,
) {
    let port = service.port;
    let banner = service.banner.clone();
    let evidence = banner.as_ref().map(|value| format!("Banner: {value}"));

    if PLAIN_HTTP_PORTS.contains(&port) {
        let (severity, description) = if is_gateway {
            (
                "medium",
                "El panel de administración del router acepta HTTP en claro; las credenciales podrían ser interceptadas en la red local.",
            )
        } else if is_local {
            (
                "low",
                "Hay un servicio web local accesible por HTTP en claro desde la red; el tráfico no va cifrado.",
            )
        } else {
            (
                "medium",
                "El dispositivo ofrece una interfaz web por HTTP en claro; las credenciales podrían viajar sin cifrar por la red local.",
            )
        };
        findings.push(finding(
            format!("service-{port}-http"),
            severity,
            "web",
            format!("Interfaz web HTTP sin cifrado en el puerto {port}"),
            description,
            "Publica el servicio detrás de HTTPS con un certificado válido, redirige HTTP a HTTPS y restringe el panel a equipos de confianza.",
            evidence,
        ));
        return;
    }

    let mapping: Option<(&str, &str, &str, &str, &str)> = match port {
        21 => Some((
            "medium",
            "servicios",
            "FTP expuesto sin cifrado",
            "El servicio FTP transmite credenciales y archivos sin cifrar y suele estar dirigido a equipos antiguos.",
            "Sustituye FTP por SFTP/FTPS, desactívalo si no se usa y limita el acceso por firewall.",
        )),
        22 => Some((
            "low",
            "acceso-remoto",
            "Servidor SSH accesible en la red local",
            "SSH permite administración remota cifrada, pero es un objetivo habitual si usa contraseñas débiles o está abierto a toda la red.",
            "Usa solo autenticación por clave pública, desactiva el acceso de root y restringe qué equipos pueden conectarse.",
        )),
        23 => Some((
            "high",
            "servicios",
            "Telnet expuesto en texto plano",
            "Telnet transmite credenciales y órdenes sin cifrar; cualquier equipo de la red puede observarlas.",
            "Desactiva Telnet y utiliza SSH u otro acceso cifrado.",
        )),
        25 | 110 | 143 | 465 | 587 | 993 | 995 => Some((
            "low",
            "servicios",
            "Servicio de correo expuesto en la red local",
            "Hay un servicio de correo accesible en la red local; revisa si necesita estar expuesto a otros equipos.",
            "Limita el acceso a los equipos que realmente lo usan y mantén el servidor actualizado.",
        )),
        53 => Some((
            "low",
            "servicios",
            "Servidor DNS accesible en la red local",
            "Un resolutor DNS abierto a toda la red puede usarse para amplificación o para redirigir resoluciones si está mal configurado.",
            "Restringe la recursión a la red local de confianza y mantén el servicio actualizado.",
        )),
        111 => Some((
            "medium",
            "servicios",
            "rpcbind expuesto en la red local",
            "rpcbind revela servicios RPC y puede facilitar la enumeración de recursos NFS y otros servicios internos.",
            "Restringe rpcbind por firewall o desactívalo si no necesitas NFS/RPC.",
        )),
        135 => Some((
            "medium",
            "servicios",
            "RPC de Windows expuesto en la red local",
            "El servicio RPC de Windows aumenta la superficie de ataque y suele utilizarse para movimiento lateral.",
            "Limita el tráfico RPC al dominio o a equipos de confianza mediante el firewall.",
        )),
        139 | 445 => Some((
            "medium",
            "acceso-anonimo",
            "Recursos SMB visibles en la red local",
            "El servicio SMB está accesible a otros equipos de la red; si no está bien restringido puede facilitar acceso a archivos compartidos.",
            "Restringe SMB a equipos de confianza, desactiva SMBv1, exige autenticación y revisa los permisos de los recursos.",
        )),
        554 => Some((
            "medium",
            "servicios",
            "Cámara o streaming RTSP expuesto",
            "Un servicio RTSP accesible puede exponer vídeo o permitir acceso no autorizado si usa credenciales débiles.",
            "Cambia las credenciales por defecto, actualiza el firmware y aísla las cámaras en una VLAN sin acceso a Internet.",
        )),
        631 => Some((
            "low",
            "servicios",
            "Servicio de impresión IPP expuesto",
            "La impresora o servidor de impresión es accesible desde la red local; revisa si su panel permite cambiar configuración sin autenticación.",
            "Restringe el acceso a la impresora, cambia contraseñas por defecto y desactiva protocolos que no uses.",
        )),
        1080 => Some((
            "high",
            "servicios",
            "Proxy SOCKS expuesto en la red local",
            "Un proxy SOCKS accesible a toda la red puede permitir a otros equipos salir a Internet o acceder a redes internas a través de él.",
            "Desactívalo o exige autenticación y limita las IPs autorizadas.",
        )),
        1194 => Some((
            "low",
            "acceso-remoto",
            "Posible servidor OpenVPN expuesto",
            "El puerto 1194 suele corresponder a OpenVPN; si lo usas, debe estar actualizado y con autenticación robusta.",
            "Mantén OpenVPN actualizado, usa certificados y revisa qué clientes pueden conectarse.",
        )),
        1433 | 1521 | 3306 | 5432 | 6379 | 9200 | 27017 => Some((
            "high",
            "servicios",
            "Base de datos o almacén de datos expuesto en la red local",
            "Un servicio de base de datos accesible a toda la red amplía mucho la superficie de ataque; Redis, MongoDB o Elasticsearch sin autenticación son especialmente peligrosos.",
            "Enlaza la base de datos solo a localhost o a una red de confianza, exige autenticación y cifra las conexiones; activa el firewall.",
        )),
        1701 => Some((
            "medium",
            "acceso-remoto",
            "Posible servicio VPN L2TP expuesto",
            "El puerto 1701 puede corresponder a L2TP; revisa si necesitas exponerlo y con qué autenticación.",
            "Usa una VPN actualizada (WireGuard u OpenVPN con certificados), desactiva protocolos obsoletos y restringe el acceso.",
        )),
        1723 => Some((
            "high",
            "acceso-remoto",
            "PPTP VPN expuesto (obsoleto)",
            "PPTP tiene vulnerabilidades conocidas y no se considera seguro para proteger el acceso remoto.",
            "Desactiva PPTP y migra a WireGuard, OpenVPN o IPsec con configuración moderna.",
        )),
        1883 => Some((
            "medium",
            "servicios",
            "MQTT sin TLS expuesto",
            "El broker MQTT acepta conexiones sin cifrar; credenciales y datos de sensores pueden viajar en claro.",
            "Activa TLS en el broker, exige autenticación y limita el acceso a la red de dispositivos.",
        )),
        2049 => Some((
            "high",
            "servicios",
            "NFS expuesto en la red local",
            "NFS suele confiar en la red y puede permitir montar recursos sin autenticación fuerte si las exportaciones no están restringidas.",
            "Limita las exportaciones por IP, usa NFSv4 con Kerberos si es posible y bloquea NFS desde redes no confiables.",
        )),
        2375 => Some((
            "critical",
            "servicios",
            "API de Docker expuesta sin cifrado",
            "El puerto 2375 suele exponer el demonio Docker sin autenticación; un atacante en la red podría crear contenedores o escalar privilegios.",
            "Nunca expongas la API Docker en la red sin TLS y autenticación; usa el socket UNIX local o una red de administración restringida.",
        )),
        3389 => Some((
            "high",
            "acceso-remoto",
            "Escritorio remoto (RDP) expuesto en la red local",
            "RDP permite controlar el equipo de forma remota y es un objetivo frecuente de ataques y fuerza bruta.",
            "Restringe RDP por firewall o VPN, activa MFA y bloqueos por intentos fallidos, y mantén el sistema actualizado.",
        )),
        5900 => Some((
            "high",
            "acceso-remoto",
            "VNC expuesto en la red local",
            "VNC suele usar autenticación débil y, sin túnel cifrado, las sesiones pueden quedar expuestas.",
            "Desactívalo si no lo necesitas o accede mediante túnel SSH/VPN con contraseña robusta.",
        )),
        9100 => Some((
            "medium",
            "servicios",
            "Puerto de impresión raw (9100) abierto",
            "Cualquier equipo de la red puede enviar trabajos de impresión sin autenticación y consumir papel o modificar la cola.",
            "Restringe el acceso a la impresora y desactiva el puerto raw si usas IPP con autenticación.",
        )),
        _ => None,
    };

    if let Some((severity, category, title, description, recommendation)) = mapping {
        findings.push(finding(
            format!("service-{port}"),
            severity,
            category,
            title,
            description,
            recommendation,
            evidence,
        ));
        return;
    }

    if TLS_PORTS.contains(&port) {
        return;
    }

    if service.service == "tcp" {
        findings.push(finding(
            format!("service-{port}-unknown"),
            "info",
            "servicios",
            format!("Puerto TCP {port} abierto sin servicio identificado"),
            "Se aceptó una conexión TCP en este puerto, pero el banner no permitió identificar el servicio.",
            "Comprueba qué aplicación usa este puerto y ciérralo o restringe el acceso si no es necesario.",
            evidence,
        ));
    }
}

/// Comprueba puertos web habituales del gateway cuando el perfil de escaneo no
/// encontró ninguno, para ofrecer accesos de administración sin adivinar rutas.
async fn probe_gateway_urls(ip: &str, cancel: &AtomicBool) -> Vec<String> {
    let mut urls = Vec::new();
    let Ok(address_ip) = ip.parse::<Ipv4Addr>() else {
        return urls;
    };
    for port in [80u16, 443, 8080, 8443] {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let address = SocketAddr::from((address_ip, port));
        if let Ok(Ok(_)) = timeout(Duration::from_millis(600), TcpStream::connect(address)).await {
            let url = admin_url(ip, port);
            if !urls.contains(&url) {
                urls.push(url);
            }
        }
    }
    urls
}

async fn inspect_web_services(host: &NetworkHost, cancel: &AtomicBool) -> Vec<SecurityFinding> {
    let mut missing_headers: BTreeMap<&'static str, Vec<u16>> = BTreeMap::new();
    let mut server_banners: Vec<String> = Vec::new();

    for service in &host.services {
        if !PLAIN_HTTP_PORTS.contains(&service.port) || cancel.load(Ordering::Relaxed) {
            continue;
        }
        let Some(info) = inspect_http(&host.ip, service.port, cancel).await else {
            continue;
        };
        if let Some(server) = info
            .headers
            .get("server")
            .filter(|server| !server.trim().is_empty())
        {
            server_banners.push(format!("{}: {}", service.port, server.trim()));
        }
        if !info.headers.contains_key("x-content-type-options") {
            missing_headers
                .entry("X-Content-Type-Options")
                .or_default()
                .push(service.port);
        }
        if !info.headers.contains_key("x-frame-options")
            && !info.headers.contains_key("content-security-policy")
        {
            missing_headers
                .entry("X-Frame-Options/CSP")
                .or_default()
                .push(service.port);
        }
        if !info.headers.contains_key("referrer-policy") {
            missing_headers
                .entry("Referrer-Policy")
                .or_default()
                .push(service.port);
        }
    }

    let mut findings = Vec::new();
    if !missing_headers.is_empty() {
        let evidence = missing_headers
            .iter()
            .map(|(header, ports)| {
                format!(
                    "{header} en puerto(s) {}",
                    ports
                        .iter()
                        .map(u16::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            })
            .collect::<Vec<_>>()
            .join("; ");
        findings.push(finding(
            "http-security-headers",
            "low",
            "web",
            "Cabeceras de seguridad HTTP ausentes",
            "Algunas respuestas HTTP no incluyen cabeceras recomendadas para reducir XSS, clickjacking y fuga de información del referer.",
            "Añade X-Content-Type-Options: nosniff, X-Frame-Options o una Content-Security-Policy, Referrer-Policy y HSTS cuando uses HTTPS.",
            Some(format!("Faltan: {evidence}")),
        ));
    }
    if !server_banners.is_empty() {
        let exposes_version = server_banners.iter().any(|banner| banner.contains('/'));
        findings.push(finding(
            "http-server-banner",
            if exposes_version { "low" } else { "info" },
            "web",
            "El servidor HTTP revela su software",
            "La cabecera Server muestra el software del servidor; si incluye versión facilita identificar componentes desactualizados.",
            "Oculta la versión del servidor y mantenlo actualizado.",
            Some(server_banners.join("; ")),
        ));
    }
    findings
}

struct HttpHeaderInfo {
    #[allow(dead_code)]
    status: u16,
    headers: std::collections::HashMap<String, String>,
}

async fn inspect_http(ip: &str, port: u16, cancel: &AtomicBool) -> Option<HttpHeaderInfo> {
    let ip: Ipv4Addr = ip.parse().ok()?;
    if cancel.load(Ordering::Relaxed) {
        return None;
    }
    let address = SocketAddr::from((ip, port));
    let mut stream = timeout(HTTP_TIMEOUT, TcpStream::connect(address))
        .await
        .ok()?
        .ok()?;
    let request = format!(
        "HEAD / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: ClipVault-Audit/1.0\r\nConnection: close\r\n\r\n"
    );
    timeout(HTTP_TIMEOUT, stream.write_all(request.as_bytes()))
        .await
        .ok()?
        .ok()?;

    let mut buffer = Vec::with_capacity(2048);
    let mut chunk = [0u8; 1024];
    loop {
        if cancel.load(Ordering::Relaxed) || buffer.len() >= HTTP_HEAD_LIMIT {
            break;
        }
        match timeout(HTTP_TIMEOUT, stream.read(&mut chunk)).await {
            Ok(Ok(0)) | Err(_) | Ok(Err(_)) => break,
            Ok(Ok(read)) => {
                buffer.extend_from_slice(&chunk[..read]);
                if buffer.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
        }
    }
    parse_http_headers(&buffer)
}

fn parse_http_headers(bytes: &[u8]) -> Option<HttpHeaderInfo> {
    let text = String::from_utf8_lossy(bytes);
    let mut lines = text.lines();
    let status_line = lines.next()?.trim();
    if !status_line.starts_with("HTTP/") {
        return None;
    }
    let status = status_line.split_whitespace().nth(1)?.parse::<u16>().ok()?;
    let mut headers = std::collections::HashMap::new();
    for line in lines {
        if line.trim().is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers
                .entry(name.trim().to_ascii_lowercase())
                .or_insert_with(|| value.trim().to_string());
        }
    }
    Some(HttpHeaderInfo { status, headers })
}

fn service_tunnel_indicator(host: &NetworkHost, is_gateway: bool) -> Vec<TunnelIndicator> {
    let mut indicators = Vec::new();
    for service in &host.services {
        let (name, kind, detail, risk) = match service.port {
            22 => (
                "Servidor SSH",
                "remote-access",
                "Acceso remoto cifrado disponible; revisa si necesitas exponerlo a toda la red local.",
                "low",
            ),
            1080 => (
                "Proxy SOCKS",
                "proxy",
                "Proxy SOCKS accesible en la red local; puede usarse para salir a Internet o saltar a redes internas.",
                "high",
            ),
            1194 => (
                "OpenVPN",
                "vpn",
                "Puerto estándar de OpenVPN; si está activo, revisa certificados y usuarios autorizados.",
                "medium",
            ),
            1701 => (
                "L2TP",
                "vpn",
                "Posible servicio VPN L2TP expuesto en la red local.",
                "medium",
            ),
            1723 => (
                "PPTP",
                "vpn",
                "VPN PPTP obsoleta expuesta; migra a un protocolo seguro.",
                "high",
            ),
            3128 => (
                "Proxy HTTP (Squid)",
                "proxy",
                "Proxy HTTP accesible en la red local; restringe quién puede usarlo.",
                "medium",
            ),
            3389 => (
                "Escritorio remoto (RDP)",
                "remote-access",
                "Acceso remoto a escritorio expuesto; protégelo con VPN o restricciones de firewall.",
                "high",
            ),
            5900 => (
                "VNC",
                "remote-access",
                "Escritorio remoto VNC expuesto; usa túnel cifrado y contraseña robusta.",
                "high",
            ),
            _ => continue,
        };
        indicators.push(TunnelIndicator {
            name: name.into(),
            kind: kind.into(),
            scope: "port".into(),
            detail: if is_gateway {
                format!("{detail} (equipo gateway)")
            } else if host.is_local {
                format!("{detail} (este equipo)")
            } else {
                detail.into()
            },
            interface: None,
            port: Some(service.port),
            risk: risk.into(),
        });
    }
    indicators
}

fn wifi_findings(networks: &[WifiNetwork]) -> Vec<SecurityFinding> {
    let mut findings = Vec::new();
    for network in networks.iter().filter(|network| network.in_use) {
        let security = network
            .security
            .as_deref()
            .map(str::trim)
            .unwrap_or_default();
        let upper = security.to_ascii_uppercase();
        if security.is_empty() || upper == "--" || upper.contains("OPEN") {
            findings.push(finding(
                "wifi-open",
                "high",
                "wifi",
                "Red Wi-Fi conectada sin cifrado",
                "La red inalámbrica a la que está conectado el equipo no usa cifrado; el tráfico puede ser interceptado cerca del punto de acceso.",
                "Cambia el router a WPA2/WPA3 con una contraseña larga y evita redes abiertas para trabajo sensible.",
                Some(format!("SSID: {}", network.ssid)),
            ));
        } else if upper.contains("WEP") && !upper.contains("WPA") {
            findings.push(finding(
                "wifi-wep",
                "high",
                "wifi",
                "Red Wi-Fi conectada con cifrado WEP obsoleto",
                "WEP es fácil de romper y no protege el tráfico inalámbrico.",
                "Migra el punto de acceso a WPA2/WPA3.",
                Some(format!("SSID: {} · Seguridad: {security}", network.ssid)),
            ));
        } else if upper.contains("WPA")
            && !upper.contains("WPA2")
            && !upper.contains("WPA3")
            && !upper.contains("SAE")
        {
            findings.push(finding(
                "wifi-wpa1",
                "medium",
                "wifi",
                "Red Wi-Fi conectada solo con WPA",
                "WPA de primera generación tiene debilidades conocidas frente a WPA2/WPA3.",
                "Configura el punto de acceso en modo WPA2 o WPA3.",
                Some(format!("SSID: {} · Seguridad: {security}", network.ssid)),
            ));
        }
    }
    findings
}

fn detect_local_tunnels() -> Vec<TunnelIndicator> {
    #[cfg(target_os = "linux")]
    {
        let mut tunnels = detect_linux_interfaces();
        tunnels.extend(detect_linux_processes());
        tunnels
    }
    #[cfg(not(target_os = "linux"))]
    {
        Vec::new()
    }
}

#[cfg(target_os = "linux")]
fn detect_linux_interfaces() -> Vec<TunnelIndicator> {
    let mut tunnels = Vec::new();
    let Ok(entries) = std::fs::read_dir("/sys/class/net") else {
        return tunnels;
    };
    let mut names: Vec<String> = entries
        .filter_map(|entry| {
            entry
                .ok()
                .map(|entry| entry.file_name().to_string_lossy().to_string())
        })
        .collect();
    names.sort();

    for name in names {
        let lower = name.to_ascii_lowercase();
        if lower == "lo"
            || lower.starts_with("eth")
            || lower.starts_with("en")
            || lower.starts_with("wl")
            || lower.starts_with("docker")
            || lower.starts_with("br-")
            || lower.starts_with("veth")
            || lower.starts_with("virbr")
        {
            continue;
        }
        if matches!(
            lower.as_str(),
            "sit0" | "ip6tnl0" | "gre0" | "gretap0" | "erspan0" | "tunl0"
        ) {
            continue;
        }
        let operstate =
            std::fs::read_to_string(format!("/sys/class/net/{name}/operstate")).unwrap_or_default();
        if operstate.trim() == "down" {
            continue;
        }
        let Some((kind, label, risk, description)) = classify_tunnel_interface(&lower) else {
            continue;
        };
        tunnels.push(TunnelIndicator {
            name: label.into(),
            kind: kind.into(),
            scope: "local".into(),
            detail: format!("Interfaz {name} detectada en este equipo. {description}"),
            interface: Some(name),
            port: None,
            risk: risk.into(),
        });
    }
    tunnels
}

#[cfg(target_os = "linux")]
fn classify_tunnel_interface(
    name: &str,
) -> Option<(&'static str, &'static str, &'static str, &'static str)> {
    if name.starts_with("tailscale") {
        Some((
            "vpn",
            "Tailscale",
            "medium",
            "VPN de malla activa; revisa qué dispositivos y servicios comparte.",
        ))
    } else if name.starts_with("wg") {
        Some((
            "vpn",
            "WireGuard",
            "medium",
            "Interfaz WireGuard activa; puede conectar este equipo con una red remota o expuesta.",
        ))
    } else if name.starts_with("nordlynx")
        || name.starts_with("proton")
        || name.starts_with("mullvad")
        || name.starts_with("warp")
    {
        Some((
            "vpn",
            "VPN comercial",
            "low",
            "Interfaz VPN activa; todo o parte del tráfico puede salir por un túnel externo.",
        ))
    } else if name.starts_with("zt") {
        Some((
            "vpn",
            "ZeroTier",
            "medium",
            "VPN de malla ZeroTier activa; comprueba qué redes y rutas están autorizadas.",
        ))
    } else if name.starts_with("ppp") {
        Some((
            "vpn",
            "Conexión PPP",
            "medium",
            "Enlace punto a punto o VPN (PPTP/L2TP/PPPoE) activo en este equipo.",
        ))
    } else if name.starts_with("ipsec") || name.starts_with("xfrm") {
        Some((
            "vpn",
            "IPsec",
            "medium",
            "Túnel IPsec activo; revisa las redes remotas y políticas configuradas.",
        ))
    } else if name.starts_with("tun") || name.starts_with("tap") || name.starts_with("utun") {
        Some((
            "tunnel",
            "Interfaz TUN/TAP",
            "medium",
            "Interfaz virtual de túnel (OpenVPN, WireGuard u otro cliente VPN) activa.",
        ))
    } else if name.starts_with("gre")
        || name.starts_with("sit")
        || name.starts_with("vti")
        || name.starts_with("ip6tnl")
        || name.starts_with("erspan")
    {
        Some((
            "tunnel",
            "Túnel IP",
            "medium",
            "Interfaz de túnel IP activa; revisa qué tráfico enruta y hacia dónde.",
        ))
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
fn detect_linux_processes() -> Vec<TunnelIndicator> {
    let mut tunnels = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return tunnels;
    };

    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(pid) = file_name.to_str().filter(|name| {
            !name.is_empty() && name.chars().all(|character| character.is_ascii_digit())
        }) else {
            continue;
        };
        let proc_dir = entry.path();
        let comm = std::fs::read_to_string(proc_dir.join("comm"))
            .unwrap_or_default()
            .trim()
            .to_string();
        let lower = comm.to_ascii_lowercase();

        let mut push = |key: String, name: &str, kind: &str, detail: &str, risk: &str| {
            if seen.insert(key) {
                tunnels.push(TunnelIndicator {
                    name: name.into(),
                    kind: kind.into(),
                    scope: "local".into(),
                    detail: format!("{detail} (PID {pid})."),
                    interface: None,
                    port: None,
                    risk: risk.into(),
                });
            }
        };

        if lower == "ssh" || lower == "autossh" {
            let args: Vec<String> = read_proc_args(&proc_dir);
            let has_remote = args.iter().any(|arg| arg == "-R" || arg.starts_with("-R"));
            let has_local = args.iter().any(|arg| {
                arg == "-L" || arg == "-D" || arg.starts_with("-L") || arg.starts_with("-D")
            });
            if lower == "autossh" || has_remote {
                push(
                    format!("proc:{lower}:remote"),
                    "Túnel inverso SSH",
                    "tunnel",
                    "Proceso SSH con redirección remota (-R) o supervisión autossh: puede exponer un servicio local a través de otro equipo",
                    "high",
                );
            } else if has_local {
                push(
                    format!("proc:{lower}:local"),
                    "Redirección SSH",
                    "tunnel",
                    "Proceso SSH con redirección local o proxy dinámico (-L/-D): reenvía tráfico entre puertos",
                    "medium",
                );
            }
            continue;
        }

        if matches!(lower.as_str(), "node" | "npx" | "bun" | "deno") {
            let args = read_proc_args(&proc_dir).join(" ").to_ascii_lowercase();
            if args.contains("localtunnel") || args.contains("lt --port") || args.contains("lt -p")
            {
                push(
                    format!("proc:{lower}:localtunnel"),
                    "Localtunnel",
                    "tunnel",
                    "Proceso Node ejecutando Localtunnel: puede estar publicando un servicio local en Internet",
                    "high",
                );
            } else if args.contains("ngrok") {
                push(
                    format!("proc:{lower}:ngrok"),
                    "Ngrok",
                    "tunnel",
                    "Proceso Node ejecutando Ngrok: puede estar publicando un servicio local en Internet",
                    "high",
                );
            }
            continue;
        }

        let mapping: Option<(&str, &str, &str, &str)> = match lower.as_str() {
            "cloudflared" => Some((
                "Cloudflare Tunnel (cloudflared)",
                "tunnel",
                "Proceso cloudflared en ejecución: puede estar publicando servicios locales en Internet",
                "high",
            )),
            "ngrok" => Some((
                "Ngrok",
                "tunnel",
                "Proceso ngrok en ejecución: túnel que puede exponer servicios locales a Internet",
                "high",
            )),
            "frpc" | "frps" => Some((
                "FRP",
                "tunnel",
                "Proceso FRP activo: reenvía puertos entre redes",
                "high",
            )),
            "lt" | "localtunnel" => Some((
                "Localtunnel",
                "tunnel",
                "Túnel saliente que puede exponer un servicio local en Internet",
                "high",
            )),
            "bore" => Some((
                "Bore",
                "tunnel",
                "Túnel TCP saliente activo; revisa qué puerto local publica",
                "high",
            )),
            "chisel" => Some((
                "Chisel",
                "tunnel",
                "Túnel TCP/UDP activo; revisa los puertos reenviados",
                "high",
            )),
            "socat" => Some((
                "Socat",
                "tunnel",
                "Reenvío de puertos activo; revisa qué puertos conecta",
                "medium",
            )),
            "stunnel" => Some((
                "Stunnel",
                "tunnel",
                "Túnel TLS activo; revisa qué servicios envuelve",
                "medium",
            )),
            "tailscaled" => Some((
                "Tailscale",
                "vpn",
                "Demonio de Tailscale activo: VPN de malla que puede compartir este equipo con una red remota",
                "medium",
            )),
            "zerotier-one" => Some((
                "ZeroTier",
                "vpn",
                "Demonio de ZeroTier activo: VPN de malla que puede unir este equipo a redes remotas",
                "medium",
            )),
            "openvpn" => Some((
                "OpenVPN",
                "vpn",
                "Proceso OpenVPN activo: cliente o servidor VPN en ejecución",
                "medium",
            )),
            "wireguard-go" => Some((
                "WireGuard",
                "vpn",
                "Proceso WireGuard activo: túnel VPN en ejecución",
                "medium",
            )),
            "tor" => Some((
                "Tor",
                "proxy",
                "Proceso Tor activo: puede enrutar tráfico a través de la red Tor o exponer un servicio oculto",
                "medium",
            )),
            "xray" | "v2ray" | "sing-box" | "gost" => Some((
                "Proxy o túnel avanzado",
                "proxy",
                "Proceso de proxy/túnel activo; revisa su configuración y puertos expuestos",
                "medium",
            )),
            "protonvpn" | "nordvpn" | "mullvad" | "warp-svc" => {
                Some(("Cliente VPN", "vpn", "Cliente VPN en ejecución", "low"))
            }
            _ => None,
        };
        if let Some((name, kind, detail, risk)) = mapping {
            push(format!("proc:{lower}"), name, kind, detail, risk);
        }
    }
    tunnels
}

#[cfg(target_os = "linux")]
fn read_proc_args(proc_dir: &std::path::Path) -> Vec<String> {
    let Ok(bytes) = std::fs::read(proc_dir.join("cmdline")) else {
        return Vec::new();
    };
    bytes
        .split(|byte| *byte == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part).to_string())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::models::{NetworkHost, NetworkShare};

    fn sample_host(services: Vec<NetworkService>, shares: Vec<NetworkShare>) -> NetworkHost {
        NetworkHost {
            ip: "192.168.1.50".into(),
            mac: None,
            hostname: Some("router".into()),
            vendor: None,
            device_type: "router".into(),
            is_gateway: false,
            is_local: false,
            latency_ms: None,
            discovery: "tcp".into(),
            services,
            shares,
            audit: HostAudit::default(),
        }
    }

    fn service(port: u16, name: &str, banner: Option<&str>) -> NetworkService {
        NetworkService {
            port,
            protocol: "tcp".into(),
            service: name.into(),
            banner: banner.map(str::to_string),
        }
    }

    #[test]
    fn flags_risky_services_and_admin_urls() {
        let host = sample_host(
            vec![
                service(23, "telnet", None),
                service(445, "smb", None),
                service(8080, "http-proxy", Some("HTTP/1.1 200 OK")),
            ],
            vec![NetworkShare {
                name: "Public".into(),
                comment: None,
            }],
        );
        let findings = {
            let mut findings = Vec::new();
            for item in &host.services {
                service_findings(item, false, false, &mut findings);
            }
            findings
        };
        assert!(findings.iter().any(|item| item.code == "service-23"));
        assert!(findings.iter().any(|item| item.code == "service-445"));
        assert!(findings.iter().any(|item| item.code == "service-8080-http"));
        assert!(findings.iter().all(|item| !item.severity.is_empty()));

        let urls: Vec<String> = host
            .services
            .iter()
            .filter(|service| is_web_port(service.port))
            .map(|service| admin_url(&host.ip, service.port))
            .collect();
        assert_eq!(urls, vec!["http://192.168.1.50:8080"]);
    }

    #[test]
    fn parses_http_headers_and_wifi_findings() {
        let info = parse_http_headers(
            b"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nX-Content-Type-Options: nosniff\r\n\r\n",
        )
        .unwrap();
        assert_eq!(info.status, 200);
        assert_eq!(
            info.headers.get("server").map(String::as_str),
            Some("nginx/1.24.0")
        );

        let open = WifiNetwork {
            ssid: "Abierta".into(),
            bssid: None,
            signal: Some(50),
            frequency: None,
            security: None,
            in_use: true,
        };
        let weak = WifiNetwork {
            ssid: "Vieja".into(),
            bssid: None,
            signal: Some(50),
            frequency: None,
            security: Some("WEP".into()),
            in_use: true,
        };
        let wifi = wifi_findings(&[open, weak]);
        assert!(wifi.iter().any(|item| item.code == "wifi-open"));
        assert!(wifi.iter().any(|item| item.code == "wifi-wep"));
    }

    #[test]
    fn maps_remote_access_ports_to_tunnel_indicators() {
        let host = sample_host(
            vec![
                service(22, "ssh", None),
                service(1723, "pptp", None),
                service(3389, "rdp", None),
            ],
            vec![],
        );
        let indicators = service_tunnel_indicator(&host, false);
        assert_eq!(indicators.len(), 3);
        assert!(indicators.iter().any(|item| item.port == Some(3389)));
    }
}

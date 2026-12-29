import type {
  NetworkHost,
  NetworkScan,
  SecurityFinding,
  TunnelIndicator,
} from "../types/network";

export const DEVICE_TYPE_LABELS: Record<string, string> = {
  router: "Router / Gateway",
  computer: "Computadora",
  printer: "Impresora",
  camera: "Cámara",
  nas: "NAS",
  server: "Servidor",
  mobile: "Móvil",
  iot: "IoT",
  device: "Dispositivo",
  unknown: "Desconocido",
};

export const SEVERITY_LABELS: Record<string, string> = {
  critical: "Crítica",
  high: "Alta",
  medium: "Media",
  low: "Baja",
  info: "Informativa",
};

export function deviceTypeLabel(host: NetworkHost): string {
  if (host.isLocal) return "Este equipo";
  return DEVICE_TYPE_LABELS[host.deviceType] ?? "Dispositivo";
}

export function hostDisplayName(host: NetworkHost): string {
  if (host.isLocal && !host.hostname) return "Este equipo";
  return host.hostname?.trim() || host.ip;
}

export function formatDateTime(timestamp: number | null): string {
  if (!timestamp) return "-";
  return new Date(timestamp).toLocaleString("es", {
    dateStyle: "medium",
    timeStyle: "short",
  });
}

export function formatLatency(latencyMs: number | null): string {
  if (latencyMs == null) return "-";
  return `${latencyMs} ms`;
}

export function discoveryLabel(discovery: string): string {
  switch (discovery) {
    case "local":
      return "Equipo local";
    case "gateway":
      return "Puerta de enlace";
    case "tcp":
      return "Respuesta TCP";
    case "arp":
      return "Tabla ARP";
    default:
      return discovery;
  }
}

export function formatSignal(signal: number | null): string {
  if (signal == null) return "-";
  return `${signal}%`;
}

export function formatFrequency(frequency: string | null): string {
  if (!frequency) return "-";
  const match = frequency.match(/(\d+)/);
  if (!match) return frequency;
  const mhz = Number(match[1]);
  if (mhz >= 2400 && mhz < 2500) {
    return `2.4 GHz · canal ${Math.round((mhz - 2407) / 5)}`;
  }
  if (mhz >= 4900 && mhz < 5900) {
    return `5 GHz · canal ${Math.round((mhz - 5000) / 5)}`;
  }
  if (mhz >= 5925 && mhz < 7125) {
    return `6 GHz · canal ${Math.round((mhz - 5950) / 5)}`;
  }
  return frequency;
}

export function securityLabel(security: string | null): string {
  return security?.trim() ? security : "Abierta";
}

export function totalOpenPorts(scan: NetworkScan): number {
  return scan.hosts.reduce((total, host) => total + host.services.length, 0);
}

export function severityLabel(severity: string): string {
  return SEVERITY_LABELS[severity] ?? "Informativa";
}

export function severityBadgeClass(severity: string): string {
  switch (severity) {
    case "critical":
      return "border-red-500/40 bg-red-500/15 text-red-200";
    case "high":
      return "border-orange-500/40 bg-orange-500/15 text-orange-200";
    case "medium":
      return "border-amber-500/40 bg-amber-500/15 text-amber-200";
    case "low":
      return "border-sky-500/40 bg-sky-500/15 text-sky-200";
    default:
      return "border-slate-600 bg-slate-800 text-slate-300";
  }
}

export function severityRank(severity: string): number {
  switch (severity) {
    case "critical":
      return 0;
    case "high":
      return 1;
    case "medium":
      return 2;
    case "low":
      return 3;
    default:
      return 4;
  }
}

export function tunnelKindLabel(kind: string): string {
  switch (kind) {
    case "vpn":
      return "VPN";
    case "tunnel":
      return "Túnel";
    case "proxy":
      return "Proxy";
    case "remote-access":
      return "Acceso remoto";
    default:
      return kind;
  }
}

export function tunnelScopeLabel(scope: string): string {
  switch (scope) {
    case "local":
      return "Detectado en este equipo";
    case "port":
      return "Inferido por puerto observado";
    default:
      return scope;
  }
}

export type FindingEntry = {
  host: NetworkHost | null;
  finding: SecurityFinding;
};

export function collectFindings(scan: NetworkScan): FindingEntry[] {
  const entries: FindingEntry[] = [];
  for (const finding of scan.audit?.findings ?? []) {
    entries.push({ host: null, finding });
  }
  for (const host of scan.hosts) {
    for (const finding of host.audit?.findings ?? []) {
      entries.push({ host, finding });
    }
  }
  return entries.sort(
    (left, right) =>
      severityRank(left.finding.severity) - severityRank(right.finding.severity) ||
      (left.host?.ip ?? "").localeCompare(right.host?.ip ?? "") ||
      left.finding.title.localeCompare(right.finding.title),
  );
}

export type TunnelEntry = {
  host: NetworkHost;
  tunnel: TunnelIndicator;
};

export function collectTunnels(scan: NetworkScan): TunnelEntry[] {
  const entries: TunnelEntry[] = [];
  for (const host of scan.hosts) {
    for (const tunnel of host.audit?.tunnels ?? []) {
      entries.push({ host, tunnel });
    }
  }
  return entries.sort(
    (left, right) =>
      severityRank(left.tunnel.risk) - severityRank(right.tunnel.risk) ||
      left.host.ip.localeCompare(right.host.ip) ||
      left.tunnel.name.localeCompare(right.tunnel.name),
  );
}

export function countFindingsBySeverity(findings: SecurityFinding[]): {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
} {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const finding of findings) {
    if (finding.severity === "critical") counts.critical += 1;
    else if (finding.severity === "high") counts.high += 1;
    else if (finding.severity === "medium") counts.medium += 1;
    else if (finding.severity === "low") counts.low += 1;
    else counts.info += 1;
  }
  return counts;
}

export function buildNetworkReport(scan: NetworkScan): string {
  const lines: string[] = [];
  const findings = collectFindings(scan);
  const severityCounts = countFindingsBySeverity(findings.map((entry) => entry.finding));
  const tunnels = collectTunnels(scan);

  lines.push("# Informe de red local");
  lines.push("");
  lines.push(`- Fecha: ${formatDateTime(scan.startedAt)}`);
  lines.push(
    `- Estado: ${scan.status === "cancelled" ? "Cancelado (resultados parciales)" : "Completado"}`,
  );
  if (scan.interfaceName) {
    lines.push(
      `- Interfaz: ${scan.interfaceName}${scan.localIp ? ` (${scan.localIp})` : ""}`,
    );
  }
  lines.push(`- Subred: ${scan.subnet ?? "-"}`);
  lines.push(`- Gateway: ${scan.gatewayIp ?? "-"}`);
  if (scan.ssid) lines.push(`- Wi-Fi: ${scan.ssid}`);
  lines.push(`- Equipos detectados: ${scan.hosts.length}`);
  lines.push(`- Puertos abiertos: ${totalOpenPorts(scan)}`);
  lines.push(
    findings.length > 0
      ? `- Hallazgos de seguridad: ${findings.length} (${severityCounts.critical} críticos, ${severityCounts.high} altos, ${severityCounts.medium} medios, ${severityCounts.low} bajos)`
      : "- Hallazgos de seguridad: ninguno",
  );
  lines.push(`- Túneles y accesos remotos: ${tunnels.length}`);
  lines.push("");
  lines.push("## Camino de la conexión");
  lines.push("");
  const router = scan.gatewayIp
    ? `Router / Gateway (${scan.gatewayIp})`
    : "Router no detectado";
  const local = `Este equipo${scan.localIp ? ` (${scan.localIp})` : ""}`;
  lines.push(`Internet -> ${router} -> ${local}`);
  lines.push("");
  lines.push("## Equipos");
  lines.push("");

  for (const host of scan.hosts) {
    lines.push(`### ${hostDisplayName(host)} - ${host.ip}`);
    lines.push("");
    lines.push(`- Tipo: ${deviceTypeLabel(host)}${host.isGateway ? " (gateway)" : ""}`);
    lines.push(`- MAC: ${host.mac ?? "-"}`);
    lines.push(`- Fabricante: ${host.vendor ?? "-"}`);
    lines.push(`- Latencia: ${formatLatency(host.latencyMs)}`);
    lines.push(`- Detección: ${discoveryLabel(host.discovery)}`);
    if (host.services.length > 0) {
      lines.push(
        `- Servicios: ${host.services
          .map(
            (service) =>
              `${service.port}/${service.protocol} ${service.service}${
                service.banner ? ` ("${service.banner.replace(/\s+/g, " ")}")` : ""
              }`,
          )
          .join("; ")}`,
      );
    } else {
      lines.push("- Servicios: ninguno en el perfil escaneado");
    }
    if (host.shares.length > 0) {
      lines.push(
        `- Recursos compartidos: ${host.shares
          .map((share) => `${share.name}${share.comment ? ` (${share.comment})` : ""}`)
          .join("; ")}`,
      );
    }
    if ((host.audit?.adminUrls ?? []).length > 0) {
      lines.push(`- Administración web: ${host.audit.adminUrls.join(", ")}`);
    }
    if ((host.audit?.findings ?? []).length > 0) {
      lines.push(
        `- Hallazgos: ${host.audit.findings
          .map((finding) => `[${severityLabel(finding.severity)}] ${finding.title}`)
          .join("; ")}`,
      );
    }
    if ((host.audit?.tunnels ?? []).length > 0) {
      lines.push(
        `- Túneles / acceso remoto: ${host.audit.tunnels
          .map(
            (tunnel) =>
              `${tunnel.name} (${tunnelScopeLabel(tunnel.scope).toLowerCase()}, riesgo ${severityLabel(
                tunnel.risk,
              ).toLowerCase()})`,
          )
          .join("; ")}`,
      );
    }
    lines.push("");
  }

  if (findings.length > 0) {
    lines.push("## Hallazgos de seguridad");
    lines.push("");
    lines.push(
      "Auditoría defensiva basada en exposición observada, cabeceras HTTP y configuración visible. No se realizaron explotaciones, fuerza bruta ni técnicas de evasión.",
    );
    lines.push("");
    for (const { host, finding } of findings) {
      lines.push(`### [${severityLabel(finding.severity)}] ${finding.title}`);
      lines.push("");
      lines.push(
        `- Equipo: ${host ? `${hostDisplayName(host)} (${host.ip})` : "Red / escaneo"}`,
      );
      lines.push(`- Categoría: ${finding.category}`);
      lines.push(`- Descripción: ${finding.description}`);
      if (finding.evidence) lines.push(`- Evidencia: ${finding.evidence}`);
      lines.push(`- Recomendación: ${finding.recommendation}`);
      lines.push("");
    }
  }

  if (tunnels.length > 0) {
    lines.push("## Túneles y accesos remotos");
    lines.push("");
    lines.push(
      "Los indicadores por puerto son inferidos a partir de los servicios observados; los locales provienen de interfaces y procesos de este equipo.",
    );
    lines.push("");
    for (const { host, tunnel } of tunnels) {
      const extras = [
        tunnelKindLabel(tunnel.kind),
        tunnelScopeLabel(tunnel.scope),
        `Riesgo: ${severityLabel(tunnel.risk)}`,
      ];
      if (tunnel.port != null) extras.push(`Puerto ${tunnel.port}`);
      if (tunnel.interface) extras.push(`Interfaz ${tunnel.interface}`);
      lines.push(
        `- **${tunnel.name}** (${hostDisplayName(host)} · ${host.ip}) · ${extras.join(" · ")} — ${tunnel.detail}`,
      );
    }
    lines.push("");
  }

  if (scan.wifiNetworks.length > 0) {
    lines.push("## Redes Wi-Fi cercanas");
    lines.push("");
    lines.push("| SSID | Señal | Frecuencia | Seguridad | En uso |");
    lines.push("| --- | --- | --- | --- | --- |");
    for (const network of scan.wifiNetworks) {
      lines.push(
        `| ${network.ssid} | ${formatSignal(network.signal)} | ${formatFrequency(
          network.frequency,
        )} | ${securityLabel(network.security)} | ${network.inUse ? "Sí" : "No"} |`,
      );
    }
    lines.push("");
  }

  if (scan.warnings.length > 0) {
    lines.push("## Avisos");
    lines.push("");
    for (const warning of scan.warnings) lines.push(`- ${warning}`);
    lines.push("");
  }

  return lines.join("\n").trim();
}

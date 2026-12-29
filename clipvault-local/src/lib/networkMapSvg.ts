import type { NetworkScan, TopologyEdge, TopologyNode } from "../types/network";
import {
  TOPOLOGY_KIND_LABELS,
  TOPOLOGY_NODE_STYLES,
  layoutTopologyGraph,
  type PositionedTopologyNode,
} from "./topologyLayout";
import {
  collectFindings,
  formatDateTime,
  severityRank,
  totalOpenPorts,
} from "./networkReport";

const HEADER_HEIGHT = 76;
const MARGIN = 24;
const INNER_PADDING = 18;
const FOOTER_HEIGHT = 68;
const MIN_MAP_WIDTH = 620;
const MIN_MAP_HEIGHT = 260;

function escapeXml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function truncateText(value: string, maxChars: number): string {
  const clean = value.replace(/\s+/g, " ").trim();
  if (clean.length <= maxChars) return clean;
  return `${clean.slice(0, Math.max(1, maxChars - 3)).trimEnd()}...`;
}

function severityColor(severity: string): string {
  switch (severity) {
    case "critical":
      return "#dc2626";
    case "high":
      return "#ea580c";
    case "medium":
      return "#d97706";
    case "low":
      return "#2563eb";
    default:
      return "#64748b";
  }
}

export type NetworkMapOptions = {
  includeServices?: boolean;
};

export type NetworkMapSvg = {
  svg: string;
  width: number;
  height: number;
};

function edgeGeometry(
  source: PositionedTopologyNode,
  target: PositionedTopologyNode,
): { path: string; labelX: number; labelY: number; tipX: number; tipY: number } {
  const startX = source.x + source.width;
  const startY = source.y + source.height / 2;
  const endX = target.x;
  const endY = target.y + target.height / 2;
  const offset = Math.max(36, Math.min(120, Math.abs(endX - startX) * 0.5));
  const control1X = startX + offset;
  const control2X = endX - offset;
  const path = `M ${startX.toFixed(1)} ${startY.toFixed(1)} C ${control1X.toFixed(1)} ${startY.toFixed(1)}, ${control2X.toFixed(1)} ${endY.toFixed(1)}, ${endX.toFixed(1)} ${endY.toFixed(1)}`;
  const labelX = 0.125 * startX + 0.375 * control1X + 0.375 * control2X + 0.125 * endX;
  const labelY = (startY + endY) / 2;
  return { path, labelX, labelY, tipX: endX, tipY: endY };
}

export function buildNetworkMapSvg(
  scan: NetworkScan,
  options: NetworkMapOptions = {},
): NetworkMapSvg {
  const includeServices = options.includeServices ?? true;
  const nodes = scan.topology.nodes.filter(
    (node) => includeServices || node.kind !== "service",
  );
  const nodeIds = new Set(nodes.map((node) => node.id));
  const edges = scan.topology.edges.filter(
    (edge) => nodeIds.has(edge.source) && nodeIds.has(edge.target),
  );

  const layout = layoutTopologyGraph(nodes, edges);
  const mapWidth = Math.max(layout.width, MIN_MAP_WIDTH);
  const mapHeight = Math.max(layout.height, MIN_MAP_HEIGHT);
  const mapBoxX = MARGIN;
  const mapBoxY = HEADER_HEIGHT;
  const mapBoxWidth = mapWidth + INNER_PADDING * 2;
  const mapBoxHeight = mapHeight + INNER_PADDING * 2;
  const width = mapBoxWidth + MARGIN * 2;
  const height = mapBoxY + mapBoxHeight + FOOTER_HEIGHT;
  const offsetX = mapBoxX + INNER_PADDING + Math.max(0, (mapWidth - layout.width) / 2);
  const offsetY = mapBoxY + INNER_PADDING + Math.max(0, (mapHeight - layout.height) / 2);

  const positions = new Map<string, PositionedTopologyNode>();
  const positioned = layout.nodes.map((item) => {
    const shifted = { ...item, x: item.x + offsetX, y: item.y + offsetY };
    positions.set(item.node.id, shifted);
    return shifted;
  });

  const findings = collectFindings(scan);
  const subtitle = [
    formatDateTime(scan.startedAt),
    scan.subnet ?? "sin subred",
    `Gateway ${scan.gatewayIp ?? "-"}`,
    `${scan.hosts.length} equipos`,
    `${totalOpenPorts(scan)} puertos`,
    `${findings.length} hallazgos`,
  ].join(" · ");

  const parts: string[] = [];
  parts.push(
    `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}">`,
  );
  parts.push(
    `<rect width="${width}" height="${height}" fill="#020617"/>`,
    `<defs><pattern id="clipvault-dots" width="22" height="22" patternUnits="userSpaceOnUse"><circle cx="1" cy="1" r="1" fill="#1e293b"/></pattern></defs>`,
    `<rect x="${mapBoxX}" y="${mapBoxY}" width="${mapBoxWidth}" height="${mapBoxHeight}" rx="18" fill="#020617" stroke="#1e293b" stroke-width="1"/>`,
    `<rect x="${mapBoxX}" y="${mapBoxY}" width="${mapBoxWidth}" height="${mapBoxHeight}" rx="18" fill="url(#clipvault-dots)"/>`,
    `<text x="${MARGIN}" y="34" font-family="Inter, 'Segoe UI', system-ui, sans-serif" font-size="20" font-weight="700" fill="#f8fafc">Mapa de red local</text>`,
    `<text x="${MARGIN}" y="57" font-family="Inter, 'Segoe UI', system-ui, sans-serif" font-size="11" fill="#94a3b8">${escapeXml(subtitle)}</text>`,
  );

  const observedEdges = edges.filter((edge) => edge.confidence !== "inferred");
  const inferredEdges = edges.filter((edge) => edge.confidence === "inferred");
  for (const edge of [...inferredEdges, ...observedEdges]) {
    parts.push(renderEdge(edge, positions));
  }
  for (const item of positioned) {
    parts.push(renderNode(item, scan));
  }

  const footerY = mapBoxY + mapBoxHeight + 28;
  parts.push(
    `<line x1="${MARGIN}" y1="${footerY}" x2="${MARGIN + 34}" y2="${footerY}" stroke="#22d3ee" stroke-width="2"/>`,
    `<text x="${MARGIN + 42}" y="${footerY + 4}" font-family="Inter, 'Segoe UI', system-ui, sans-serif" font-size="11" fill="#cbd5e1">Observado</text>`,
    `<line x1="${MARGIN + 124}" y1="${footerY}" x2="${MARGIN + 158}" y2="${footerY}" stroke="#64748b" stroke-width="2" stroke-dasharray="6 5"/>`,
    `<text x="${MARGIN + 166}" y="${footerY + 4}" font-family="Inter, 'Segoe UI', system-ui, sans-serif" font-size="11" fill="#cbd5e1">Inferido</text>`,
    `<text x="${width - MARGIN}" y="${footerY + 4}" text-anchor="end" font-family="Inter, 'Segoe UI', system-ui, sans-serif" font-size="10" fill="#64748b">Exportado por ClipVault Local</text>`,
    `<text x="${MARGIN}" y="${footerY + 26}" font-family="Inter, 'Segoe UI', system-ui, sans-serif" font-size="10" fill="#64748b">Auditoría defensiva sin explotación · Las conexiones discontinuas son inferidas a partir de la subred y la ruta por defecto.</text>`,
    `</svg>`,
  );

  return { svg: parts.join(""), width, height };
}

function renderEdge(
  edge: TopologyEdge,
  positions: Map<string, PositionedTopologyNode>,
): string {
  const source = positions.get(edge.source);
  const target = positions.get(edge.target);
  if (!source || !target) return "";

  const inferred = edge.confidence === "inferred";
  const color = inferred ? "#64748b" : "#22d3ee";
  const geometry = edgeGeometry(source, target);
  const dash = inferred ? ' stroke-dasharray="6 5"' : "";
  const arrow = `<polygon points="${geometry.tipX.toFixed(1)},${geometry.tipY.toFixed(1)} ${(geometry.tipX - 9).toFixed(1)},${(geometry.tipY - 4).toFixed(1)} ${(geometry.tipX - 9).toFixed(1)},${(geometry.tipY + 4).toFixed(1)}" fill="${color}"/>`;
  let label = "";
  if (edge.label.trim()) {
    const text = truncateText(edge.label, 24);
    const textWidth = Math.max(26, text.length * 5.6 + 12);
    label = `<g><rect x="${(geometry.labelX - textWidth / 2).toFixed(1)}" y="${(geometry.labelY - 9).toFixed(1)}" width="${textWidth.toFixed(1)}" height="17" rx="4" fill="#0f172a" fill-opacity="0.92" stroke="#1e293b" stroke-width="1"/><text x="${geometry.labelX.toFixed(1)}" y="${(geometry.labelY + 3).toFixed(1)}" text-anchor="middle" font-family="Inter, 'Segoe UI', system-ui, sans-serif" font-size="9.5" font-weight="600" fill="#e2e8f0">${escapeXml(text)}</text></g>`;
  }
  return `<g><path d="${geometry.path}" fill="none" stroke="${color}" stroke-width="1.7"${dash}/>${arrow}${label}</g>`;
}

function renderNode(item: PositionedTopologyNode, scan: NetworkScan): string {
  const node: TopologyNode = item.node;
  const style = TOPOLOGY_NODE_STYLES[node.kind] ?? TOPOLOGY_NODE_STYLES.device;
  const { x, y, width, height } = item;
  const isService = node.kind === "service";
  const kindLabel = (TOPOLOGY_KIND_LABELS[node.kind] ?? "Nodo").toUpperCase();
  const labelMaxChars = isService
    ? Math.max(8, Math.floor((width - 24) / 7))
    : Math.max(10, Math.floor((width - 24) / 7.6));
  const subtitleMaxChars = isService
    ? Math.max(10, Math.floor((width - 24) / 5.2))
    : Math.max(12, Math.floor((width - 24) / 5.6));
  const labelY = isService ? y + 31 : y + 38;
  const subtitleY = isService ? y + 44 : y + 55;

  const parts: string[] = [];
  parts.push(
    `<g><rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${width}" height="${height}" rx="12" fill="${style.fill}" stroke="${style.stroke}" stroke-width="1.5"/>`,
    `<text x="${(x + 12).toFixed(1)}" y="${(y + 18).toFixed(1)}" font-family="Inter, 'Segoe UI', system-ui, sans-serif" font-size="8.5" font-weight="700" letter-spacing="1.1" fill="${style.muted}" fill-opacity="0.85">${escapeXml(kindLabel)}</text>`,
    `<text x="${(x + 12).toFixed(1)}" y="${labelY.toFixed(1)}" font-family="Inter, 'Segoe UI', system-ui, sans-serif" font-size="${isService ? 12 : 13}" font-weight="600" fill="${style.text}">${escapeXml(truncateText(node.label, labelMaxChars))}</text>`,
  );
  if (node.subtitle) {
    parts.push(
      `<text x="${(x + 12).toFixed(1)}" y="${subtitleY.toFixed(1)}" font-family="Inter, 'Segoe UI', system-ui, sans-serif" font-size="${isService ? 9 : 10}" fill="${style.muted}" fill-opacity="0.82">${escapeXml(truncateText(node.subtitle, subtitleMaxChars))}</text>`,
    );
  }

  if (!isService && node.ip) {
    const host = scan.hosts.find((candidate) => candidate.ip === node.ip);
    if (host) {
      const hostFindings = host.audit?.findings ?? [];
      if (hostFindings.length > 0) {
        const worst = [...hostFindings].sort(
          (left, right) => severityRank(left.severity) - severityRank(right.severity),
        )[0];
        const badgeX = x + width - 16;
        const badgeY = y + 15;
        parts.push(
          `<g><circle cx="${badgeX.toFixed(1)}" cy="${badgeY.toFixed(1)}" r="9" fill="${severityColor(worst.severity)}"/><text x="${badgeX.toFixed(1)}" y="${(badgeY + 3).toFixed(1)}" text-anchor="middle" font-family="Inter, 'Segoe UI', system-ui, sans-serif" font-size="9" font-weight="700" fill="#ffffff">${hostFindings.length > 99 ? "99" : hostFindings.length}</text></g>`,
        );
      }
    }
  }
  if (!isService && node.ip) {
    parts.push(
      `<title>${escapeXml(node.ip)} · ${escapeXml(node.label)}</title>`,
    );
  }
  parts.push("</g>");
  return parts.join("");
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  const chunk = 0x8000;
  for (let index = 0; index < bytes.length; index += chunk) {
    binary += String.fromCharCode(...bytes.subarray(index, index + chunk));
  }
  return btoa(binary);
}

export function dataUrlToBase64(dataUrl: string): string {
  const comma = dataUrl.indexOf(",");
  return comma >= 0 ? dataUrl.slice(comma + 1) : dataUrl;
}

function loadImage(source: string): Promise<HTMLImageElement> {
  return new Promise((resolve, reject) => {
    const image = new Image();
    image.onload = () => resolve(image);
    image.onerror = () => reject(new Error("No se pudo rasterizar el mapa SVG."));
    image.src = source;
  });
}

export async function renderMapImage(
  scan: NetworkScan,
  format: "png" | "jpeg",
): Promise<string> {
  const map = buildNetworkMapSvg(scan);
  const svgDataUrl = `data:image/svg+xml;base64,${bytesToBase64(
    new TextEncoder().encode(map.svg),
  )}`;
  const image = await loadImage(svgDataUrl);
  const maxDimension = 6000;
  const desiredScale = 2;
  const longestSide = Math.max(map.width, map.height);
  const scale =
    longestSide * desiredScale > maxDimension
      ? Math.max(1, maxDimension / longestSide)
      : desiredScale;
  const width = Math.max(1, Math.round(map.width * scale));
  const height = Math.max(1, Math.round(map.height * scale));
  const canvas = document.createElement("canvas");
  canvas.width = width;
  canvas.height = height;
  const context = canvas.getContext("2d");
  if (!context) {
    throw new Error("No se pudo preparar el lienzo para exportar el mapa.");
  }
  context.fillStyle = "#020617";
  context.fillRect(0, 0, width, height);
  context.drawImage(image, 0, 0, width, height);
  return format === "png"
    ? canvas.toDataURL("image/png")
    : canvas.toDataURL("image/jpeg", 0.92);
}

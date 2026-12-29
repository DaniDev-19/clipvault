import { jsPDF } from "jspdf";
import { autoTable } from "jspdf-autotable";
import type { NetworkScan } from "../types/network";
import {
  collectFindings,
  collectTunnels,
  countFindingsBySeverity,
  deviceTypeLabel,
  formatDateTime,
  formatFrequency,
  formatLatency,
  formatSignal,
  hostDisplayName,
  securityLabel,
  severityLabel,
  totalOpenPorts,
  tunnelKindLabel,
  tunnelScopeLabel,
} from "./networkReport";
import {
  buildNetworkMapSvg,
  dataUrlToBase64,
  renderMapImage,
} from "./networkMapSvg";

const MARGIN = 12;
const TABLE_HEADER_COLOR: [number, number, number] = [15, 23, 42];
const TABLE_HEADER_TEXT: [number, number, number] = [226, 232, 240];
const TABLE_GRID_COLOR: [number, number, number] = [203, 213, 225];
const TABLE_ALT_COLOR: [number, number, number] = [241, 245, 249];

function pdfText(value: string | null | undefined): string {
  if (value == null) return "-";
  return value
    .replace(/\u2192/g, "->")
    .replace(/[\u2018\u2019]/g, "'")
    .replace(/[\u201c\u201d]/g, '"')
    .replace(/\u2013/g, "-")
    .replace(/\u2026/g, "...")
    .replace(/[\r\n\t]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function tableBaseStyles() {
  return {
    fontSize: 7.5,
    cellPadding: 1.6,
    overflow: "linebreak" as const,
    textColor: [30, 41, 59] as [number, number, number],
    lineColor: TABLE_GRID_COLOR,
    lineWidth: 0.1,
    valign: "top" as const,
  };
}

function tableHeadStyles() {
  return {
    fillColor: TABLE_HEADER_COLOR,
    textColor: TABLE_HEADER_TEXT,
    fontStyle: "bold" as const,
    fontSize: 7.5,
  };
}

function contentWidth(doc: jsPDF): number {
  return doc.internal.pageSize.getWidth() - MARGIN * 2;
}

function lastTableY(doc: jsPDF): number {
  const helper = (doc as unknown as { lastAutoTable?: { finalY?: number } }).lastAutoTable;
  return helper?.finalY ?? MARGIN + 20;
}

function addSectionTitle(doc: jsPDF, title: string, top: number): number {
  const y = Math.max(top, MARGIN + 10);
  doc.setFont("helvetica", "bold");
  doc.setFontSize(11);
  doc.setTextColor(15, 23, 42);
  doc.text(title, MARGIN, y);
  return y + 3;
}

function addTable(
  doc: jsPDF,
  title: string,
  headers: string[],
  rows: (string | number)[][],
  columnStyles?: Record<number, { cellWidth?: number | "auto" | "wrap" }>,
): void {
  const startY = addSectionTitle(doc, title, lastTableY(doc) + 8);
  autoTable(doc, {
    startY,
    margin: { left: MARGIN, right: MARGIN, bottom: MARGIN + 6 },
    head: [headers],
    body: rows.length > 0 ? rows : [headers.map(() => "-")],
    styles: tableBaseStyles(),
    headStyles: tableHeadStyles(),
    alternateRowStyles: { fillColor: TABLE_ALT_COLOR },
    columnStyles,
  });
}

export async function buildNetworkPdf(scan: NetworkScan): Promise<string> {
  const doc = new jsPDF({ orientation: "landscape", unit: "mm", format: "a4" });
  const pageWidth = doc.internal.pageSize.getWidth();
  const width = contentWidth(doc);
  const findings = collectFindings(scan);
  const counts = countFindingsBySeverity(findings.map((entry) => entry.finding));
  const tunnels = collectTunnels(scan);

  doc.setFillColor(15, 23, 42);
  doc.rect(0, 0, pageWidth, 24, "F");
  doc.setTextColor(248, 250, 252);
  doc.setFont("helvetica", "bold");
  doc.setFontSize(16);
  doc.text("Informe de red local", MARGIN, 11);
  doc.setFont("helvetica", "normal");
  doc.setFontSize(8.5);
  doc.setTextColor(148, 163, 184);
  doc.text(
    pdfText(
      `${formatDateTime(scan.startedAt)} · ${scan.interfaceName ?? "interfaz"} · ${
        scan.subnet ?? "sin subred"
      }${scan.ssid ? ` · Wi-Fi ${scan.ssid}` : ""}`,
    ),
    MARGIN,
    18,
  );

  const summaryRows: (string | number)[][] = [
    ["Fecha del escaneo", pdfText(formatDateTime(scan.startedAt))],
    [
      "Estado",
      scan.status === "cancelled" ? "Cancelado (resultados parciales)" : "Completado",
    ],
    [
      "Interfaz / IP local",
      pdfText(`${scan.interfaceName ?? "-"}${scan.localIp ? ` (${scan.localIp})` : ""}`),
    ],
    ["Subred", pdfText(scan.subnet)],
    ["Gateway", pdfText(scan.gatewayIp)],
    ["Wi-Fi", pdfText(scan.ssid)],
    ["Equipos detectados", scan.hosts.length],
    ["Puertos abiertos", totalOpenPorts(scan)],
    [
      "Hallazgos de seguridad",
      `${findings.length} (críticos ${counts.critical}, altos ${counts.high}, medios ${counts.medium}, bajos ${counts.low})`,
    ],
    ["Túneles y accesos remotos", tunnels.length],
  ];

  autoTable(doc, {
    startY: 30,
    margin: { left: MARGIN, right: MARGIN, bottom: MARGIN + 6 },
    theme: "plain",
    styles: { fontSize: 8.5, cellPadding: 1.5, textColor: [30, 41, 59] },
    columnStyles: {
      0: { fontStyle: "bold", cellWidth: 52, textColor: [71, 85, 105] },
    },
    body: summaryRows,
  });

  const mapStartY = lastTableY(doc) + 5;
  const mapMeta = buildNetworkMapSvg(scan);
  const mapImage = await renderMapImage(scan, "png");
  const mapBytes = dataUrlToBase64(mapImage);
  const maxMapHeight = Math.max(70, doc.internal.pageSize.getHeight() - mapStartY - MARGIN - 14);
  const mapAspect = mapMeta.width / Math.max(1, mapMeta.height);
  let mapWidth = width;
  let mapHeight = mapWidth / mapAspect;
  if (mapHeight > maxMapHeight) {
    mapHeight = maxMapHeight;
    mapWidth = mapHeight * mapAspect;
  }
  doc.addImage(
    `data:image/png;base64,${mapBytes}`,
    "PNG",
    MARGIN + (width - mapWidth) / 2,
    mapStartY,
    mapWidth,
    mapHeight,
    undefined,
    "FAST",
  );

  doc.addPage();
  const deviceRows = scan.hosts.map((host) => [
    pdfText(host.ip),
    pdfText(hostDisplayName(host)),
    pdfText(deviceTypeLabel(host)),
    pdfText(host.mac),
    pdfText(host.vendor),
    host.services.length,
    host.audit?.findings.length ?? 0,
    pdfText(formatLatency(host.latencyMs)),
  ]);
  addTable(
    doc,
    `Dispositivos (${scan.hosts.length})`,
    ["IP", "Nombre", "Tipo", "MAC", "Fabricante", "Puertos", "Hallazgos", "Latencia"],
    deviceRows,
  );

  const serviceRows: (string | number)[][] = [];
  for (const host of scan.hosts) {
    for (const service of host.services) {
      serviceRows.push([
        pdfText(host.ip),
        pdfText(hostDisplayName(host)),
        `${service.port}/${pdfText(service.protocol)}`,
        pdfText(service.service),
        pdfText(service.banner),
      ]);
    }
  }
  addTable(
    doc,
    `Servicios detectados (${serviceRows.length})`,
    ["IP", "Equipo", "Puerto", "Servicio", "Banner"],
    serviceRows,
  );

  const shareRows: (string | number)[][] = [];
  for (const host of scan.hosts) {
    for (const share of host.shares) {
      shareRows.push([
        pdfText(host.ip),
        pdfText(hostDisplayName(host)),
        pdfText(share.name),
        pdfText(share.comment),
      ]);
    }
  }
  if (shareRows.length > 0) {
    addTable(
      doc,
      `Recursos SMB visibles (${shareRows.length})`,
      ["IP", "Equipo", "Recurso", "Comentario"],
      shareRows,
    );
  }

  const findingRows = findings.map(({ host, finding }) => [
    pdfText(severityLabel(finding.severity)),
    host ? `${pdfText(hostDisplayName(host))}\n${host.ip}` : "Red / escaneo",
    pdfText(finding.category),
    pdfText(finding.title),
    pdfText(finding.description) + (finding.evidence ? `\nEvidencia: ${pdfText(finding.evidence)}` : ""),
    pdfText(finding.recommendation),
  ]);
  addTable(
    doc,
    `Hallazgos de seguridad (${findings.length})`,
    ["Severidad", "Equipo", "Categoría", "Título", "Descripción / evidencia", "Recomendación"],
    findingRows,
    {
      0: { cellWidth: 20 },
      1: { cellWidth: 34 },
      2: { cellWidth: 24 },
      3: { cellWidth: 48 },
      4: { cellWidth: 74 },
      5: { cellWidth: 73 },
    },
  );

  const tunnelRows = tunnels.map(({ host, tunnel }) => [
    `${pdfText(hostDisplayName(host))}\n${host.ip}`,
    pdfText(tunnel.name),
    pdfText(tunnelKindLabel(tunnel.kind)),
    pdfText(tunnelScopeLabel(tunnel.scope)),
    pdfText(severityLabel(tunnel.risk)),
    tunnel.port != null ? tunnel.port : "-",
    pdfText(tunnel.interface),
    pdfText(tunnel.detail),
  ]);
  addTable(
    doc,
    `Túneles y accesos remotos (${tunnels.length})`,
    ["Equipo", "Nombre", "Tipo", "Alcance", "Riesgo", "Puerto", "Interfaz", "Detalle"],
    tunnelRows,
    {
      0: { cellWidth: 38 },
      1: { cellWidth: 38 },
      2: { cellWidth: 22 },
      3: { cellWidth: 40 },
      4: { cellWidth: 20 },
      5: { cellWidth: 14 },
      6: { cellWidth: 24 },
      7: { cellWidth: 77 },
    },
  );

  const wifiRows = scan.wifiNetworks.map((network) => [
    pdfText(network.ssid),
    formatSignal(network.signal),
    pdfText(formatFrequency(network.frequency)),
    pdfText(securityLabel(network.security)),
    network.inUse ? "Sí" : "No",
  ]);
  addTable(
    doc,
    `Redes Wi-Fi cercanas (${scan.wifiNetworks.length})`,
    ["SSID", "Señal", "Frecuencia", "Seguridad", "En uso"],
    wifiRows,
  );

  if (scan.warnings.length > 0) {
    addTable(
      doc,
      "Avisos del escaneo",
      ["Aviso"],
      scan.warnings.map((warning) => [pdfText(warning)]),
    );
  }

  const noteY = Math.min(
    doc.internal.pageSize.getHeight() - MARGIN - 5,
    lastTableY(doc) + 8,
  );
  doc.setFont("helvetica", "italic");
  doc.setFontSize(8);
  doc.setTextColor(100, 116, 139);
  const note = pdfText(
    "Auditoría defensiva: comprobaciones estándar y visibles; no se realizaron explotaciones, fuerza bruta ni evasión. Los accesos remotos por puerto son inferidos.",
  );
  doc.text(doc.splitTextToSize(note, width), MARGIN, noteY);

  const pages = doc.getNumberOfPages();
  for (let page = 1; page <= pages; page += 1) {
    doc.setPage(page);
    doc.setFont("helvetica", "normal");
    doc.setFontSize(7.5);
    doc.setTextColor(100, 116, 139);
    doc.text(
      `ClipVault Local · Informe de red local · ${formatDateTime(scan.startedAt)}`,
      MARGIN,
      doc.internal.pageSize.getHeight() - 5,
    );
    doc.text(
      `Página ${page} de ${pages}`,
      pageWidth - MARGIN,
      doc.internal.pageSize.getHeight() - 5,
      { align: "right" },
    );
  }

  const dataUrn = doc.output("datauristring");
  return dataUrlToBase64(dataUrn);
}

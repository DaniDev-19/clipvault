import { save } from "@tauri-apps/plugin-dialog";
import { networkApi } from "../api/network";
import type { NetworkScan } from "../types/network";
import { buildNetworkPdf } from "./networkPdf";
import {
  bytesToBase64,
  dataUrlToBase64,
  renderMapImage,
} from "./networkMapSvg";

function fileStamp(timestamp: number): string {
  const date = new Date(timestamp);
  const pad = (value: number) => String(value).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}-${pad(
    date.getHours(),
  )}${pad(date.getMinutes())}`;
}

function ensureExtension(path: string, extension: string): string {
  const lower = path.toLowerCase();
  if (lower.endsWith(`.${extension}`)) return path;
  if (extension === "jpg" && lower.endsWith(".jpeg")) return path;
  return `${path}.${extension}`;
}

async function choosePath(
  scan: NetworkScan,
  suffix: string,
  extension: string,
  filterName: string,
): Promise<string | null> {
  const filename = `clipvault-red-${fileStamp(scan.startedAt)}-${suffix}.${extension}`;
  const selected = await save({
    title: "Guardar exportación",
    defaultPath: filename,
    filters: [{ name: filterName, extensions: [extension] }],
  });
  if (!selected) return null;
  return ensureExtension(selected, extension);
}

export async function exportNetworkMap(
  scan: NetworkScan,
  format: "png" | "jpeg",
): Promise<string | null> {
  const extension = format === "png" ? "png" : "jpg";
  const path = await choosePath(
    scan,
    "mapa",
    extension,
    format === "png" ? "Imagen PNG" : "Imagen JPEG",
  );
  if (!path) return null;
  const dataUrl = await renderMapImage(scan, format);
  return networkApi.saveExport(path, dataUrlToBase64(dataUrl));
}

export async function exportNetworkPdf(scan: NetworkScan): Promise<string | null> {
  const path = await choosePath(scan, "informe", "pdf", "Documento PDF");
  if (!path) return null;
  const base64 = await buildNetworkPdf(scan);
  return networkApi.saveExport(path, base64);
}

export async function exportNetworkXlsx(scan: NetworkScan): Promise<string | null> {
  const path = await choosePath(scan, "datos", "xlsx", "Libro de Excel");
  if (!path) return null;
  return networkApi.exportXlsx(path, scan);
}

export async function exportNetworkJson(scan: NetworkScan): Promise<string | null> {
  const path = await choosePath(scan, "datos", "json", "Datos JSON");
  if (!path) return null;
  const bytes = new TextEncoder().encode(JSON.stringify(scan, null, 2));
  return networkApi.saveExport(path, bytesToBase64(bytes));
}

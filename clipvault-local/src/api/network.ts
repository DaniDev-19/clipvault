import { invoke, isTauri } from "@tauri-apps/api/core";
import type { Snippet, SnippetInput } from "../types/snippet";
import type {
  HostAudit,
  LocalNetworkInfo,
  NetworkScan,
  NetworkScanSummary,
  ScanRequest,
} from "../types/network";

function requireTauri() {
  if (!isTauri()) {
    throw new Error(
      "Esta aplicación necesita el entorno Tauri. Ejecútala con \"npm run tauri dev\", no desde un navegador normal.",
    );
  }
}

export const networkApi = {
  localInfo: () => {
    requireTauri();
    return invoke<LocalNetworkInfo>("get_local_network_info");
  },
  start: (request: ScanRequest) => {
    requireTauri();
    return invoke<NetworkScan>("start_network_scan", { request });
  },
  cancel: (scanId: string | null) => {
    requireTauri();
    return invoke<boolean>("cancel_network_scan", { scanId });
  },
  list: () => {
    requireTauri();
    return invoke<NetworkScanSummary[]>("list_network_scans");
  },
  get: (id: string) => {
    requireTauri();
    return invoke<NetworkScan>("get_network_scan", { id });
  },
  remove: (id: string) => {
    requireTauri();
    return invoke<void>("delete_network_scan", { id });
  },
  reauditHost: (scanId: string, hostIp: string) => {
    requireTauri();
    return invoke<HostAudit>("reaudit_network_host", { scanId, hostIp });
  },
  createReportSnippet: (scanId: string, input: SnippetInput) => {
    requireTauri();
    return invoke<Snippet>("create_network_report_snippet", { scanId, input });
  },
  getReportSnippet: (snippetId: string) => {
    requireTauri();
    return invoke<NetworkScan>("get_network_report_snippet", { snippetId });
  },
  listReportSnippetIds: () => {
    requireTauri();
    return invoke<string[]>("list_network_report_snippet_ids");
  },
  saveExport: (path: string, contentBase64: string) => {
    requireTauri();
    return invoke<string>("save_network_export", { path, contentBase64 });
  },
  exportXlsx: (path: string, scan: NetworkScan) => {
    requireTauri();
    return invoke<string>("export_network_scan_xlsx", { path, scan });
  },
};

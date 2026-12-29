import { useState } from "react";
import type { NetworkScan } from "../types/network";
import {
  exportNetworkJson,
  exportNetworkMap,
  exportNetworkPdf,
  exportNetworkXlsx,
} from "../lib/networkExports";

type ExportKind = "png" | "jpeg" | "pdf" | "xlsx" | "json";

const EXPORT_OPTIONS: { kind: ExportKind; label: string; title: string }[] = [
  { kind: "png", label: "Mapa PNG", title: "Exportar el mapa como imagen PNG" },
  { kind: "jpeg", label: "Mapa JPEG", title: "Exportar el mapa como imagen JPEG" },
  { kind: "pdf", label: "PDF", title: "Exportar el informe completo con mapa, tablas y hallazgos" },
  { kind: "xlsx", label: "Excel (.xlsx)", title: "Exportar los datos a un libro de Excel" },
  { kind: "json", label: "JSON", title: "Exportar los datos completos en JSON" },
];

function errorMessage(reason: unknown): string {
  return reason instanceof Error ? reason.message : String(reason);
}

export function NetworkExportBar({ scan }: { scan: NetworkScan }) {
  const [busy, setBusy] = useState<ExportKind | null>(null);
  const [message, setMessage] = useState<{ kind: "ok" | "error"; text: string } | null>(null);

  async function handleExport(kind: ExportKind) {
    if (busy) return;
    setBusy(kind);
    setMessage(null);
    try {
      let saved: string | null = null;
      switch (kind) {
        case "png":
          saved = await exportNetworkMap(scan, "png");
          break;
        case "jpeg":
          saved = await exportNetworkMap(scan, "jpeg");
          break;
        case "pdf":
          saved = await exportNetworkPdf(scan);
          break;
        case "xlsx":
          saved = await exportNetworkXlsx(scan);
          break;
        case "json":
          saved = await exportNetworkJson(scan);
          break;
      }
      if (saved) {
        setMessage({ kind: "ok", text: `Exportación guardada en ${saved}` });
      }
    } catch (reason) {
      setMessage({ kind: "error", text: `No se pudo exportar: ${errorMessage(reason)}` });
    } finally {
      setBusy(null);
    }
  }

  return (
    <div className="rounded-xl border border-slate-800 bg-slate-950/50 p-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className="mr-1 text-[10px] font-bold uppercase tracking-widest text-slate-500">
          Exportar
        </span>
        {EXPORT_OPTIONS.map((option) => (
          <button
            key={option.kind}
            type="button"
            title={option.title}
            disabled={busy !== null}
            onClick={() => void handleExport(option.kind)}
            className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs font-medium text-slate-300 transition hover:border-cyan-500/60 hover:text-cyan-200 disabled:cursor-wait disabled:opacity-50"
          >
            {busy === option.kind ? "Generando..." : option.label}
          </button>
        ))}
      </div>
      <p className="mt-2 text-[11px] leading-5 text-slate-500">
        Se abrirá el diálogo del sistema para elegir la carpeta y el nombre del archivo. El mapa
        exportado incluye los nodos, conexiones y hallazgos de la auditoría.
      </p>
      {message && (
        <p
          role={message.kind === "error" ? "alert" : "status"}
          className={`mt-2 break-words text-xs ${
            message.kind === "error" ? "text-red-300" : "text-emerald-300"
          }`}
        >
          {message.text}
        </p>
      )}
    </div>
  );
}

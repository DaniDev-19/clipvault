import { useEffect, useState } from "react";
import { networkApi } from "../api/network";
import { NetworkScanResult } from "../components/NetworkScanResult";
import { useNetwork } from "../hooks/useNetwork";
import { buildNetworkReport, formatDateTime } from "../lib/networkReport";
import type { PortProfile, ScanRequest } from "../types/network";

function parsePortList(value: string): number[] | null {
  const tokens = value.split(/[\s,;]+/).filter(Boolean);
  if (tokens.length === 0 || tokens.length > 2048) return null;
  const ports: number[] = [];
  for (const token of tokens) {
    if (!/^\d+$/.test(token)) return null;
    const port = Number(token);
    if (port < 1 || port > 65535) return null;
    ports.push(port);
  }
  return ports;
}

const PROFILE_OPTIONS: { value: PortProfile; label: string }[] = [
  { value: "quick", label: "Rápido (8)" },
  { value: "common", label: "Común (43)" },
  { value: "custom", label: "Personalizado" },
];

export function NetworkView() {
  const {
    localInfo,
    infoLoading,
    infoError,
    refreshInfo,
    history,
    historyError,
    scan,
    scanning,
    progress,
    scanError,
    loadingScan,
    startScan,
    cancelScan,
    loadScan,
    deleteScan,
    applyHostAudit,
  } = useNetwork();

  const [profile, setProfile] = useState<PortProfile>("common");
  const [customPortsInput, setCustomPortsInput] = useState("22, 80, 443, 445, 8080");
  const [includeWifi, setIncludeWifi] = useState(true);
  const [includeShares, setIncludeShares] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [historySelection, setHistorySelection] = useState("");
  const [savingSnippet, setSavingSnippet] = useState(false);
  const [snippetMessage, setSnippetMessage] = useState<{
    kind: "ok" | "error";
    text: string;
  } | null>(null);

  useEffect(() => {
    if (!scan) {
      setHistorySelection("");
      return;
    }
    setHistorySelection(scan.id);
  }, [scan]);

  async function handleStart() {
    setFormError(null);
    setSnippetMessage(null);
    let customPorts: number[] = [];
    if (profile === "custom") {
      const parsed = parsePortList(customPortsInput);
      if (!parsed) {
        setFormError(
          "Introduce puertos TCP del 1 al 65535 separados por comas (por ejemplo: 22, 80, 443).",
        );
        return;
      }
      customPorts = parsed;
    }
    const request: ScanRequest = {
      portProfile: profile,
      customPorts,
      includeWifi,
      includeShares,
    };
    await startScan(request);
  }

  function handleHistoryChange(value: string) {
    setHistorySelection(value);
    if (!value) return;
    setSnippetMessage(null);
    void loadScan(value);
  }

  async function handleDeleteScan() {
    if (!scan) return;
    if (!window.confirm("¿Eliminar este escaneo del historial?")) return;
    setSnippetMessage(null);
    await deleteScan(scan.id);
  }

  async function handleSaveSnippet() {
    if (!scan) return;
    setSavingSnippet(true);
    setSnippetMessage(null);
    try {
      await networkApi.createReportSnippet(scan.id, {
        title: `Red local - ${formatDateTime(scan.startedAt)}`,
        content: buildNetworkReport(scan),
        tag: "red",
        pinned: false,
      });
      setSnippetMessage({
        kind: "ok",
        text: "Informe guardado como snippet en ClipVault. Ábrelo desde Snippets con el icono de informe para verlo con sus exportaciones.",
      });
    } catch (reason) {
      setSnippetMessage({
        kind: "error",
        text: `No se pudo guardar el snippet: ${
          reason instanceof Error ? reason.message : String(reason)
        }`,
      });
    } finally {
      setSavingSnippet(false);
    }
  }

  async function handleReauditHost(hostIp: string) {
    if (!scan) return;
    const audit = await networkApi.reauditHost(scan.id, hostIp);
    applyHostAudit(scan.id, hostIp, audit);
  }

  return (
    <div className="mt-6 space-y-6">
      <section className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-start lg:justify-between">
          <div className="max-w-3xl space-y-2">
            <h2 className="text-lg font-bold">Escaneo de red local</h2>
            <p className="text-sm leading-6 text-slate-400">
              Detecta los equipos conectados a tu red, sus puertos y servicios, nombres, recursos
              compartidos visibles y la ruta desde Internet hasta tu equipo. Incluye una auditoría
              defensiva de exposición, hallazgos con recomendaciones, túneles y accesos remotos.
            </p>
            <p className="rounded-xl border border-amber-500/20 bg-amber-500/5 px-3 py-2 text-xs leading-5 text-amber-200/80">
              Uso previsto: tu propia red local. El escaneo es activo y visible para los equipos de
              la red (sondeos TCP estándar); no incluye técnicas de ocultación, ataques, explotación,
              fuerza bruta ni evasión. Solo se analizan direcciones IPv4 privadas.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {history.length > 0 && (
              <div className="relative">
                <select
                  value={historySelection}
                  onChange={(event) => handleHistoryChange(event.target.value)}
                  aria-label="Historial de escaneos"
                  className="max-w-[260px] appearance-none rounded-xl border border-slate-700 bg-slate-900 py-2 pl-3 pr-8 text-xs text-slate-200 outline-none focus:border-cyan-500"
                >
                  <option value="">Historial...</option>
                  {history.map((item) => (
                    <option key={item.id} value={item.id}>
                      {formatDateTime(item.startedAt)} · {item.hostCount} equipos
                      {item.status === "cancelled" ? " (parcial)" : ""}
                    </option>
                  ))}
                </select>
                <span className="pointer-events-none absolute right-3 top-1/2 -translate-y-1/2 text-[10px] text-slate-500">
                  ▼
                </span>
              </div>
            )}
            <button
              onClick={() => void refreshInfo()}
              disabled={infoLoading}
              className="rounded-xl border border-slate-700 px-3 py-2 text-xs font-medium text-slate-300 hover:border-cyan-500 hover:text-cyan-200 disabled:opacity-50"
            >
              {infoLoading ? "Leyendo..." : "Actualizar red"}
            </button>
          </div>
        </div>

        <div className="mt-5 grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
          <InfoTile
            label="Interfaz"
            value={
              localInfo?.primaryInterface
                ? `${localInfo.primaryInterface} · ${localInfo.localIp ?? "-"}`
                : "Sin interfaz IPv4"
            }
            hint={localInfo?.primaryInterface ? "Interfaz principal detectada" : undefined}
          />
          <InfoTile
            label="Subred local"
            value={localInfo?.subnet ?? "-"}
            hint={
              localInfo?.subnet
                ? `${localInfo.scanTargetCount} direcciones a analizar`
                : undefined
            }
          />
          <InfoTile label="Gateway" value={localInfo?.gatewayIp ?? "No detectado"} />
          <InfoTile
            label="Wi-Fi"
            value={localInfo?.ssid ?? (localInfo?.wifiAvailable ? "Sin SSID" : "No disponible")}
            hint={localInfo?.wifiError ?? undefined}
          />
        </div>
        {infoError && (
          <p role="alert" className="mt-3 text-sm text-red-300">
            {infoError}
          </p>
        )}
      </section>

      <section className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5">
        <div className="space-y-4">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-xs font-bold uppercase tracking-widest text-slate-500">
              Puertos TCP
            </span>
            {PROFILE_OPTIONS.map((option) => (
              <button
                key={option.value}
                type="button"
                onClick={() => setProfile(option.value)}
                disabled={scanning}
                className={`rounded-lg border px-3 py-1.5 text-xs font-semibold transition disabled:opacity-50 ${
                  profile === option.value
                    ? "border-cyan-500/60 bg-cyan-500/15 text-cyan-200"
                    : "border-slate-700 text-slate-400 hover:border-slate-500 hover:text-slate-200"
                }`}
              >
                {option.label}
              </button>
            ))}
          </div>

          {profile === "custom" && (
            <input
              value={customPortsInput}
              onChange={(event) => setCustomPortsInput(event.target.value)}
              disabled={scanning}
              placeholder="22, 80, 443, 445, 8080"
              aria-label="Puertos TCP personalizados"
              className="w-full rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 text-sm text-slate-100 outline-none placeholder:text-slate-600 focus:border-cyan-500 focus:ring-2 focus:ring-cyan-500/20 disabled:opacity-50"
            />
          )}

          <div className="flex flex-wrap gap-x-6 gap-y-2 text-sm text-slate-300">
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={includeWifi}
                onChange={(event) => setIncludeWifi(event.target.checked)}
                disabled={scanning}
                className="accent-cyan-500"
              />
              Listar redes Wi-Fi cercanas
            </label>
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={includeShares}
                onChange={(event) => setIncludeShares(event.target.checked)}
                disabled={scanning}
                className="accent-cyan-500"
              />
              Recursos compartidos SMB públicos (solo nombres)
            </label>
          </div>

          {includeShares && (
            <p className="text-xs leading-5 text-slate-500">
              Los recursos se listan con <code className="text-slate-400">smbclient -L -N</code>{" "}
              solo en equipos con SMB visible y únicamente se muestran recursos públicos; no se
              accede a su contenido.
            </p>
          )}

          {formError && (
            <p role="alert" className="text-sm text-red-300">
              {formError}
            </p>
          )}

          <div className="flex flex-wrap items-center gap-3">
            <button
              onClick={() => void handleStart()}
              disabled={scanning || loadingScan}
              className="rounded-xl bg-cyan-500 px-4 py-2.5 text-sm font-bold text-slate-950 hover:bg-cyan-400 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {scanning ? "Escaneando..." : "Escanear red local"}
            </button>
            {scanning && (
              <button
                onClick={() => void cancelScan()}
                className="rounded-xl border border-red-500/40 bg-red-500/10 px-4 py-2.5 text-sm font-semibold text-red-200 hover:bg-red-500/20"
              >
                Cancelar
              </button>
            )}
            {scanning && progress && (
              <div className="min-w-[220px] flex-1">
                <div className="flex items-center justify-between gap-3 text-xs text-slate-400">
                  <span className="truncate">{progress.message}</span>
                  <span className="shrink-0">{progress.percent}%</span>
                </div>
                <div className="mt-1.5 h-2 overflow-hidden rounded-full bg-slate-800">
                  <div
                    className="h-full rounded-full bg-cyan-500 transition-all"
                    style={{ width: `${Math.max(2, Math.min(100, progress.percent))}%` }}
                  />
                </div>
              </div>
            )}
            {!scanning && localInfo?.subnet && (
              <span className="text-xs text-slate-500">
                Alcance: {localInfo.subnet} ({localInfo.scanTargetCount} direcciones)
              </span>
            )}
          </div>
        </div>
      </section>

      {historyError && (
        <p role="alert" className="text-sm text-red-300">
          {historyError}
        </p>
      )}
      {scanError && (
        <div
          role="alert"
          className="rounded-xl border border-red-500/30 bg-red-500/10 p-4 text-sm text-red-300"
        >
          {scanError}
        </div>
      )}
      {loadingScan && <p className="text-center text-sm text-slate-400">Cargando escaneo...</p>}

      {scan && (
        <section className="space-y-4">
          {snippetMessage && (
            <p
              role={snippetMessage.kind === "error" ? "alert" : "status"}
              className={`rounded-xl border px-4 py-3 text-xs ${
                snippetMessage.kind === "error"
                  ? "border-red-500/30 bg-red-500/10 text-red-300"
                  : "border-cyan-500/30 bg-cyan-500/10 text-cyan-200"
              }`}
            >
              {snippetMessage.text}
            </p>
          )}
          <NetworkScanResult
            scan={scan}
            headerActions={
              <>
                <button
                  type="button"
                  onClick={() => void handleSaveSnippet()}
                  disabled={savingSnippet}
                  className="rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-3 py-1.5 text-xs font-medium text-cyan-200 hover:bg-cyan-500/20 disabled:opacity-50"
                >
                  {savingSnippet ? "Guardando..." : "Guardar como snippet"}
                </button>
                <button
                  type="button"
                  onClick={() => void handleDeleteScan()}
                  className="rounded-lg border border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-400 hover:border-red-500/40 hover:bg-red-500/10 hover:text-red-300"
                >
                  Eliminar
                </button>
              </>
            }
            onReauditHost={handleReauditHost}
          />
        </section>
      )}

      {!scan && !scanning && !loadingScan && (
        <section className="rounded-2xl border border-dashed border-slate-800 p-10 text-center text-sm text-slate-500">
          Aún no hay resultados. Lanza un escaneo o carga uno del historial.
        </section>
      )}
    </div>
  );
}

function InfoTile({ label, value, hint }: { label: string; value: string; hint?: string }) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-3">
      <p className="text-[10px] font-bold uppercase tracking-widest text-slate-500">{label}</p>
      <p className="mt-1 truncate text-sm font-semibold text-slate-200" title={value}>
        {value}
      </p>
      {hint && (
        <p className="mt-0.5 truncate text-[11px] text-slate-500" title={hint}>
          {hint}
        </p>
      )}
    </div>
  );
}

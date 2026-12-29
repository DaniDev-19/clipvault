import { useEffect, useMemo, useState } from "react";
import type { ReactNode } from "react";
import type { NetworkScan } from "../types/network";
import { NetworkExportBar } from "./NetworkExportBar";
import { NetworkHostDetail } from "./NetworkHostDetail";
import { NetworkTopology } from "./NetworkTopology";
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
  severityBadgeClass,
  severityLabel,
  severityRank,
  totalOpenPorts,
} from "../lib/networkReport";

type ResultTab = "topology" | "devices" | "findings" | "wifi";

type Props = {
  scan: NetworkScan;
  title?: string;
  headerActions?: ReactNode;
  onReauditHost?: (hostIp: string) => Promise<void>;
};

export function NetworkScanResult({
  scan,
  title = "Resultado del escaneo",
  headerActions,
  onReauditHost,
}: Props) {
  const [resultTab, setResultTab] = useState<ResultTab>("topology");
  const [selectedHostIp, setSelectedHostIp] = useState<string | null>(null);
  const [reauditingHostIp, setReauditingHostIp] = useState<string | null>(null);
  const [reauditError, setReauditError] = useState<{ hostIp: string; message: string } | null>(
    null,
  );

  useEffect(() => {
    setResultTab("topology");
    setReauditError(null);
  }, [scan.id]);

  useEffect(() => {
    setSelectedHostIp((current) => {
      if (current && scan.hosts.some((host) => host.ip === current)) return current;
      return scan.hosts.find((host) => host.isLocal)?.ip ?? scan.hosts[0]?.ip ?? null;
    });
  }, [scan.hosts]);

  const selectedHost = useMemo(
    () => scan.hosts.find((host) => host.ip === selectedHostIp) ?? null,
    [scan.hosts, selectedHostIp],
  );

  const findings = useMemo(() => collectFindings(scan), [scan]);
  const severityCounts = useMemo(
    () => countFindingsBySeverity(findings.map((entry) => entry.finding)),
    [findings],
  );
  const tunnelCount = useMemo(() => collectTunnels(scan).length, [scan]);

  const protocolSummary = useMemo(() => {
    const counts = new Map<string, number>();
    for (const host of scan.hosts) {
      for (const service of host.services) {
        const key = service.service.toUpperCase();
        counts.set(key, (counts.get(key) ?? 0) + 1);
      }
    }
    return [...counts.entries()]
      .sort((left, right) => right[1] - left[1] || left[0].localeCompare(right[0]))
      .slice(0, 12);
  }, [scan.hosts]);

  async function handleReaudit(hostIp: string) {
    if (!onReauditHost) return;
    setReauditingHostIp(hostIp);
    setReauditError(null);
    try {
      await onReauditHost(hostIp);
    } catch (reason) {
      setReauditError({
        hostIp,
        message: reason instanceof Error ? reason.message : String(reason),
      });
    } finally {
      setReauditingHostIp(null);
    }
  }

  const tabs: { id: ResultTab; label: string }[] = [
    { id: "topology", label: `Mapa (${scan.topology.nodes.length})` },
    { id: "devices", label: `Dispositivos (${scan.hosts.length})` },
    { id: "findings", label: `Hallazgos (${findings.length})` },
    { id: "wifi", label: `Wi-Fi (${scan.wifiNetworks.length})` },
  ];

  const hostDetail = selectedHost ? (
    <NetworkHostDetail
      host={selectedHost}
      onReaudit={onReauditHost ? () => handleReaudit(selectedHost.ip) : undefined}
      reauditing={reauditingHostIp === selectedHost.ip}
      reauditError={reauditError?.hostIp === selectedHost.ip ? reauditError.message : null}
    />
  ) : null;

  return (
    <div className="space-y-4">
      <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5">
        <div className="flex flex-col gap-4 xl:flex-row xl:items-start xl:justify-between">
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-lg font-bold">{title}</h2>
              <span
                className={`rounded-full px-2 py-0.5 text-[11px] font-semibold ${
                  scan.status === "cancelled"
                    ? "bg-amber-500/15 text-amber-200"
                    : "bg-emerald-500/15 text-emerald-200"
                }`}
              >
                {scan.status === "cancelled" ? "Cancelado (parcial)" : "Completado"}
              </span>
            </div>
            <p className="mt-1 text-xs text-slate-500">
              {formatDateTime(scan.startedAt)} · {scan.interfaceName ?? "interfaz"} ·{" "}
              {scan.subnet ?? "sin subred"}
              {scan.ssid ? ` · Wi-Fi ${scan.ssid}` : ""}
            </p>
          </div>
          {headerActions && <div className="flex flex-wrap gap-2">{headerActions}</div>}
        </div>

        <div className="mt-4 grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
          <StatCard label="Equipos" value={String(scan.hosts.length)} />
          <StatCard label="Puertos abiertos" value={String(totalOpenPorts(scan))} />
          <StatCard
            label="Hallazgos"
            value={String(findings.length)}
            hint={
              findings.length > 0
                ? `Críticos ${severityCounts.critical} · Altos ${severityCounts.high} · Medios ${severityCounts.medium}`
                : "Sin hallazgos"
            }
          />
          <StatCard
            label="Túneles / acceso remoto"
            value={String(tunnelCount)}
            hint="Locales observados e inferidos por puerto"
          />
        </div>

        <div className="mt-4 rounded-xl border border-slate-800 bg-slate-950/50 p-3">
          <p className="text-[10px] font-bold uppercase tracking-widest text-slate-500">
            Camino de la conexión
          </p>
          <div className="mt-2 flex flex-wrap items-center gap-2 text-sm">
            <span className="rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-1 font-medium text-cyan-200">
              Internet
            </span>
            <span className="text-slate-600">→</span>
            <span className="rounded-lg border border-violet-500/30 bg-violet-500/10 px-2.5 py-1 font-medium text-violet-200">
              {scan.gatewayIp ? `Router / Gateway · ${scan.gatewayIp}` : "Router no detectado"}
            </span>
            <span className="text-slate-600">→</span>
            <span className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 font-medium text-emerald-200">
              Este equipo · {scan.localIp ?? "-"}
            </span>
          </div>
        </div>

        {protocolSummary.length > 0 && (
          <div className="mt-4 flex flex-wrap items-center gap-2">
            <span className="text-[10px] font-bold uppercase tracking-widest text-slate-500">
              Protocolos detectados
            </span>
            {protocolSummary.map(([name, count]) => (
              <span
                key={name}
                className="rounded-full bg-amber-500/10 px-2.5 py-1 text-xs text-amber-200"
              >
                {name} · {count}
              </span>
            ))}
          </div>
        )}

        {scan.warnings.length > 0 && (
          <ul className="mt-4 space-y-1 rounded-xl border border-amber-500/20 bg-amber-500/5 p-3 text-xs text-amber-200/90">
            {scan.warnings.map((warning, index) => (
              <li key={index}>• {warning}</li>
            ))}
          </ul>
        )}
      </div>

      <NetworkExportBar scan={scan} />

      <div className="flex flex-wrap gap-2">
        {tabs.map((tab) => (
          <button
            key={tab.id}
            type="button"
            onClick={() => setResultTab(tab.id)}
            className={`rounded-lg border px-3 py-1.5 text-xs font-semibold transition ${
              resultTab === tab.id
                ? "border-cyan-500/60 bg-cyan-500/15 text-cyan-200"
                : "border-slate-800 bg-slate-900/60 text-slate-400 hover:border-slate-600 hover:text-slate-200"
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {resultTab === "topology" && (
        <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_360px]">
          <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-4">
            {scan.hosts.length === 0 ? (
              <p className="py-16 text-center text-sm text-slate-500">
                No se encontraron equipos en la subred.
              </p>
            ) : (
              <NetworkTopology
                scan={scan}
                selectedHostIp={selectedHostIp}
                onSelectHost={setSelectedHostIp}
              />
            )}
          </div>
          <div>
            {hostDetail ?? (
              <p className="rounded-2xl border border-dashed border-slate-800 p-6 text-center text-xs text-slate-500">
                Selecciona un nodo del mapa para ver sus detalles, hallazgos y accesos.
              </p>
            )}
          </div>
        </div>
      )}

      {resultTab === "devices" && (
        <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_380px]">
          <div className="overflow-hidden rounded-2xl border border-slate-800 bg-slate-900/60">
            {scan.hosts.length === 0 ? (
              <p className="p-8 text-center text-sm text-slate-500">No se encontraron equipos.</p>
            ) : (
              <ul className="divide-y divide-slate-800">
                {scan.hosts.map((host) => {
                  const hostFindings = host.audit?.findings ?? [];
                  const hostTunnels = host.audit?.tunnels ?? [];
                  const worst = [...hostFindings].sort(
                    (left, right) => severityRank(left.severity) - severityRank(right.severity),
                  )[0];
                  return (
                    <li key={host.ip}>
                      <button
                        type="button"
                        onClick={() => setSelectedHostIp(host.ip)}
                        className={`flex w-full flex-wrap items-center justify-between gap-3 px-4 py-3 text-left transition hover:bg-slate-800/50 ${
                          selectedHostIp === host.ip ? "bg-cyan-500/10" : ""
                        }`}
                      >
                        <div className="min-w-0">
                          <p className="truncate text-sm font-semibold text-slate-100">
                            {hostDisplayName(host)}{" "}
                            <span className="ml-1 font-mono text-xs font-normal text-slate-500">
                              {host.ip}
                            </span>
                          </p>
                          <p className="mt-0.5 truncate text-xs text-slate-500">
                            {host.mac ?? "MAC no disponible"}
                            {host.vendor ? ` · ${host.vendor}` : ""}
                            {host.latencyMs != null ? ` · ${formatLatency(host.latencyMs)}` : ""}
                          </p>
                        </div>
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="rounded-full bg-slate-800 px-2 py-0.5 text-[11px] text-slate-300">
                            {deviceTypeLabel(host)}
                          </span>
                          {hostFindings.length > 0 && (
                            <span
                              className={`rounded-full border px-2 py-0.5 text-[11px] font-semibold ${severityBadgeClass(
                                worst?.severity ?? "info",
                              )}`}
                              title={`Severidad máxima: ${severityLabel(worst?.severity ?? "info")}`}
                            >
                              {hostFindings.length} hallazgo{hostFindings.length === 1 ? "" : "s"}
                            </span>
                          )}
                          {hostTunnels.length > 0 && (
                            <span className="rounded-full bg-violet-500/10 px-2 py-0.5 text-[11px] text-violet-200">
                              {hostTunnels.length} túnel{hostTunnels.length === 1 ? "" : "es"}
                            </span>
                          )}
                          {host.services.length > 0 && (
                            <span className="rounded-full bg-amber-500/10 px-2 py-0.5 text-[11px] text-amber-200">
                              {host.services.length} puerto{host.services.length === 1 ? "" : "s"}
                            </span>
                          )}
                        </div>
                      </button>
                    </li>
                  );
                })}
              </ul>
            )}
          </div>
          <div>
            {hostDetail ?? (
              <p className="rounded-2xl border border-dashed border-slate-800 p-6 text-center text-xs text-slate-500">
                Selecciona un equipo de la lista.
              </p>
            )}
          </div>
        </div>
      )}

      {resultTab === "findings" && (
        <div className="space-y-3">
          <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-4">
            <div className="flex flex-wrap items-center gap-2">
              {(["critical", "high", "medium", "low", "info"] as const).map((severity) => (
                <span
                  key={severity}
                  className={`rounded-full border px-2.5 py-1 text-xs font-semibold ${severityBadgeClass(
                    severity,
                  )}`}
                >
                  {severityLabel(severity)}: {severityCounts[severity]}
                </span>
              ))}
            </div>
            <p className="mt-3 rounded-xl border border-amber-500/20 bg-amber-500/5 px-3 py-2 text-xs leading-5 text-amber-200/80">
              Auditoría defensiva con comprobaciones estándar y visibles: exposición de puertos y
              servicios, cabeceras HTTP, recursos SMB anónimos, Wi-Fi conectada y túneles locales. No
              se ejecutan ataques, explotación, fuerza bruta ni técnicas de evasión. Los accesos
              remotos asociados a puertos son inferidos.
            </p>
          </div>
          {findings.length === 0 ? (
            <p className="rounded-2xl border border-dashed border-slate-800 p-8 text-center text-sm text-slate-500">
              No se encontraron hallazgos de seguridad en este escaneo.
            </p>
          ) : (
            <ul className="space-y-3">
              {findings.map(({ host, finding }, index) => (
                <li
                  key={`${host?.ip ?? "scan"}-${finding.code}-${index}`}
                  className="rounded-2xl border border-slate-800 bg-slate-900/60 p-4"
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={`rounded-full border px-2 py-0.5 text-[11px] font-bold ${severityBadgeClass(
                        finding.severity,
                      )}`}
                    >
                      {severityLabel(finding.severity)}
                    </span>
                    <h3 className="min-w-0 flex-1 text-sm font-semibold text-slate-100">
                      {finding.title}
                    </h3>
                    {host ? (
                      <button
                        type="button"
                        onClick={() => {
                          setSelectedHostIp(host.ip);
                          setResultTab("devices");
                        }}
                        className="rounded-full border border-slate-700 px-2.5 py-0.5 text-[11px] text-slate-300 hover:border-cyan-500 hover:text-cyan-200"
                        title="Ver detalle del equipo"
                      >
                        {hostDisplayName(host)} · {host.ip}
                      </button>
                    ) : (
                      <span className="rounded-full bg-slate-800 px-2.5 py-0.5 text-[11px] text-slate-300">
                        Red / escaneo
                      </span>
                    )}
                  </div>
                  <p className="mt-2 text-xs leading-5 text-slate-400">{finding.description}</p>
                  {finding.evidence && (
                    <p className="mt-2 break-words rounded-lg bg-slate-950/70 px-3 py-2 font-mono text-[11px] text-slate-400">
                      Evidencia: {finding.evidence}
                    </p>
                  )}
                  <p className="mt-2 rounded-lg border border-cyan-500/15 bg-cyan-500/5 px-3 py-2 text-xs leading-5 text-cyan-100/90">
                    <span className="font-semibold text-cyan-200">Recomendación: </span>
                    {finding.recommendation}
                  </p>
                  <p className="mt-2 text-[10px] uppercase tracking-widest text-slate-600">
                    {finding.category}
                  </p>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}

      {resultTab === "wifi" && (
        <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-4">
          {scan.wifiNetworks.length === 0 ? (
            <p className="py-8 text-center text-sm text-slate-500">
              {scan.request.includeWifi
                ? "No se obtuvieron redes Wi-Fi. Revisa los avisos del escaneo."
                : "El listado Wi-Fi no estaba activado en este escaneo."}
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[640px] text-left text-sm">
                <thead className="text-[10px] uppercase tracking-widest text-slate-500">
                  <tr>
                    <th className="pb-2 pr-3">SSID</th>
                    <th className="pb-2 pr-3">Señal</th>
                    <th className="pb-2 pr-3">Frecuencia</th>
                    <th className="pb-2 pr-3">Seguridad</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800">
                  {scan.wifiNetworks.map((network, index) => (
                    <tr
                      key={`${network.ssid}-${network.bssid ?? index}`}
                      className={network.inUse ? "text-cyan-100" : "text-slate-300"}
                    >
                      <td className="py-2 pr-3 font-medium">
                        {network.ssid || "(SSID oculto)"}
                        {network.inUse && (
                          <span className="ml-2 rounded-full bg-cyan-500/15 px-2 py-0.5 text-[10px] text-cyan-200">
                            Conectada
                          </span>
                        )}
                      </td>
                      <td className="py-2 pr-3">{formatSignal(network.signal)}</td>
                      <td className="py-2 pr-3">{formatFrequency(network.frequency)}</td>
                      <td className="py-2 pr-3">{securityLabel(network.security)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function StatCard({ label, value, hint }: { label: string; value: string; hint?: string }) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-3">
      <p className="text-[10px] font-bold uppercase tracking-widest text-slate-500">{label}</p>
      <p className="mt-1 truncate font-mono text-lg font-bold text-slate-100" title={value}>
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

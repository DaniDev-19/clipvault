import { useState } from "react";
import { openUrl } from "@tauri-apps/plugin-opener";
import type { NetworkHost } from "../types/network";
import {
  deviceTypeLabel,
  discoveryLabel,
  formatDateTime,
  formatLatency,
  hostDisplayName,
  severityBadgeClass,
  severityLabel,
  tunnelKindLabel,
  tunnelScopeLabel,
} from "../lib/networkReport";

type Props = {
  host: NetworkHost;
  onReaudit?: () => Promise<void> | void;
  reauditing?: boolean;
  reauditError?: string | null;
};

function errorMessage(reason: unknown): string {
  return reason instanceof Error ? reason.message : String(reason);
}

async function copyToClipboard(value: string): Promise<void> {
  if (navigator.clipboard?.writeText) {
    await navigator.clipboard.writeText(value);
    return;
  }
  const textarea = document.createElement("textarea");
  textarea.value = value;
  textarea.style.position = "fixed";
  textarea.style.opacity = "0";
  document.body.appendChild(textarea);
  textarea.select();
  const copied = document.execCommand("copy");
  textarea.remove();
  if (!copied) throw new Error("El portapapeles no está disponible.");
}

export function NetworkHostDetail({ host, onReaudit, reauditing = false, reauditError }: Props) {
  const [actionMessage, setActionMessage] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const displayName = hostDisplayName(host);
  const audit = host.audit;
  const findings = audit?.findings ?? [];
  const tunnels = audit?.tunnels ?? [];
  const adminUrls = audit?.adminUrls ?? [];
  const hasAdminUrls = adminUrls.length > 0;
  const showGatewayFallback = host.isGateway && !hasAdminUrls;

  async function handleCopyIp() {
    setActionError(null);
    setActionMessage(null);
    try {
      await copyToClipboard(host.ip);
      setActionMessage(`IP ${host.ip} copiada al portapapeles.`);
    } catch (reason) {
      setActionError(`No se pudo copiar la IP: ${errorMessage(reason)}`);
    }
  }

  async function handleOpenUrl(url: string) {
    setActionError(null);
    setActionMessage(null);
    try {
      await openUrl(url);
    } catch (reason) {
      setActionError(`No se pudo abrir ${url}: ${errorMessage(reason)}`);
    }
  }

  return (
    <aside className="rounded-2xl border border-slate-800 bg-slate-900/70 p-4">
      <header className="border-b border-slate-800 pb-3">
        <div className="flex flex-wrap items-center gap-2">
          <h3
            className="min-w-0 flex-1 truncate text-base font-bold text-slate-100"
            title={displayName}
          >
            {displayName}
          </h3>
          <span className="rounded-full bg-slate-800 px-2 py-0.5 text-[11px] text-slate-300">
            {deviceTypeLabel(host)}
          </span>
        </div>
        <p className="mt-1 font-mono text-xs text-slate-500">{host.ip}</p>
        <div className="mt-2 flex flex-wrap gap-1.5 text-[11px]">
          {host.isGateway && (
            <span className="rounded-full bg-violet-500/15 px-2 py-0.5 text-violet-200">
              Gateway
            </span>
          )}
          {host.isLocal && (
            <span className="rounded-full bg-emerald-500/15 px-2 py-0.5 text-emerald-200">
              Este equipo
            </span>
          )}
          <span className="rounded-full bg-slate-800 px-2 py-0.5 text-slate-400">
            {discoveryLabel(host.discovery)}
          </span>
        </div>
      </header>

      <section className="mt-3">
        <h4 className="text-[10px] font-bold uppercase tracking-widest text-slate-500">
          Acciones seguras
        </h4>
        <div className="mt-2 flex flex-wrap gap-1.5">
          <button
            type="button"
            onClick={() => void handleCopyIp()}
            className="rounded-lg border border-slate-700 px-2.5 py-1.5 text-xs font-medium text-slate-300 hover:border-cyan-500/60 hover:text-cyan-200"
          >
            Copiar IP
          </button>
          {onReaudit && (
            <button
              type="button"
              onClick={() => void onReaudit()}
              disabled={reauditing}
              className="rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-1.5 text-xs font-medium text-cyan-200 hover:bg-cyan-500/20 disabled:cursor-wait disabled:opacity-60"
            >
              {reauditing ? "Re-auditando..." : "Re-auditar"}
            </button>
          )}
          {adminUrls.map((url) => (
            <button
              key={url}
              type="button"
              onClick={() => void handleOpenUrl(url)}
              title={`Abrir ${url} en el navegador`}
              className="max-w-full truncate rounded-lg border border-violet-500/30 bg-violet-500/10 px-2.5 py-1.5 font-mono text-xs text-violet-200 hover:bg-violet-500/20"
            >
              Abrir {url}
            </button>
          ))}
          {showGatewayFallback && (
            <>
              <button
                type="button"
                onClick={() => void handleOpenUrl(`http://${host.ip}`)}
                title={`Probar http://${host.ip} en el navegador`}
                className="rounded-lg border border-violet-500/30 bg-violet-500/10 px-2.5 py-1.5 font-mono text-xs text-violet-200 hover:bg-violet-500/20"
              >
                Probar http://{host.ip}
              </button>
              <button
                type="button"
                onClick={() => void handleOpenUrl(`https://${host.ip}`)}
                title={`Probar https://${host.ip} en el navegador`}
                className="rounded-lg border border-violet-500/30 bg-violet-500/10 px-2.5 py-1.5 font-mono text-xs text-violet-200 hover:bg-violet-500/20"
              >
                Probar https://{host.ip}
              </button>
            </>
          )}
        </div>
        {adminUrls.length > 0 && (
          <p className="mt-2 text-[11px] leading-5 text-slate-500">
            La apertura se realiza en tu navegador. Verifica que el panel de administración sea de
            confianza antes de introducir credenciales.
          </p>
        )}
        {showGatewayFallback && (
          <p className="mt-2 text-[11px] leading-5 text-slate-500">
            No se observó un panel web en los puertos escaneados del router; puedes probar las
            direcciones habituales http y https.
          </p>
        )}
        {actionMessage && (
          <p role="status" className="mt-2 break-words text-xs text-emerald-300">
            {actionMessage}
          </p>
        )}
        {actionError && (
          <p role="alert" className="mt-2 break-words text-xs text-red-300">
            {actionError}
          </p>
        )}
        {reauditError && (
          <p role="alert" className="mt-2 break-words text-xs text-red-300">
            {reauditError}
          </p>
        )}
        <p className="mt-2 text-[11px] leading-5 text-slate-500">
          Auditoría defensiva con comprobaciones estándar y visibles; sin explotación, fuerza bruta
          ni técnicas de evasión.
        </p>
      </section>

      <dl className="mt-4 grid grid-cols-2 gap-x-3 gap-y-2 border-t border-slate-800 pt-3 text-xs">
        <div>
          <dt className="text-slate-500">MAC</dt>
          <dd className="mt-0.5 break-all font-mono text-slate-300">{host.mac ?? "-"}</dd>
        </div>
        <div>
          <dt className="text-slate-500">Fabricante</dt>
          <dd className="mt-0.5 text-slate-300">{host.vendor ?? "No identificado"}</dd>
        </div>
        <div>
          <dt className="text-slate-500">Latencia</dt>
          <dd className="mt-0.5 text-slate-300">{formatLatency(host.latencyMs)}</dd>
        </div>
        <div>
          <dt className="text-slate-500">Puertos abiertos</dt>
          <dd className="mt-0.5 text-slate-300">{host.services.length}</dd>
        </div>
        <div className="col-span-2">
          <dt className="text-slate-500">Última auditoría</dt>
          <dd className="mt-0.5 text-slate-300">
            {audit?.checkedAt ? formatDateTime(audit.checkedAt) : "Sin auditoría registrada"}
          </dd>
        </div>
      </dl>

      <section className="mt-4 border-t border-slate-800 pt-3">
        <h4 className="text-[10px] font-bold uppercase tracking-widest text-slate-500">
          Hallazgos y recomendaciones ({findings.length})
        </h4>
        {findings.length === 0 ? (
          <p className="mt-2 text-xs text-slate-500">
            Sin hallazgos de seguridad en la auditoría de este equipo.
          </p>
        ) : (
          <ul className="mt-2 space-y-2">
            {findings.map((finding) => (
              <li
                key={finding.code}
                className="rounded-lg border border-slate-800 bg-slate-950/60 p-3"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <span
                    className={`rounded-full border px-2 py-0.5 text-[10px] font-bold ${severityBadgeClass(
                      finding.severity,
                    )}`}
                  >
                    {severityLabel(finding.severity)}
                  </span>
                  <span className="min-w-0 flex-1 text-xs font-semibold text-slate-200">
                    {finding.title}
                  </span>
                </div>
                <p className="mt-1.5 text-xs leading-5 text-slate-400">{finding.description}</p>
                {finding.evidence && (
                  <p className="mt-1.5 break-words rounded-md bg-slate-900 px-2 py-1 font-mono text-[11px] text-slate-400">
                    {finding.evidence}
                  </p>
                )}
                <p className="mt-1.5 text-xs leading-5 text-cyan-200/90">
                  <span className="font-semibold text-cyan-300">Recomendación: </span>
                  {finding.recommendation}
                </p>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="mt-4 border-t border-slate-800 pt-3">
        <h4 className="text-[10px] font-bold uppercase tracking-widest text-slate-500">
          Túneles y accesos remotos ({tunnels.length})
        </h4>
        {tunnels.length === 0 ? (
          <p className="mt-2 text-xs text-slate-500">
            Sin túneles ni accesos remotos detectados para este equipo.
          </p>
        ) : (
          <ul className="mt-2 space-y-2">
            {tunnels.map((tunnel, index) => (
              <li
                key={`${tunnel.name}-${tunnel.scope}-${tunnel.port ?? tunnel.interface ?? index}`}
                className="rounded-lg border border-slate-800 bg-slate-950/60 p-3"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-xs font-semibold text-slate-200">{tunnel.name}</span>
                  <span
                    className={`rounded-full border px-2 py-0.5 text-[10px] font-bold ${severityBadgeClass(
                      tunnel.risk,
                    )}`}
                  >
                    Riesgo {severityLabel(tunnel.risk).toLowerCase()}
                  </span>
                  <span className="rounded-full bg-slate-800 px-2 py-0.5 text-[10px] text-slate-300">
                    {tunnelKindLabel(tunnel.kind)}
                  </span>
                </div>
                <p className="mt-1.5 text-xs leading-5 text-slate-400">{tunnel.detail}</p>
                <div className="mt-1.5 flex flex-wrap gap-1.5 text-[10px] text-slate-500">
                  <span>{tunnelScopeLabel(tunnel.scope)}</span>
                  {tunnel.port != null && <span>· Puerto {tunnel.port}</span>}
                  {tunnel.interface && <span>· Interfaz {tunnel.interface}</span>}
                </div>
              </li>
            ))}
          </ul>
        )}
        <p className="mt-2 text-[11px] leading-5 text-slate-500">
          Los indicadores asociados a puertos son inferidos a partir de servicios observados; los
          locales provienen de interfaces y procesos de este equipo.
        </p>
      </section>

      <section className="mt-4 border-t border-slate-800 pt-3">
        <h4 className="text-[10px] font-bold uppercase tracking-widest text-slate-500">
          Servicios y protocolos
        </h4>
        {host.services.length === 0 ? (
          <p className="mt-2 text-xs text-slate-500">
            Sin puertos abiertos en el perfil escaneado.
          </p>
        ) : (
          <ul className="mt-2 space-y-2">
            {host.services.map((service) => (
              <li
                key={`${service.protocol}-${service.port}`}
                className="rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2"
              >
                <div className="flex items-center justify-between gap-2 text-xs">
                  <span className="font-mono font-semibold text-amber-200">
                    {service.port}/{service.protocol}
                  </span>
                  <span className="text-slate-400">{service.service}</span>
                </div>
                {service.banner && (
                  <p className="mt-1 break-words font-mono text-[11px] text-slate-500">
                    {service.banner}
                  </p>
                )}
              </li>
            ))}
          </ul>
        )}
      </section>

      {host.shares.length > 0 && (
        <section className="mt-4 border-t border-slate-800 pt-3">
          <h4 className="text-[10px] font-bold uppercase tracking-widest text-slate-500">
            Recursos compartidos visibles
          </h4>
          <ul className="mt-2 space-y-1.5">
            {host.shares.map((share) => (
              <li
                key={share.name}
                className="rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2 text-xs text-slate-300"
              >
                <span className="font-semibold">{share.name}</span>
                {share.comment && <span className="text-slate-500"> · {share.comment}</span>}
              </li>
            ))}
          </ul>
        </section>
      )}
    </aside>
  );
}

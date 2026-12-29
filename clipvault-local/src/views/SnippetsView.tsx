import { useCallback, useEffect, useMemo, useState } from "react";
import { networkApi } from "../api/network";
import { Modal } from "../components/Modal";
import { NetworkScanResult } from "../components/NetworkScanResult";
import { SnippetCard } from "../components/SnippetCard";
import { SnippetEditor } from "../components/SnippetEditor";
import { useSnippets } from "../hooks/useSnippets";
import type { NetworkScan } from "../types/network";
import type { Snippet, SnippetInput } from "../types/snippet";

function errorMessage(reason: unknown): string {
  return reason instanceof Error ? reason.message : String(reason);
}

export function SnippetsView() {
  const { snippets, loading, error, refresh, create, update, duplicate, togglePinned, remove } =
    useSnippets();
  const [query, setQuery] = useState("");
  const [editorOpen, setEditorOpen] = useState(false);
  const [selected, setSelected] = useState<Snippet | null>(null);
  const [reportIds, setReportIds] = useState<Set<string>>(() => new Set());
  const [reportSnippet, setReportSnippet] = useState<Snippet | null>(null);
  const [reportScan, setReportScan] = useState<NetworkScan | null>(null);
  const [reportLoading, setReportLoading] = useState(false);
  const [reportError, setReportError] = useState<string | null>(null);

  const refreshReportIds = useCallback(async () => {
    try {
      setReportIds(new Set(await networkApi.listReportSnippetIds()));
    } catch {
      // El listado de informes es opcional para mostrar los snippets; no bloquea la vista.
    }
  }, []);

  useEffect(() => {
    void refreshReportIds();
  }, [refreshReportIds]);

  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase();
    if (!needle) return snippets;
    return snippets.filter((snippet) =>
      [snippet.title, snippet.content, snippet.tag ?? ""]
        .join("\n")
        .toLowerCase()
        .includes(needle),
    );
  }, [query, snippets]);

  function openCreate() {
    setSelected(null);
    setEditorOpen(true);
  }

  function openEdit(snippet: Snippet) {
    setSelected(snippet);
    setEditorOpen(true);
  }

  async function save(input: SnippetInput) {
    if (selected) await update(selected.id, input);
    else await create(input);
    setEditorOpen(false);
  }

  async function handleDuplicate(id: string) {
    await duplicate(id);
    await refreshReportIds();
  }

  async function deleteSnippet(id: string) {
    if (!window.confirm("¿Eliminar este snippet? Esta acción no se puede deshacer.")) return;
    await remove(id);
    if (reportSnippet?.id === id) closeReport();
    await refreshReportIds();
  }

  async function openReport(snippet: Snippet) {
    setReportSnippet(snippet);
    setReportScan(null);
    setReportError(null);
    setReportLoading(true);
    try {
      setReportScan(await networkApi.getReportSnippet(snippet.id));
    } catch (reason) {
      setReportError(errorMessage(reason));
    } finally {
      setReportLoading(false);
    }
  }

  function closeReport() {
    setReportSnippet(null);
    setReportScan(null);
    setReportError(null);
    setReportLoading(false);
  }

  return (
    <div className="mt-5">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center">
        <input
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          placeholder="Buscar por título, contenido o etiqueta..."
          aria-label="Buscar snippets"
          className="w-full rounded-xl border border-slate-800 bg-slate-900 px-4 py-3 text-slate-100 outline-none transition placeholder:text-slate-500 focus:border-cyan-500 focus:ring-2 focus:ring-cyan-500/20"
        />
        <button
          onClick={openCreate}
          className="shrink-0 rounded-xl bg-cyan-500 px-4 py-3 text-sm font-bold text-slate-950 hover:bg-cyan-400"
        >
          + Nuevo snippet
        </button>
      </div>

      {loading ? (
        <p className="py-16 text-center text-slate-400">Cargando snippets...</p>
      ) : error ? (
        <div className="mt-6 rounded-xl border border-red-500/30 bg-red-500/10 p-4 text-red-300">
          {error}
          <button onClick={() => void refresh()} className="ml-3 underline">
            Reintentar
          </button>
        </div>
      ) : filtered.length === 0 ? (
        <div className="py-20 text-center">
          <p className="text-slate-400">
            {snippets.length ? "No hay coincidencias." : "Aún no tienes snippets."}
          </p>
          {!snippets.length && (
            <button
              onClick={openCreate}
              className="mt-4 rounded-lg border border-slate-700 px-4 py-2 text-sm hover:border-cyan-500"
            >
              Crear el primero
            </button>
          )}
        </div>
      ) : (
        <section className="mt-5 grid gap-4 md:grid-cols-2">
          {filtered.map((snippet) => (
            <SnippetCard
              key={snippet.id}
              snippet={snippet}
              hasReport={reportIds.has(snippet.id)}
              onOpenReport={(target) => void openReport(target)}
              onEdit={openEdit}
              onDuplicate={handleDuplicate}
              onTogglePinned={togglePinned}
              onDelete={deleteSnippet}
            />
          ))}
        </section>
      )}

      <Modal open={editorOpen} onClose={() => setEditorOpen(false)}>
        <SnippetEditor snippet={selected} onSave={save} onCancel={() => setEditorOpen(false)} />
      </Modal>

      <Modal open={reportSnippet !== null} onClose={closeReport} wide>
        <div className="space-y-4">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="min-w-0">
              <p className="text-[10px] font-bold uppercase tracking-widest text-violet-300">
                Informe de red guardado
              </p>
              <h2 className="mt-0.5 truncate text-lg font-bold text-slate-100">
                {reportSnippet?.title ?? "Informe"}
              </h2>
              <p className="mt-1 text-xs text-slate-500">
                Instantánea del escaneo guardada en este snippet. Puedes revisar el mapa, los
                hallazgos y exportar el resultado desde aquí.
              </p>
            </div>
            <button
              type="button"
              onClick={closeReport}
              className="shrink-0 rounded-lg border border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-300 hover:border-slate-500 hover:text-slate-100"
            >
              Cerrar
            </button>
          </div>

          {reportLoading && (
            <p className="py-10 text-center text-sm text-slate-400">Cargando informe de red...</p>
          )}
          {reportError && (
            <div
              role="alert"
              className="rounded-xl border border-red-500/30 bg-red-500/10 p-4 text-sm text-red-300"
            >
              {reportError}
            </div>
          )}
          {reportScan && <NetworkScanResult scan={reportScan} title="Resumen del escaneo" />}
          {!reportLoading && !reportError && !reportScan && (
            <p className="py-10 text-center text-sm text-slate-500">No hay datos para mostrar.</p>
          )}
        </div>
      </Modal>
    </div>
  );
}

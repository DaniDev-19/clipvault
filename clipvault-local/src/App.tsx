import { useState } from "react";
import { UpdateControl } from "./components/UpdateControl";
import { NetworkView } from "./views/NetworkView";
import { SnippetsView } from "./views/SnippetsView";
import "./App.css";

type View = "snippets" | "network";

function App() {
  const [view, setView] = useState<View>("snippets");

  return (
    <main className="min-h-screen bg-slate-950 text-slate-100">
      <div className="mx-auto max-w-7xl px-4 py-6 sm:px-6">
        <header className="flex flex-col gap-4 border-b border-slate-800 pb-5 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex items-center gap-3">
            <img
              src="/clipvault.svg"
              alt=""
              aria-hidden="true"
              className="size-12 rounded-xl shadow-lg shadow-cyan-950/40"
            />
            <div>
              <p className="text-xs font-bold uppercase tracking-[0.24em] text-cyan-400">
                ClipVault
              </p>
              <h1 className="mt-1 text-2xl font-bold">
                {view === "snippets" ? "Snippets locales" : "Red local"}
              </h1>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <nav
              aria-label="Secciones de ClipVault"
              className="flex rounded-xl border border-slate-800 bg-slate-900 p-1"
            >
              <button
                onClick={() => setView("snippets")}
                aria-current={view === "snippets" ? "page" : undefined}
                className={`rounded-lg px-3 py-1.5 text-sm font-semibold transition ${
                  view === "snippets"
                    ? "bg-cyan-500 text-slate-950"
                    : "text-slate-300 hover:bg-slate-800"
                }`}
              >
                Snippets
              </button>
              <button
                onClick={() => setView("network")}
                aria-current={view === "network" ? "page" : undefined}
                className={`rounded-lg px-3 py-1.5 text-sm font-semibold transition ${
                  view === "network"
                    ? "bg-cyan-500 text-slate-950"
                    : "text-slate-300 hover:bg-slate-800"
                }`}
              >
                Red
              </button>
            </nav>
            <UpdateControl />
          </div>
        </header>

        {view === "snippets" ? <SnippetsView /> : <NetworkView />}
      </div>
    </main>
  );
}

export default App;

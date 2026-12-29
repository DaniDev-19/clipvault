import { useMemo, useState } from "react";
import type { MouseEvent as ReactMouseEvent } from "react";
import {
  Background,
  BackgroundVariant,
  Controls,
  Handle,
  MarkerType,
  MiniMap,
  Position,
  ReactFlow,
  type Edge,
  type Node,
  type NodeProps,
  type NodeTypes,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import type { NetworkScan, TopologyEdge, TopologyNode } from "../types/network";
import {
  TOPOLOGY_KIND_LABELS,
  TOPOLOGY_MINIMAP_COLORS,
  layoutTopologyGraph,
  topologyNodeSize,
} from "../lib/topologyLayout";

type TopologyNodeData = {
  kind: string;
  label: string;
  subtitle: string | null;
  ip: string | null;
  port: number | null;
  selected: boolean;
};

type FlowNode = Node<TopologyNodeData, "topology">;

const KIND_STYLES: Record<string, string> = {
  internet: "border-cyan-500/50 bg-cyan-500/10 text-cyan-100",
  router: "border-violet-500/50 bg-violet-500/10 text-violet-100",
  local: "border-emerald-500/50 bg-emerald-500/10 text-emerald-100",
  device: "border-slate-600 bg-slate-900 text-slate-100",
  service: "border-amber-500/40 bg-amber-500/10 text-amber-100",
};

function minimapColor(kind: string | undefined) {
  return TOPOLOGY_MINIMAP_COLORS[kind ?? ""] ?? "#94a3b8";
}

function TopologyNodeCard({ data }: NodeProps) {
  const node = data as unknown as TopologyNodeData;
  const size = topologyNodeSize(node.kind);
  return (
    <div
      style={{ width: size.width }}
      className={`rounded-xl border px-3 py-2 shadow-lg shadow-black/30 transition ${
        KIND_STYLES[node.kind] ?? KIND_STYLES.device
      } ${node.selected ? "ring-2 ring-cyan-400 ring-offset-2 ring-offset-slate-950" : ""}`}
    >
      <Handle
        type="target"
        position={Position.Left}
        className="!h-2 !w-2 !border-0 !bg-slate-500"
      />
      <div className="flex items-center justify-between gap-2">
        <span className="text-[10px] font-bold uppercase tracking-widest opacity-70">
          {TOPOLOGY_KIND_LABELS[node.kind] ?? "Nodo"}
        </span>
        {node.port != null && node.kind !== "service" && (
          <span className="rounded bg-black/20 px-1.5 py-0.5 font-mono text-[10px]">
            {node.port}
          </span>
        )}
      </div>
      <p className="truncate text-sm font-semibold" title={node.label}>
        {node.label}
      </p>
      {node.subtitle && (
        <p className="truncate text-[11px] opacity-70" title={node.subtitle}>
          {node.subtitle}
        </p>
      )}
      <Handle
        type="source"
        position={Position.Right}
        className="!h-2 !w-2 !border-0 !bg-slate-500"
      />
    </div>
  );
}

const nodeTypes: NodeTypes = { topology: TopologyNodeCard };

function layoutTopology(
  nodes: TopologyNode[],
  edges: TopologyEdge[],
  selectedHostIp: string | null,
): FlowNode[] {
  const layout = layoutTopologyGraph(nodes, edges);
  return layout.nodes.map(({ node, x, y }) => ({
    id: node.id,
    type: "topology",
    position: { x, y },
    sourcePosition: Position.Right,
    targetPosition: Position.Left,
    draggable: false,
    data: {
      kind: node.kind,
      label: node.label,
      subtitle: node.subtitle,
      ip: node.ip,
      port: node.port,
      selected: Boolean(node.ip && node.ip === selectedHostIp && node.kind !== "service"),
    },
  }));
}

function buildEdges(edges: TopologyEdge[]): Edge[] {
  return edges.map((edge) => {
    const inferred = edge.confidence === "inferred";
    const color = inferred ? "#64748b" : "#22d3ee";
    return {
      id: edge.id,
      source: edge.source,
      target: edge.target,
      label: edge.label,
      type: "smoothstep",
      style: {
        stroke: color,
        strokeWidth: 1.6,
        strokeDasharray: inferred ? "6 5" : undefined,
      },
      labelStyle: { fill: "#e2e8f0", fontSize: 10, fontWeight: 600 },
      labelBgStyle: { fill: "#0f172a", fillOpacity: 0.92 },
      labelBgPadding: [5, 3] as [number, number],
      labelBgBorderRadius: 4,
      markerEnd: { type: MarkerType.ArrowClosed, color, width: 16, height: 16 },
      data: { confidence: edge.confidence, evidence: edge.evidence },
    };
  });
}

type Props = {
  scan: NetworkScan;
  selectedHostIp: string | null;
  onSelectHost: (ip: string) => void;
};

export function NetworkTopology({ scan, selectedHostIp, onSelectHost }: Props) {
  const [showServices, setShowServices] = useState(true);

  const visible = useMemo(() => {
    const nodes = scan.topology.nodes.filter(
      (node) => showServices || node.kind !== "service",
    );
    const ids = new Set(nodes.map((node) => node.id));
    const edges = scan.topology.edges.filter(
      (edge) => ids.has(edge.source) && ids.has(edge.target),
    );
    return { nodes, edges };
  }, [scan.topology, showServices]);

  const flowNodes = useMemo(
    () => layoutTopology(visible.nodes, visible.edges, selectedHostIp),
    [visible, selectedHostIp],
  );
  const flowEdges = useMemo(() => buildEdges(visible.edges), [visible.edges]);
  const serviceCount = scan.topology.nodes.filter((node) => node.kind === "service").length;

  function handleNodeClick(_event: ReactMouseEvent, node: Node) {
    const data = node.data as unknown as TopologyNodeData;
    if (data.ip) onSelectHost(data.ip);
  }

  return (
    <div>
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
        <div className="flex flex-wrap items-center gap-4">
          <span className="inline-flex items-center gap-1.5">
            <span className="h-0.5 w-5 bg-cyan-400" /> Observado
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-0.5 w-5 border-t border-dashed border-slate-500" /> Inferido
          </span>
        </div>
        <label className="flex items-center gap-2">
          <input
            type="checkbox"
            checked={showServices}
            onChange={(event) => setShowServices(event.target.checked)}
            disabled={serviceCount === 0}
            className="accent-cyan-500"
          />
          Mostrar servicios ({serviceCount})
        </label>
      </div>

      <div className="h-[480px] overflow-hidden rounded-2xl border border-slate-800 bg-slate-950">
        <ReactFlow
          key={`${scan.id}-${showServices}`}
          nodes={flowNodes}
          edges={flowEdges}
          nodeTypes={nodeTypes}
          onNodeClick={handleNodeClick}
          fitView
          fitViewOptions={{ padding: 0.2 }}
          minZoom={0.2}
          maxZoom={1.5}
          nodesDraggable={false}
          nodesConnectable={false}
          proOptions={{ hideAttribution: false }}
        >
          <Background variant={BackgroundVariant.Dots} gap={22} size={1} color="#1e293b" />
          <Controls showInteractive={false} />
          <MiniMap
            pannable
            zoomable
            nodeColor={(node) =>
              minimapColor((node.data as unknown as TopologyNodeData | undefined)?.kind)
            }
            maskColor="rgba(2, 6, 23, 0.7)"
            className="!bg-slate-900"
          />
        </ReactFlow>
      </div>

      <p className="mt-2 text-xs text-slate-500">
        Haz clic en un nodo para ver el detalle del equipo. Las conexiones continuas corresponden a
        puertos observados; las discontinuas son inferidas a partir de la subred y la ruta por
        defecto.
      </p>
    </div>
  );
}

import dagre from "@dagrejs/dagre";
import type { TopologyEdge, TopologyNode } from "../types/network";

export type TopologyNodeSize = { width: number; height: number };

export const TOPOLOGY_NODE_SIZES: Record<string, TopologyNodeSize> = {
  internet: { width: 170, height: 62 },
  router: { width: 210, height: 70 },
  local: { width: 200, height: 70 },
  device: { width: 200, height: 70 },
  service: { width: 150, height: 52 },
};

export const TOPOLOGY_KIND_LABELS: Record<string, string> = {
  internet: "Internet",
  router: "Router",
  local: "Este equipo",
  device: "Dispositivo",
  service: "Servicio",
};

export const TOPOLOGY_NODE_STYLES: Record<
  string,
  { fill: string; stroke: string; text: string; muted: string }
> = {
  internet: {
    fill: "#083344",
    stroke: "#06b6d4",
    text: "#cffafe",
    muted: "#67e8f9",
  },
  router: {
    fill: "#2e1065",
    stroke: "#8b5cf6",
    text: "#ede9fe",
    muted: "#c4b5fd",
  },
  local: {
    fill: "#022c22",
    stroke: "#10b981",
    text: "#d1fae5",
    muted: "#6ee7b7",
  },
  device: {
    fill: "#0f172a",
    stroke: "#475569",
    text: "#e2e8f0",
    muted: "#94a3b8",
  },
  service: {
    fill: "#451a03",
    stroke: "#f59e0b",
    text: "#fef3c7",
    muted: "#fcd34d",
  },
};

export const TOPOLOGY_MINIMAP_COLORS: Record<string, string> = {
  internet: "#22d3ee",
  router: "#a78bfa",
  local: "#34d399",
  device: "#94a3b8",
  service: "#fbbf24",
};

export function topologyNodeSize(kind: string): TopologyNodeSize {
  return TOPOLOGY_NODE_SIZES[kind] ?? TOPOLOGY_NODE_SIZES.device;
}

export type PositionedTopologyNode = {
  node: TopologyNode;
  x: number;
  y: number;
  width: number;
  height: number;
};

export type TopologyLayout = {
  nodes: PositionedTopologyNode[];
  width: number;
  height: number;
};

export function layoutTopologyGraph(
  nodes: TopologyNode[],
  edges: TopologyEdge[],
): TopologyLayout {
  const graph = new dagre.graphlib.Graph();
  graph.setGraph({ rankdir: "LR", nodesep: 26, ranksep: 96, marginx: 16, marginy: 16 });
  graph.setDefaultEdgeLabel(() => ({}));

  for (const node of nodes) {
    const size = topologyNodeSize(node.kind);
    graph.setNode(node.id, { width: size.width, height: size.height });
  }
  for (const edge of edges) {
    if (graph.hasNode(edge.source) && graph.hasNode(edge.target)) {
      graph.setEdge(edge.source, edge.target);
    }
  }
  dagre.layout(graph);

  const positioned = nodes.map((node) => {
    const size = topologyNodeSize(node.kind);
    const position = graph.node(node.id) as { x: number; y: number } | undefined;
    return {
      node,
      x: (position?.x ?? 0) - size.width / 2,
      y: (position?.y ?? 0) - size.height / 2,
      width: size.width,
      height: size.height,
    };
  });

  let maxX = 0;
  let maxY = 0;
  for (const item of positioned) {
    maxX = Math.max(maxX, item.x + item.width);
    maxY = Math.max(maxY, item.y + item.height);
  }

  return { nodes: positioned, width: maxX, height: maxY };
}

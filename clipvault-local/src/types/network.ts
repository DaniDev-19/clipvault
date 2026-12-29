export type PortProfile = "quick" | "common" | "custom";

export type ScanRequest = {
  portProfile: PortProfile;
  customPorts: number[];
  includeWifi: boolean;
  includeShares: boolean;
};

export type InterfaceInfo = {
  name: string;
  ip: string;
  netmask: string;
  cidr: string;
  isPrimary: boolean;
  isWireless: boolean;
};

export type LocalNetworkInfo = {
  interfaces: InterfaceInfo[];
  primaryInterface: string | null;
  localIp: string | null;
  subnet: string | null;
  gatewayIp: string | null;
  ssid: string | null;
  wifiAvailable: boolean;
  wifiError: string | null;
  scanTargetCount: number;
};

export type NetworkService = {
  port: number;
  protocol: string;
  service: string;
  banner: string | null;
};

export type NetworkShare = {
  name: string;
  comment: string | null;
};

export type SecurityFinding = {
  code: string;
  severity: "critical" | "high" | "medium" | "low" | "info" | string;
  category: string;
  title: string;
  description: string;
  recommendation: string;
  evidence: string | null;
};

export type TunnelIndicator = {
  name: string;
  kind: string;
  scope: string;
  detail: string;
  interface: string | null;
  port: number | null;
  risk: string;
};

export type HostAudit = {
  checkedAt: number | null;
  adminUrls: string[];
  findings: SecurityFinding[];
  tunnels: TunnelIndicator[];
};

export type ScanAudit = {
  checkedAt: number | null;
  findings: SecurityFinding[];
};

export type NetworkHost = {
  ip: string;
  mac: string | null;
  hostname: string | null;
  vendor: string | null;
  deviceType: string;
  isGateway: boolean;
  isLocal: boolean;
  latencyMs: number | null;
  discovery: string;
  services: NetworkService[];
  shares: NetworkShare[];
  audit: HostAudit;
};

export type WifiNetwork = {
  ssid: string;
  bssid: string | null;
  signal: number | null;
  frequency: string | null;
  security: string | null;
  inUse: boolean;
};

export type TopologyNodeKind = "internet" | "router" | "local" | "device" | "service";

export type TopologyNode = {
  id: string;
  kind: TopologyNodeKind | string;
  label: string;
  subtitle: string | null;
  ip: string | null;
  port: number | null;
};

export type TopologyEdge = {
  id: string;
  source: string;
  target: string;
  label: string;
  kind: string;
  confidence: "observed" | "inferred" | string;
  evidence: string;
};

export type TopologyGraph = {
  nodes: TopologyNode[];
  edges: TopologyEdge[];
};

export type NetworkScan = {
  id: string;
  startedAt: number;
  finishedAt: number | null;
  status: "completed" | "cancelled" | string;
  interfaceName: string | null;
  localIp: string | null;
  subnet: string | null;
  gatewayIp: string | null;
  ssid: string | null;
  request: ScanRequest;
  hosts: NetworkHost[];
  wifiNetworks: WifiNetwork[];
  topology: TopologyGraph;
  audit: ScanAudit;
  warnings: string[];
};

export type NetworkScanSummary = {
  id: string;
  startedAt: number;
  finishedAt: number | null;
  status: string;
  subnet: string | null;
  gatewayIp: string | null;
  ssid: string | null;
  hostCount: number;
  openPortCount: number;
};

export type ScanProgress = {
  scanId: string;
  phase: string;
  message: string;
  percent: number;
  hostsFound: number;
};

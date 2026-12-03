import type {
  DnsDiagnosticReport,
  DockerContainerInfo,
  FirewallStatus,
  NetworkInterfaceInfo,
  NetworkInterfaceKind,
  NetworkRouteSummary,
  NetworkSnapshot,
  ServiceSnapshot,
  SystemSnapshotBundle,
  VpnSessionInfo,
} from "@/types/telemetry";

export interface TopologyFilterOptions {
  showDownBridges: boolean;
  hideVeth: boolean;
}

export interface TopologyTrafficSummary {
  label: string;
  rxRateBps: number;
  txRateBps: number;
  totalRxBytes: number;
  totalTxBytes: number;
  errors: number;
  drops: number;
}

export interface TopologyVpnNode {
  id: string;
  ifaceName: string | null;
  profileName: string;
  provider: string;
  isOpenVpn3: boolean;
  up: boolean;
  stateLabel: string;
  cidr: string;
  rxRateBps: number;
  txRateBps: number;
  iface?: NetworkInterfaceInfo;
}

export interface TopologyBridgeNode {
  id: string;
  name: string;
  kind: NetworkInterfaceKind;
  up: boolean;
  cidr: string;
  rxRateBps: number;
  txRateBps: number;
  totalRxBytes: number;
  totalTxBytes: number;
  attachedVethCount: number;
  iface: NetworkInterfaceInfo;
}

export interface TopologyModel {
  hostname: string;
  osLabel: string;
  primaryIp: string | null;
  defaultGateway: string | null;
  nmConnectivity: string;
  latencyMs: number | null;
  primaryUplink: NetworkInterfaceInfo | null;
  secondaryUplinks: NetworkInterfaceInfo[];
  vpnNodes: TopologyVpnNode[];
  loopback: NetworkInterfaceInfo | null;
  bridges: TopologyBridgeNode[];
  docker0: TopologyBridgeNode | null;
  hiddenDownBridgeCount: number;
  hiddenVethCount: number;
  dockerRunningCount: number;
  dockerTotalCount: number;
  servicesRunningCount: number;
  servicesTotalCount: number;
  topServices: ServiceSnapshot[];
  topContainers: DockerContainerInfo[];
  dnsHealthy: boolean | null;
  activeDnsServer: string | null;
  topProcessCount: number;
  listeningTcpCount: number | null;
  listeningUdpCount: number | null;
  firewallBlocked24h: number;
  firewallReadOnly: boolean;
  routes: NetworkRouteSummary[];
  defaultSummary: TopologyTrafficSummary;
}

export function inferInterfaceKind(iface: NetworkInterfaceInfo): NetworkInterfaceKind {
  if (iface.kind) return iface.kind;
  const n = iface.name.toLowerCase();
  if (n === "lo") return "loopback";
  if (iface.isVpn || /^(tun|tap|wg|ppp)/.test(n)) return "vpn";
  if (iface.isWireless) return "wifi";
  if (n.startsWith("veth")) return "veth";
  if (n === "docker0" || n.startsWith("br-") || n.startsWith("virbr")) return "bridge";
  if (/^(en|eth)/.test(n)) return "ethernet";
  return "virtual";
}

export function isInterfaceUp(iface: NetworkInterfaceInfo): boolean {
  return iface.operState.trim().toLowerCase() === "up";
}

function formatBridgeNode(
  iface: NetworkInterfaceInfo,
  kind: NetworkInterfaceKind,
  vethByMaster: Map<string, number>
): TopologyBridgeNode {
  return {
    id: `iface:${iface.name}`,
    name: iface.name,
    kind,
    up: isInterfaceUp(iface),
    cidr: iface.ipv4Addrs[0] ?? iface.ipv6Addrs[0] ?? "No IP",
    rxRateBps: iface.rxRateBps,
    txRateBps: iface.txRateBps,
    totalRxBytes: iface.rxBytes,
    totalTxBytes: iface.txBytes,
    attachedVethCount: vethByMaster.get(iface.name) ?? 0,
    iface,
  };
}

export function summarizeInterface(iface: NetworkInterfaceInfo): TopologyTrafficSummary {
  return {
    label: iface.name,
    rxRateBps: iface.rxRateBps,
    txRateBps: iface.txRateBps,
    totalRxBytes: iface.rxBytes,
    totalTxBytes: iface.txBytes,
    errors: iface.rxErrors + iface.txErrors,
    drops: iface.rxDrops + iface.txDrops,
  };
}

export function buildNetworkTopologyModel(params: {
  system: SystemSnapshotBundle | null;
  network: NetworkSnapshot | null;
  dns?: DnsDiagnosticReport | null;
  vpnSessions: VpnSessionInfo[];
  services: ServiceSnapshot[];
  firewallStatus: FirewallStatus | null;
  dockerContainers: DockerContainerInfo[];
  dockerEnabled: boolean;
  filters: TopologyFilterOptions;
}): TopologyModel {
  const {
    system,
    network,
    dns,
    vpnSessions,
    services,
    firewallStatus,
    dockerContainers,
    dockerEnabled,
    filters,
  } = params;

  const interfaces = network?.interfaces ?? [];
  const classified = interfaces.map((iface) => ({
    iface,
    kind: inferInterfaceKind(iface),
  }));

  const vethByMaster = new Map<string, number>();
  let totalVeths = 0;
  for (const item of classified) {
    if (item.kind === "veth") {
      totalVeths += 1;
      if (item.iface.master) {
        vethByMaster.set(item.iface.master, (vethByMaster.get(item.iface.master) ?? 0) + 1);
      }
    }
  }

  const loopback = classified.find((c) => c.kind === "loopback")?.iface ?? null;

  const physicalCandidates = classified.filter(
    (c) => c.kind === "wifi" || c.kind === "ethernet"
  );
  const primaryUplink =
    (network?.defaultInterface
      ? interfaces.find((i) => i.name === network.defaultInterface) ?? null
      : null) ??
    physicalCandidates.find((c) => isInterfaceUp(c.iface))?.iface ??
    physicalCandidates[0]?.iface ??
    null;

  const secondaryUplinks = physicalCandidates
    .filter((c) => c.iface.name !== primaryUplink?.name)
    .map((c) => c.iface);

  // Merge VPN interfaces with OpenVPN3/NM session state
  const vpnIfaces = classified.filter((c) => c.kind === "vpn").map((c) => c.iface);
  const vpnNodes: TopologyVpnNode[] = [];
  const consumedIfaces = new Set<string>();

  for (const conn of network?.vpnConnections ?? []) {
    const matchedIface = conn.interface
      ? vpnIfaces.find((i) => i.name === conn.interface)
      : undefined;
    if (matchedIface) consumedIfaces.add(matchedIface.name);
    const liveSess = vpnSessions.find((s) => s.profile === conn.name);
    const isUp =
      conn.state.toLowerCase() === "connected" ||
      liveSess?.state === "connected" ||
      Boolean(matchedIface && isInterfaceUp(matchedIface));
    vpnNodes.push({
      id: `vpn:${conn.name}`,
      ifaceName: conn.interface ?? matchedIface?.name ?? null,
      profileName: conn.name,
      provider: conn.provider,
      isOpenVpn3: conn.provider.toLowerCase().includes("openvpn3"),
      up: isUp,
      stateLabel: liveSess?.state ?? conn.state,
      cidr:
        conn.localIp ??
        matchedIface?.ipv4Addrs[0] ??
        liveSess?.localIp ??
        "Standby",
      rxRateBps: matchedIface?.rxRateBps ?? 0,
      txRateBps: matchedIface?.txRateBps ?? 0,
      iface: matchedIface,
    });
  }

  for (const iface of vpnIfaces) {
    if (consumedIfaces.has(iface.name)) continue;
    vpnNodes.push({
      id: `iface:${iface.name}`,
      ifaceName: iface.name,
      profileName: iface.name,
      provider: "Tunnel Interface",
      isOpenVpn3: false,
      up: isInterfaceUp(iface),
      stateLabel: iface.operState,
      cidr: iface.ipv4Addrs[0] ?? iface.ipv6Addrs[0] ?? "No IP",
      rxRateBps: iface.rxRateBps,
      txRateBps: iface.txRateBps,
      iface,
    });
  }

  const docker0Item = classified.find((c) => c.iface.name === "docker0");
  const docker0 = docker0Item
    ? formatBridgeNode(docker0Item.iface, docker0Item.kind, vethByMaster)
    : null;

  const rawBridges = classified.filter(
    (c) =>
      c.iface.name !== "docker0" &&
      c.iface.name !== primaryUplink?.name &&
      (c.kind === "bridge" || c.kind === "virtual" || (!filters.hideVeth && c.kind === "veth"))
  );

  let hiddenDownBridgeCount = 0;
  const bridges: TopologyBridgeNode[] = [];
  for (const item of rawBridges) {
    const up = isInterfaceUp(item.iface);
    if (!up && !filters.showDownBridges) {
      hiddenDownBridgeCount += 1;
      continue;
    }
    bridges.push(formatBridgeNode(item.iface, item.kind, vethByMaster));
  }

  // Sort active UP bridges first, then alphabetically by name
  bridges.sort((a, b) => Number(b.up) - Number(a.up) || a.name.localeCompare(b.name));

  // Aggregate summary over primary/physical + VPN uplinks (or fallback all non-loopback)
  const summarySource = interfaces.filter(
    (i) => i.name !== "lo" && inferInterfaceKind(i) !== "veth" && inferInterfaceKind(i) !== "bridge"
  );
  const sumTarget = summarySource.length > 0 ? summarySource : interfaces;
  const defaultSummary: TopologyTrafficSummary = {
    label: primaryUplink ? `All Uplinks (${primaryUplink.name})` : "All Interfaces",
    rxRateBps: sumTarget.reduce((acc, i) => acc + i.rxRateBps, 0),
    txRateBps: sumTarget.reduce((acc, i) => acc + i.txRateBps, 0),
    totalRxBytes: sumTarget.reduce((acc, i) => acc + i.rxBytes, 0),
    totalTxBytes: sumTarget.reduce((acc, i) => acc + i.txBytes, 0),
    errors: sumTarget.reduce((acc, i) => acc + i.rxErrors + i.txErrors, 0),
    drops: sumTarget.reduce((acc, i) => acc + i.rxDrops + i.txDrops, 0),
  };

  return {
    hostname: system?.host.hostname ?? "localhost",
    osLabel: system ? `${system.host.osName} ${system.host.osVersion}` : "Ubuntu Linux",
    primaryIp: primaryUplink?.ipv4Addrs[0] ?? primaryUplink?.ipv6Addrs[0] ?? null,
    defaultGateway: network?.defaultGateway ?? null,
    nmConnectivity: network?.nmConnectivity ?? "unknown",
    latencyMs: network?.pingStats[0]?.avgLatencyMs ?? null,
    primaryUplink,
    secondaryUplinks,
    vpnNodes,
    loopback,
    bridges,
    docker0,
    hiddenDownBridgeCount,
    hiddenVethCount: filters.hideVeth ? totalVeths : 0,
    dockerRunningCount: dockerEnabled
      ? dockerContainers.filter((c) => c.state === "running").length
      : 0,
    dockerTotalCount: dockerEnabled ? dockerContainers.length : 0,
    servicesRunningCount: services.filter((s) => s.activeState === "active").length,
    servicesTotalCount: services.length,
    topServices: [...services]
      .sort((a, b) => Number(b.activeState === "failed") - Number(a.activeState === "failed") || (b.cpuPercent ?? 0) - (a.cpuPercent ?? 0))
      .slice(0, 4),
    topContainers: dockerEnabled
      ? [...dockerContainers]
          .sort((a, b) => Number(b.health === "unhealthy") - Number(a.health === "unhealthy") || Number(b.state === "running") - Number(a.state === "running"))
          .slice(0, 4)
      : [],
    dnsHealthy: dns?.dnsHealthy ?? null,
    activeDnsServer: dns?.activeDnsServer ?? null,
    topProcessCount: system?.metrics.processCount ?? 0,
    listeningTcpCount: network?.listeningTcpCount ?? null,
    listeningUdpCount: network?.listeningUdpCount ?? null,
    firewallBlocked24h: firewallStatus?.blocked24h ?? 0,
    firewallReadOnly: firewallStatus?.readOnlyMode ?? true,
    routes: network?.routes ?? [],
    defaultSummary,
  };
}

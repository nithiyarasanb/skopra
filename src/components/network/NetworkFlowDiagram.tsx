import { useMemo, useRef, useState } from "react";
import {
  Activity,
  AppWindow,
  BarChart3,
  Box,
  ChevronDown,
  ChevronUp,
  Cpu,
  Globe,
  HardDrive,
  Layers,
  Lock,
  Maximize2,
  Minimize2,
  Network,
  Radio,
  RotateCcw,
  Server,
  ShieldCheck,
  Wifi,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { StatusBadge } from "@/components/shared/StatusBadge";
import {
  buildNetworkTopologyModel,
  isInterfaceUp,
  summarizeInterface,
} from "@/lib/networkTopology";
import { formatBytes, formatBytesPerSec, formatTimestamp } from "@/lib/utils";
import { useFeature } from "@/store/useFeatureStore";
import { useSentinelStore } from "@/store/useSentinelStore";
import type { NavSection, NetworkInterfaceInfo } from "@/types/telemetry";
import { FlowEdgeOverlay, type FlowEdgeSpec } from "./FlowEdgeOverlay";
import { FlowLegendBar } from "./FlowLegendBar";
import { FlowNodeCard } from "./FlowNodeCard";
import { InterfaceInspectorDrawer } from "./InterfaceInspectorDrawer";

export function NetworkFlowDiagram() {
  const system = useSentinelStore((s) => s.system);
  const network = useSentinelStore((s) => s.network);
  const dns = useSentinelStore((s) => s.dns);
  const vpnSessions = useSentinelStore((s) => s.vpnSessions);
  const services = useSentinelStore((s) => s.services);
  const firewallStatus = useSentinelStore((s) => s.firewallStatus);
  const dockerContainers = useSentinelStore((s) => s.dockerContainers);
  const paused = useSentinelStore((s) => s.paused);
  const theme = useSentinelStore((s) => s.theme);
  const setActiveSection = useSentinelStore((s) => s.setActiveSection);
  const setNetworkingTab = useSentinelStore((s) => s.setNetworkingTab);
  const setSelectedServiceUnit = useSentinelStore((s) => s.setSelectedServiceUnit);
  const setSelectedDockerContainerId = useSentinelStore((s) => s.setSelectedDockerContainerId);

  const dockerEnabled = useFeature("dockerLogs");
  const servicesEnabled = useFeature("serviceMonitoring");
  const firewallEnabled = useFeature("firewallMonitor");

  const [collapsed, setCollapsed] = useState(false);
  const [expandedFocus, setExpandedFocus] = useState(false);
  const [showDownBridges, setShowDownBridges] = useState(true);
  const [hideVeth, setHideVeth] = useState(true);
  const [animatePulse, setAnimatePulse] = useState(true);
  const [selectedIfaceName, setSelectedIfaceName] = useState<string | null>(null);
  const [routesOpen, setRoutesOpen] = useState(false);

  const canvasRef = useRef<HTMLDivElement | null>(null);

  const model = useMemo(
    () =>
      buildNetworkTopologyModel({
        system,
        network,
        dns,
        vpnSessions,
        services,
        firewallStatus,
        dockerContainers,
        dockerEnabled,
        filters: { showDownBridges, hideVeth },
      }),
    [
      system,
      network,
      dns,
      vpnSessions,
      services,
      firewallStatus,
      dockerContainers,
      dockerEnabled,
      showDownBridges,
      hideVeth,
    ]
  );

  const selectedIface: NetworkInterfaceInfo | null = useMemo(() => {
    if (!selectedIfaceName) return null;
    return network?.interfaces.find((i) => i.name === selectedIfaceName) ?? null;
  }, [network?.interfaces, selectedIfaceName]);

  const activeSummary = selectedIface ? summarizeInterface(selectedIface) : model.defaultSummary;
  const isOrangeTheme = theme === "orange";

  const edges = useMemo<FlowEdgeSpec[]>(() => {
    const out: FlowEdgeSpec[] = [];
    if (model.primaryUplink) {
      const up = isInterfaceUp(model.primaryUplink);
      const rate = model.primaryUplink.rxRateBps + model.primaryUplink.txRateBps;
      const activeTraffic = rate > 0;
      out.push({
        id: "e-net-uplink",
        from: "internet",
        to: `iface:${model.primaryUplink.name}`,
        tone: up ? "uplink" : "down",
        active: up && activeTraffic,
        rateBps: rate,
        label: model.latencyMs != null ? `${model.latencyMs.toFixed(0)}ms` : undefined,
      });
      out.push({
        id: "e-uplink-host",
        from: `iface:${model.primaryUplink.name}`,
        to: "host-enclosure",
        tone: up ? "uplink" : "down",
        active: up && activeTraffic,
        rateBps: rate,
        label: activeTraffic ? formatBytesPerSec(rate) : undefined,
      });
    }

    for (const vpn of model.vpnNodes) {
      const rate = vpn.rxRateBps + vpn.txRateBps;
      out.push({
        id: `e-vpn-${vpn.id}`,
        from: vpn.id,
        to: "host-enclosure",
        tone: vpn.up ? (vpn.isOpenVpn3 && !isOrangeTheme ? "openvpn3" : "vpn") : "down",
        active: vpn.up && rate > 0,
        rateBps: rate,
        label: vpn.up ? (rate > 0 ? formatBytesPerSec(rate) : "TUN") : undefined,
      });
    }

    if (model.loopback) {
      const loUp = isInterfaceUp(model.loopback);
      const rate = model.loopback.rxRateBps + model.loopback.txRateBps;
      out.push({
        id: "e-lo-host",
        from: "iface:lo",
        to: "host-enclosure",
        tone: loUp ? "vpn" : "down",
        active: loUp && rate > 0,
        rateBps: rate,
      });
    }

    const bridgeRate =
      (model.docker0?.rxRateBps ?? 0) +
      (model.docker0?.txRateBps ?? 0) +
      model.bridges.reduce((sum, b) => sum + b.rxRateBps + b.txRateBps, 0);

    const dockerActive = Boolean(model.docker0?.up || model.bridges.some((b) => b.up));
    out.push({
      id: "e-host-docker",
      from: "host-enclosure",
      to: "docker-cluster",
      tone: dockerActive ? "bridge" : "down",
      active: Boolean(bridgeRate > 0),
      rateBps: bridgeRate,
      label: bridgeRate > 0 ? formatBytesPerSec(bridgeRate) : undefined,
    });

    out.push({
      id: "e-host-svc-map",
      from: "host-enclosure",
      to: "service-map-column",
      tone: model.servicesRunningCount > 0 || model.dockerRunningCount > 0 ? "uplink" : "down",
      active: model.servicesRunningCount > 0 || model.dockerRunningCount > 0,
      label:
        servicesEnabled
          ? `${model.servicesRunningCount} svc`
          : dockerEnabled
            ? `${model.dockerRunningCount} ctr`
            : undefined,
    });

    out.push(
      {
        id: "e-host-apps",
        from: "host-enclosure",
        to: "bucket-apps",
        direction: "vertical",
        tone: "bridge",
        active: (model.listeningTcpCount ?? 0) > 0,
      },
      {
        id: "e-host-net",
        from: "host-enclosure",
        to: "bucket-firewall",
        direction: "vertical",
        tone: "vpn",
        active: true,
      }
    );

    return out;
  }, [model, isOrangeTheme, servicesEnabled, dockerEnabled]);

  const toggleSelectIface = (name: string) => {
    setRoutesOpen(false);
    setSelectedIfaceName((curr) => (curr === name ? null : name));
  };

  const navIfEnabled = (section: NavSection, fallback?: NavSection) => {
    setActiveSection(section || fallback || "overview");
  };

  const layoutKey = `${model.bridges.length}-${model.vpnNodes.length}-${model.topServices.length}-${model.topContainers.length}-${Boolean(model.docker0)}-${expandedFocus}-${collapsed}-${showDownBridges}-${hideVeth}`;

  return (
    <Card
      data-testid="network-flow-diagram"
      className={expandedFocus ? "ring-2 ring-[var(--accent)]" : undefined}
    >
      <CardHeader className="flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0">
          <CardTitle className="flex flex-wrap items-center gap-2 text-sm">
            <Network className="h-4 w-4 text-[var(--accent)] shrink-0" />
            <span>Real-Time Service &amp; Traffic Map</span>
            <StatusBadge
              level={paused ? "warning" : "ok"}
              label={paused ? "PAUSED" : "LIVE MAP"}
            />
          </CardTitle>
          <p className="mt-0.5 text-[11px] text-[var(--text-secondary)]">
            Live Linux topology across uplinks, DNS, OpenVPN3 tunnels, kernel bridges, systemd services, and Docker containers
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div
            data-testid="topology-host-pill"
            className="flex items-center gap-2 rounded-md border border-[var(--border)] bg-[var(--bg)] px-2.5 py-1 text-[11px]"
          >
            <Server className="h-3.5 w-3.5 text-[var(--accent)] shrink-0" />
            <div className="leading-tight font-mono">
              <div className="text-[var(--text-primary)] font-semibold">
                {model.hostname} · {model.primaryIp ?? "No Uplink IP"}
              </div>
              <div className="text-[10px] text-[var(--text-secondary)]">
                {network ? `Updated ${formatTimestamp(network.timestamp)}` : model.osLabel}
              </div>
            </div>
          </div>

          <Button
            size="sm"
            variant="outline"
            onClick={() => setExpandedFocus((v) => !v)}
            title={expandedFocus ? "Restore compact height" : "Expand diagram focus"}
            aria-label="Toggle focus width"
          >
            {expandedFocus ? (
              <Minimize2 className="h-3.5 w-3.5" />
            ) : (
              <Maximize2 className="h-3.5 w-3.5" />
            )}
          </Button>
          <Button
            size="sm"
            variant="outline"
            onClick={() => setCollapsed((v) => !v)}
            aria-label={collapsed ? "Expand network flow diagram" : "Collapse network flow diagram"}
          >
            {collapsed ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronUp className="h-3.5 w-3.5" />}
          </Button>
        </div>
      </CardHeader>

      {!collapsed && (
        <CardContent className="space-y-3">
          <div
            ref={canvasRef}
            className="relative rounded-xl border border-[var(--border)] bg-[var(--bg-elevated)] p-3.5 lg:p-4 overflow-hidden"
          >
            <FlowEdgeOverlay
              containerRef={canvasRef}
              edges={edges}
              animate={animatePulse && !paused}
              layoutKey={layoutKey}
            />

            <div className="relative z-10 space-y-4">
              {/* Row 1: Ingress + VPN -> Kernel Host Router -> Real-Time Service & Container Nodes */}
              <div className="grid grid-cols-1 gap-4 lg:grid-cols-12 items-start">
                {/* Left Column: External Gateway/DNS + Uplink + VPN + Loopback */}
                <div className="space-y-2.5 lg:col-span-4">
                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-5 items-center">
                    <div className="sm:col-span-2">
                      <FlowNodeCard
                        nodeId="internet"
                        title="Internet / DNS"
                        subtitle={
                          model.defaultGateway ? `GW ${model.defaultGateway}` : "No Gateway"
                        }
                        metrics={
                          model.latencyMs != null
                            ? `${model.latencyMs.toFixed(1)} ms`
                            : model.activeDnsServer ?? model.nmConnectivity
                        }
                        icon={<Globe className="h-3.5 w-3.5 text-[var(--accent)]" />}
                        tone={model.defaultGateway ? "uplink" : "down"}
                        statusBadge={
                          model.dnsHealthy != null
                            ? {
                                level: model.dnsHealthy ? "ok" : "critical",
                                label: model.dnsHealthy ? "DNS OK" : "DNS ERR",
                              }
                            : undefined
                        }
                        onClick={() => setNetworkingTab("dns")}
                      />
                    </div>
                    <div className="sm:col-span-3">
                      {model.primaryUplink ? (
                        <FlowNodeCard
                          nodeId={`iface:${model.primaryUplink.name}`}
                          title={`${model.primaryUplink.name}${
                            model.primaryUplink.isWireless ? " (WIFI)" : " (ETH)"
                          }`}
                          subtitle={
                            model.primaryUplink.ipv4Addrs[0] ??
                            model.primaryUplink.ipv6Addrs[0] ??
                            "No IP"
                          }
                          metrics={`↑${formatBytesPerSec(model.primaryUplink.txRateBps)}  ↓${formatBytesPerSec(model.primaryUplink.rxRateBps)}`}
                          icon={
                            model.primaryUplink.isWireless ? (
                              <Wifi className="h-3.5 w-3.5 text-[var(--accent)]" />
                            ) : (
                              <HardDrive className="h-3.5 w-3.5 text-[var(--accent)]" />
                            )
                          }
                          tone={isInterfaceUp(model.primaryUplink) ? "uplink" : "down"}
                          statusBadge={{
                            level: isInterfaceUp(model.primaryUplink) ? "ok" : "critical",
                            label: isInterfaceUp(model.primaryUplink) ? "UP" : "DOWN",
                          }}
                          selected={selectedIfaceName === model.primaryUplink.name}
                          onClick={() => toggleSelectIface(model.primaryUplink!.name)}
                        />
                      ) : (
                        <FlowNodeCard
                          nodeId="iface:none"
                          title="No Primary Uplink"
                          subtitle="Waiting for rtnetlink link"
                          tone="down"
                        />
                      )}
                    </div>
                  </div>

                  {/* VPN Tunnel Card(s) */}
                  {model.vpnNodes.length > 0 ? (
                    model.vpnNodes.map((vpn) => (
                      <FlowNodeCard
                        key={vpn.id}
                        nodeId={vpn.id}
                        title={
                          vpn.ifaceName
                            ? `${vpn.profileName} (${vpn.ifaceName})`
                            : vpn.profileName
                        }
                        subtitle={vpn.cidr}
                        metrics={
                          vpn.up
                            ? `↑${formatBytesPerSec(vpn.txRateBps)}  ↓${formatBytesPerSec(vpn.rxRateBps)}`
                            : `Provider: ${vpn.provider}`
                        }
                        icon={
                          <Lock
                            className={`h-3.5 w-3.5 ${
                              vpn.isOpenVpn3
                                ? isOrangeTheme
                                  ? "text-[var(--accent)]"
                                  : "text-[var(--ovpn3)]"
                                : "text-[var(--ok)]"
                            }`}
                          />
                        }
                        tone={
                          vpn.up ? (vpn.isOpenVpn3 && !isOrangeTheme ? "openvpn3" : "vpn") : "down"
                        }
                        extraBadge={
                          vpn.isOpenVpn3
                            ? { level: "orange", label: "OPENVPN3" }
                            : undefined
                        }
                        statusBadge={{
                          level: vpn.up ? "ok" : "muted",
                          label: vpn.up ? "UP" : vpn.stateLabel.toUpperCase(),
                        }}
                        selected={Boolean(vpn.ifaceName && selectedIfaceName === vpn.ifaceName)}
                        onClick={
                          vpn.ifaceName
                            ? () => toggleSelectIface(vpn.ifaceName!)
                            : () => setNetworkingTab("vpn")
                        }
                      />
                    ))
                  ) : (
                    <FlowNodeCard
                      nodeId="vpn-standby"
                      title="VPN Tunnels (0 Active)"
                      subtitle="OpenVPN3 (comp: asym) / WireGuard standby"
                      icon={<Lock className="h-3.5 w-3.5 text-[var(--text-muted)]" />}
                      tone="neutral"
                      statusBadge={{ level: "muted", label: "IDLE" }}
                      onClick={() => setNetworkingTab("vpn")}
                    />
                  )}

                  {/* Localhost Loopback */}
                  {model.loopback && (
                    <FlowNodeCard
                      nodeId="iface:lo"
                      title="Localhost (lo)"
                      subtitle={[
                        model.loopback.ipv4Addrs[0],
                        model.loopback.ipv6Addrs[0],
                      ]
                        .filter(Boolean)
                        .join(", ")}
                      metrics={`${formatBytesPerSec(
                        model.loopback.rxRateBps + model.loopback.txRateBps
                      )} loopback`}
                      icon={<Activity className="h-3.5 w-3.5 text-[var(--ok)]" />}
                      tone={isInterfaceUp(model.loopback) ? "ok" : "down"}
                      statusBadge={{
                        level: isInterfaceUp(model.loopback) ? "ok" : "critical",
                        label: isInterfaceUp(model.loopback) ? "UP" : "DOWN",
                      }}
                      selected={selectedIfaceName === "lo"}
                      onClick={() => toggleSelectIface("lo")}
                    />
                  )}
                </div>

                {/* Center Column: Linux Host Router & Bridges */}
                <div
                  data-flow-node-id="host-enclosure"
                  data-testid="flow-node-host-enclosure"
                  className="lg:col-span-4 rounded-xl border border-[var(--border-strong)] bg-[var(--card)]/95 p-3 space-y-2.5"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border)] pb-2">
                    <div className="flex items-center gap-2 min-w-0">
                      <Cpu className="h-4 w-4 text-[var(--accent)] shrink-0" />
                      <div className="min-w-0">
                        <div className="text-xs font-semibold text-[var(--text-primary)] truncate">
                          {model.osLabel} ({model.hostname})
                        </div>
                        <div className="text-[10px] text-[var(--text-secondary)]">
                          Kernel Routing &amp; Bridges ({model.routes.length} routes)
                        </div>
                      </div>
                    </div>
                    <div className="flex items-center gap-1.5 text-[10px] font-mono text-[var(--text-secondary)]">
                      {model.hiddenDownBridgeCount > 0 && (
                        <span>+{model.hiddenDownBridgeCount} down</span>
                      )}
                      {model.hiddenVethCount > 0 && <span>{model.hiddenVethCount} veth</span>}
                    </div>
                  </div>

                  {model.bridges.length === 0 ? (
                    <div className="rounded-lg border border-dashed border-[var(--border)] bg-[var(--bg)] p-3 text-center text-[11px] text-[var(--text-secondary)]">
                      No host bridges (`br-*`, `virbr*`) visible under current filter.
                    </div>
                  ) : (
                    <div
                      className={`space-y-2 overflow-y-auto pr-0.5 ${
                        expandedFocus ? "max-h-96" : "max-h-56"
                      }`}
                    >
                      {model.bridges.map((b) => (
                        <FlowNodeCard
                          key={b.id}
                          nodeId={b.id}
                          title={b.name}
                          subtitle={b.cidr}
                          metrics={`${formatBytesPerSec(
                            b.rxRateBps + b.txRateBps
                          )}  |  ${formatBytes(b.totalRxBytes)} / ${formatBytes(b.totalTxBytes)}`}
                          secondaryLine={
                            b.attachedVethCount > 0
                              ? `${b.attachedVethCount} attached veth link(s)`
                              : b.iface.master
                                ? `master: ${b.iface.master}`
                                : null
                          }
                          tone={b.up ? "bridge" : "down"}
                          statusBadge={{
                            level: b.up ? "ok" : "critical",
                            label: b.up ? "UP" : "DOWN",
                          }}
                          selected={selectedIfaceName === b.name}
                          onClick={() => toggleSelectIface(b.name)}
                        />
                      ))}
                    </div>
                  )}
                </div>

                {/* Right Column: Live Service Map (systemd Services + Docker Cluster) */}
                <div className="lg:col-span-4 space-y-3">
                  {/* Systemd Service Map Nodes */}
                  <div
                    data-flow-node-id="service-map-column"
                    data-testid="flow-node-bucket-services"
                    className="rounded-xl border border-[var(--border-strong)] bg-[var(--card)]/95 p-3 space-y-2"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="flex items-center gap-1.5 text-xs font-semibold text-[var(--text-primary)]">
                        <Layers className="h-3.5 w-3.5 text-[var(--accent)] shrink-0" />
                        Live System Services
                      </span>
                      <button
                        type="button"
                        onClick={() => navIfEnabled(servicesEnabled ? "services" : "settings")}
                        className="font-mono text-[10px] text-[var(--accent)] hover:underline"
                      >
                        {servicesEnabled
                          ? `${model.servicesRunningCount}/${model.servicesTotalCount} active →`
                          : "Enable in Settings →"}
                      </button>
                    </div>
                    {servicesEnabled && model.topServices.length > 0 ? (
                      <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
                        {model.topServices.map((svc) => (
                          <button
                            key={svc.unit}
                            type="button"
                            onClick={() => {
                              setSelectedServiceUnit(svc.unit);
                              setActiveSection("services");
                            }}
                            className="rounded border border-[var(--border)] bg-[var(--bg)] p-2 text-left text-[11px] hover:border-[var(--accent)]"
                          >
                            <div className="flex items-center justify-between gap-1">
                              <span className="font-mono font-semibold text-[var(--text-primary)] truncate">
                                {svc.unit.replace(/\.service$/, "")}
                              </span>
                              <span
                                className={`h-2 w-2 rounded-full shrink-0 ${
                                  svc.activeState === "failed"
                                    ? "bg-[var(--crit)]"
                                    : svc.activeState === "active"
                                      ? "bg-[var(--ok)]"
                                      : "bg-[var(--text-muted)]"
                                }`}
                              />
                            </div>
                            <div className="mt-0.5 font-mono text-[10px] text-[var(--text-secondary)] tabular-nums truncate">
                              {svc.cpuPercent != null ? `CPU ${svc.cpuPercent.toFixed(1)}%` : svc.subState}{" "}
                              {svc.memoryBytes != null ? `· ${formatBytes(svc.memoryBytes)}` : ""}
                            </div>
                          </button>
                        ))}
                      </div>
                    ) : (
                      <div className="rounded border border-dashed border-[var(--border)] bg-[var(--bg)] px-2.5 py-2 text-[11px] text-[var(--text-secondary)]">
                        {servicesEnabled
                          ? "No watched units added yet — add units in Services."
                          : "Service monitoring disabled — enable to map systemd unit CPU & RAM."}
                      </div>
                    )}
                  </div>

                  {/* Docker Bridge + Container Service Nodes */}
                  <div
                    data-flow-node-id="docker-cluster"
                    data-testid="flow-node-docker-cluster"
                    className="rounded-xl border border-[var(--topology-bridge-border)] bg-[var(--topology-bridge-soft)] p-3 space-y-2.5"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="flex items-center gap-1.5 text-xs font-semibold text-[var(--text-primary)]">
                        <Box className="h-4 w-4 text-[var(--topology-bridge)] shrink-0" />
                        Docker Service Mesh
                      </span>
                      <span className="font-mono text-[10px] text-[var(--text-secondary)]">
                        {model.docker0 ? "docker0" : "bridge"}
                      </span>
                    </div>

                    {model.docker0 ? (
                      <FlowNodeCard
                        nodeId={model.docker0.id}
                        title="docker0"
                        subtitle={model.docker0.cidr}
                        metrics={`${formatBytes(model.docker0.totalRxBytes)} / ${formatBytes(model.docker0.totalTxBytes)}`}
                        tone={model.docker0.up ? "bridge" : "down"}
                        statusBadge={{
                          level: model.docker0.up ? "ok" : "critical",
                          label: model.docker0.up ? "UP" : "DOWN",
                        }}
                        selected={selectedIfaceName === "docker0"}
                        onClick={() => toggleSelectIface("docker0")}
                      />
                    ) : (
                      <FlowNodeCard
                        nodeId="iface:docker0-absent"
                        title="docker0"
                        subtitle="Bridge not present in kernel"
                        tone="down"
                        statusBadge={{ level: "muted", label: "ABSENT" }}
                      />
                    )}

                    <FlowNodeCard
                      nodeId="docker-containers"
                      title="Docker Containers"
                      subtitle={
                        dockerEnabled
                          ? `${model.dockerRunningCount} running / ${model.dockerTotalCount} total`
                          : "Docker module disabled"
                      }
                      metrics={
                        dockerEnabled
                          ? model.topContainers
                              .slice(0, 2)
                              .map((c) => `${c.name} (${c.health ?? c.state})`)
                              .join(" · ") || "Click to inspect container logs"
                          : `${model.docker0?.attachedVethCount ?? 0} veth endpoints on host`
                      }
                      icon={<Radio className="h-3.5 w-3.5 text-[var(--topology-bridge)]" />}
                      tone={model.dockerRunningCount > 0 ? "bridge" : "neutral"}
                      onClick={() => {
                        if (dockerEnabled && model.topContainers[0]) {
                          setSelectedDockerContainerId(model.topContainers[0].id);
                          setActiveSection("docker");
                        } else {
                          navIfEnabled(dockerEnabled ? "docker" : "settings");
                        }
                      }}
                    />
                  </div>
                </div>
              </div>

              {/* Row 2: Traffic Summary + Sockets/Policy + Legend */}
              <div className="grid grid-cols-1 gap-3 lg:grid-cols-12 items-start pt-1">
                <div
                  data-testid="topology-traffic-summary"
                  className="lg:col-span-4 rounded-lg border border-[var(--border)] bg-[var(--card)] p-3 text-xs space-y-2"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="flex items-center gap-1.5 font-semibold text-[var(--text-primary)]">
                      <BarChart3 className="h-3.5 w-3.5 text-[var(--accent)]" />
                      Traffic Summary
                    </span>
                    <div className="flex items-center gap-1.5">
                      <span className="font-mono text-[10px] text-[var(--accent)] truncate max-w-36">
                        {activeSummary.label}
                      </span>
                      {selectedIfaceName && (
                        <button
                          type="button"
                          onClick={() => setSelectedIfaceName(null)}
                          className="rounded border border-[var(--border)] px-1 text-[10px] text-[var(--text-secondary)] hover:bg-[var(--card-hover)]"
                          title="Reset summary to aggregate uplinks"
                        >
                          <RotateCcw className="inline h-2.5 w-2.5" />
                        </button>
                      )}
                    </div>
                  </div>
                  <div className="space-y-1 font-mono text-[11px] tabular-nums">
                    <div className="flex justify-between gap-2">
                      <span className="text-[var(--text-secondary)]">RX / TX Rate</span>
                      <span className="text-[var(--text-primary)]">
                        {formatBytesPerSec(activeSummary.rxRateBps)} /{" "}
                        {formatBytesPerSec(activeSummary.txRateBps)}
                      </span>
                    </div>
                    <div className="flex justify-between gap-2">
                      <span className="text-[var(--text-secondary)]">Total RX / TX</span>
                      <span className="text-[var(--text-primary)]">
                        {formatBytes(activeSummary.totalRxBytes)} /{" "}
                        {formatBytes(activeSummary.totalTxBytes)}
                      </span>
                    </div>
                    <div className="flex justify-between gap-2">
                      <span className="text-[var(--text-secondary)]">Errors / Drops</span>
                      <span
                        className={
                          activeSummary.errors > 0 || activeSummary.drops > 0
                            ? "text-[var(--warn)]"
                            : "text-[var(--text-primary)]"
                        }
                      >
                        {activeSummary.errors} / {activeSummary.drops}
                      </span>
                    </div>
                  </div>
                </div>

                <div className="lg:col-span-4 grid grid-cols-1 gap-2.5 sm:grid-cols-2 items-start">
                  <FlowNodeCard
                    nodeId="bucket-apps"
                    title="Host Listeners"
                    subtitle={
                      model.listeningTcpCount != null
                        ? `${model.listeningTcpCount} TCP · ${model.listeningUdpCount ?? 0} UDP`
                        : `${model.topProcessCount} processes`
                    }
                    metrics={`${model.topProcessCount} OS processes`}
                    icon={<AppWindow className="h-3.5 w-3.5 text-[var(--topology-bridge)]" />}
                    tone="bridge"
                    onClick={() => navIfEnabled("system")}
                  />

                  <FlowNodeCard
                    nodeId="bucket-firewall"
                    title="Policy & Routes"
                    subtitle={
                      firewallEnabled
                        ? `${model.firewallBlocked24h} blocked (24h)`
                        : "Firewall off"
                    }
                    metrics={`${model.routes.length} routes · ${
                      model.firewallReadOnly ? "Read-only" : "Custom"
                    }`}
                    icon={<ShieldCheck className="h-3.5 w-3.5 text-[var(--ok)]" />}
                    tone="ok"
                    onClick={() =>
                      firewallEnabled ? setNetworkingTab("firewall") : setRoutesOpen((v) => !v)
                    }
                  />
                </div>

                <div className="lg:col-span-4">
                  <FlowLegendBar
                    showDownBridges={showDownBridges}
                    onShowDownBridgesChange={setShowDownBridges}
                    hideVeth={hideVeth}
                    onHideVethChange={setHideVeth}
                    animatePulse={animatePulse}
                    onAnimatePulseChange={setAnimatePulse}
                    routeCount={model.routes.length}
                    routesOpen={routesOpen}
                    onToggleRoutes={() => {
                      setSelectedIfaceName(null);
                      setRoutesOpen((v) => !v);
                    }}
                  />
                </div>
              </div>
            </div>
          </div>

          <InterfaceInspectorDrawer
            iface={selectedIface}
            routes={model.routes}
            showAllRoutes={routesOpen}
            onClose={() => {
              setSelectedIfaceName(null);
              setRoutesOpen(false);
            }}
            onNavigate={(target) => {
              if (target === "firewall") {
                setNetworkingTab("firewall");
                setActiveSection("network");
              } else {
                navIfEnabled(target);
              }
            }}
          />
        </CardContent>
      )}
    </Card>
  );
}

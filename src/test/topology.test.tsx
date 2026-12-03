import { beforeEach, describe, expect, it } from "vitest";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { NetworkFlowDiagram } from "@/components/network/NetworkFlowDiagram";
import { buildNetworkTopologyModel } from "@/lib/networkTopology";
import { DEFAULT_FEATURES, useFeatureStore } from "@/store/useFeatureStore";
import { useSentinelStore } from "@/store/useSentinelStore";
import type { NetworkSnapshot } from "@/types/telemetry";

const SAMPLE_NETWORK: NetworkSnapshot = {
  timestamp: "2026-12-03T14:00:00Z",
  defaultGateway: "192.168.29.1",
  defaultInterface: "wlo1",
  nmConnectivity: "full",
  listeningTcpCount: 14,
  listeningUdpCount: 8,
  wifi: {
    available: true,
    connected: true,
    interface: "wlo1",
    ssid: "OfficeWifi",
    bssid: null,
    frequencyMhz: 2422,
    channel: 3,
    signalDbm: -62,
    signalQualityPct: 75,
    noiseDbm: null,
    rxBitrateMbps: 144,
    txBitrateMbps: 130,
    txRetries: 0,
    linkState: "Connected",
  },
  vpnConnections: [
    {
      name: "corp-vpn",
      provider: "OpenVPN3",
      state: "Connected",
      interface: "tun0",
      localIp: "192.168.15.38/30",
      remoteIp: null,
      serviceUnit: "openvpn3-session@corp-vpn.service",
      details: "connected",
    },
  ],
  pingStats: [
    {
      target: "1.1.1.1",
      transmitted: 2,
      received: 2,
      packetLossPct: 0,
      avgLatencyMs: 11.2,
      minLatencyMs: 10.8,
      maxLatencyMs: 11.6,
    },
  ],
  routes: [
    { destination: "default", gateway: "192.168.29.1", interface: "wlo1", metric: 600 },
    { destination: "172.19.0.0/16", gateway: null, interface: "br-b2cebbe55210", metric: null },
    { destination: "172.17.0.0/16", gateway: null, interface: "docker0", metric: null },
  ],
  interfaces: [
    {
      name: "wlo1",
      operState: "up",
      mac: "aa:bb:cc:dd:ee:01",
      ipv4Addrs: ["192.168.29.250/24"],
      ipv6Addrs: [],
      mtu: 1500,
      isWireless: true,
      isVpn: false,
      kind: "wifi",
      master: null,
      rxBytes: 484 * 1024 * 1024,
      txBytes: 725 * 1024 * 1024,
      rxPackets: 1000,
      txPackets: 900,
      rxErrors: 0,
      txErrors: 0,
      rxDrops: 106,
      txDrops: 0,
      rxRateBps: 36 * 1024,
      txRateBps: 34 * 1024,
    },
    {
      name: "tun0",
      operState: "up",
      mac: null,
      ipv4Addrs: ["192.168.15.38/30"],
      ipv6Addrs: [],
      mtu: 1500,
      isWireless: false,
      isVpn: true,
      kind: "vpn",
      master: null,
      rxBytes: 20480,
      txBytes: 10240,
      rxPackets: 100,
      txPackets: 80,
      rxErrors: 0,
      txErrors: 0,
      rxDrops: 0,
      txDrops: 0,
      rxRateBps: 1024,
      txRateBps: 512,
    },
    {
      name: "lo",
      operState: "up",
      mac: null,
      ipv4Addrs: ["127.0.0.1/8"],
      ipv6Addrs: ["::1/128"],
      mtu: 65536,
      isWireless: false,
      isVpn: false,
      kind: "loopback",
      master: null,
      rxBytes: 4096,
      txBytes: 4096,
      rxPackets: 20,
      txPackets: 20,
      rxErrors: 0,
      txErrors: 0,
      rxDrops: 0,
      txDrops: 0,
      rxRateBps: 5900,
      txRateBps: 5900,
    },
    {
      name: "br-b2cebbe55210",
      operState: "up",
      mac: "02:42:00:00:00:01",
      ipv4Addrs: ["172.19.0.1/16"],
      ipv6Addrs: [],
      mtu: 1500,
      isWireless: false,
      isVpn: false,
      kind: "bridge",
      master: null,
      rxBytes: 5 * 1024 * 1024,
      txBytes: 2 * 1024 * 1024,
      rxPackets: 500,
      txPackets: 400,
      rxErrors: 0,
      txErrors: 0,
      rxDrops: 0,
      txDrops: 0,
      rxRateBps: 0,
      txRateBps: 0,
    },
    {
      name: "br-cb28d71891ee",
      operState: "down",
      mac: "02:42:00:00:00:02",
      ipv4Addrs: ["172.18.0.1/16"],
      ipv6Addrs: [],
      mtu: 1500,
      isWireless: false,
      isVpn: false,
      kind: "bridge",
      master: null,
      rxBytes: 0,
      txBytes: 0,
      rxPackets: 0,
      txPackets: 0,
      rxErrors: 0,
      txErrors: 0,
      rxDrops: 0,
      txDrops: 0,
      rxRateBps: 0,
      txRateBps: 0,
    },
    {
      name: "docker0",
      operState: "down",
      mac: "02:42:00:00:00:03",
      ipv4Addrs: ["172.17.0.1/16"],
      ipv6Addrs: [],
      mtu: 1500,
      isWireless: false,
      isVpn: false,
      kind: "bridge",
      master: null,
      rxBytes: 1945,
      txBytes: 9113,
      rxPackets: 10,
      txPackets: 15,
      rxErrors: 0,
      txErrors: 0,
      rxDrops: 0,
      txDrops: 0,
      rxRateBps: 0,
      txRateBps: 0,
    },
    {
      name: "veth8f92a",
      operState: "up",
      mac: null,
      ipv4Addrs: [],
      ipv6Addrs: [],
      mtu: 1500,
      isWireless: false,
      isVpn: false,
      kind: "veth",
      master: "br-b2cebbe55210",
      rxBytes: 100,
      txBytes: 100,
      rxPackets: 1,
      txPackets: 1,
      rxErrors: 0,
      txErrors: 0,
      rxDrops: 0,
      txDrops: 0,
      rxRateBps: 0,
      txRateBps: 0,
    },
  ],
};

describe("Phase 19 Network Flow & Topology Diagram", () => {
  beforeEach(() => {
    useFeatureStore.setState({ features: DEFAULT_FEATURES.map((f) => ({ ...f })) });
    useSentinelStore.setState({
      theme: "blue",
      system: null,
      network: SAMPLE_NETWORK,
      vpnSessions: [],
      services: [],
      firewallStatus: null,
      dockerContainers: [],
    });
  });

  it("classifies uplinks, OpenVPN3 tunnel, loopback, UP/DOWN bridges, docker0, and traffic summary cleanly", () => {
    const model = buildNetworkTopologyModel({
      system: null,
      network: SAMPLE_NETWORK,
      vpnSessions: [],
      services: [],
      firewallStatus: null,
      dockerContainers: [],
      dockerEnabled: false,
      filters: { showDownBridges: true, hideVeth: true },
    });

    expect(model.primaryUplink?.name).toBe("wlo1");
    expect(model.vpnNodes).toHaveLength(1);
    expect(model.vpnNodes[0].isOpenVpn3).toBe(true);
    expect(model.loopback?.name).toBe("lo");
    expect(model.bridges.map((b) => b.name)).toEqual(["br-b2cebbe55210", "br-cb28d71891ee"]);
    expect(model.bridges[0].attachedVethCount).toBe(1);
    expect(model.docker0?.name).toBe("docker0");
    expect(model.hiddenVethCount).toBe(1);
    expect(model.defaultSummary.drops).toBe(106);
  });

  it("renders interactive flow nodes, inspector drawer, kernel routes, and Docker feature gating", () => {
    render(<NetworkFlowDiagram />);

    expect(screen.getByTestId("network-flow-diagram")).toBeInTheDocument();
    expect(screen.getByTestId("flow-node-iface:wlo1")).toBeInTheDocument();
    expect(screen.getByTestId("flow-node-vpn:corp-vpn")).toBeInTheDocument();
    expect(screen.getByTestId("flow-node-iface:lo")).toBeInTheDocument();
    expect(screen.getByTestId("flow-node-iface:br-b2cebbe55210")).toBeInTheDocument();
    expect(screen.getByTestId("flow-node-iface:docker0")).toBeInTheDocument();

    // Docker disabled -> kernel bridge data visible without leaking container details
    expect(screen.getByTestId("flow-node-docker-containers")).toHaveTextContent(
      /Docker module disabled/i
    );
    expect(screen.getByTestId("flow-node-bucket-apps")).toHaveTextContent("14 TCP · 8 UDP");

    // Click bridge node -> updates Traffic Summary and opens Inspector with matching route
    fireEvent.click(screen.getByTestId("flow-node-iface:br-b2cebbe55210"));
    const drawer = screen.getByTestId("topology-inspector-drawer");
    expect(within(drawer).getByText("br-b2cebbe55210")).toBeInTheDocument();
    expect(within(drawer).getByText("172.19.0.0/16")).toBeInTheDocument();
    expect(screen.getByTestId("topology-traffic-summary")).toHaveTextContent("br-b2cebbe55210");

    // Click Routes toggle -> displays main IPv4 routes table
    fireEvent.click(screen.getByTestId("toggle-kernel-routes-btn"));
    expect(screen.getByTestId("topology-inspector-drawer")).toHaveTextContent(
      "Kernel IPv4 Routing Table (3)"
    );
    expect(screen.getByTestId("flow-node-bucket-services")).toBeInTheDocument();
  });
});

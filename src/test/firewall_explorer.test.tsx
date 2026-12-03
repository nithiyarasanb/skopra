import { beforeEach, describe, expect, it } from "vitest";
import { act, fireEvent, render, screen } from "@testing-library/react";
import { FirewallPage } from "@/pages/FirewallPage";
import { IpLookupDrawer } from "@/components/firewall/IpLookupDrawer";
import { DEFAULT_FEATURES, useFeatureStore } from "@/store/useFeatureStore";
import { useSkopraStore } from "@/store/useSkopraStore";

describe("Grafana-Style Firewall Explorer & IP Lookup", () => {
  beforeEach(() => {
    useFeatureStore.setState({ features: DEFAULT_FEATURES.map((f) => ({ ...f })) });
    useSkopraStore.setState({
      firewallQuery: '{action="BLOCK"}',
      firewallQueryHours: 24,
      firewallQueryLoading: false,
      ipLookupTarget: null,
      ipLookupResult: null,
      firewallStatus: {
        ufwInstalled: true,
        nftInstalled: true,
        ufwActive: true,
        logPath: "/var/log/ufw.log",
        logReadable: true,
        permissionError: null,
        readOnlyMode: true,
        events24h: 12,
        blocked24h: 10,
        allowed24h: 2,
        activeBurstIps: ["185.220.101.4"],
      },
      firewallIpSummaries: [
        {
          sourceIp: "185.220.101.4",
          totalEvents: 10,
          blockCount: 10,
          allowCount: 0,
          topDestPorts: [22],
          interfaces: ["eth0"],
          firstSeen: new Date().toISOString(),
          lastSeen: new Date().toISOString(),
          isBurst: true,
        },
      ],
      firewallQueryResult: {
        totalMatched: 10,
        normalizedQuery: '{action="BLOCK"}',
        queryError: null,
        histogram: [
          {
            timestamp: new Date().toISOString(),
            total: 10,
            block: 10,
            allow: 0,
            audit: 0,
          },
        ],
        facets: {
          actions: [{ value: "BLOCK", count: 10, label: null }],
          protocols: [{ value: "TCP", count: 10, label: null }],
          destPorts: [{ value: "22", count: 10, label: null }],
          sourceIps: [{ value: "185.220.101.4", count: 10, label: null }],
          countries: [{ value: "DE", count: 10, label: null }],
          asns: [{ value: "205100", count: 10, label: null }],
          interfaces: [{ value: "eth0", count: 10, label: null }],
          tcpFlags: [{ value: "SYN", count: 10, label: null }],
        },
        events: [
          {
            id: 1,
            timestamp: new Date().toISOString(),
            action: "BLOCK",
            sourceIp: "185.220.101.4",
            destIp: "10.0.0.5",
            sourcePort: 54321,
            destPort: 22,
            protocol: "TCP",
            interfaceIn: "eth0",
            interfaceOut: null,
            mac: null,
            rulePrefix: "UFW BLOCK",
            sourceKind: "ufw.log",
            repeatCount: 10,
            rawSummary: "BLOCK TCP 185.220.101.4:54321 -> 10.0.0.5:22",
            rawLine: "kernel: [UFW BLOCK] IN=eth0 SRC=185.220.101.4 DST=10.0.0.5 PROTO=TCP DPT=22 SYN",
            tcpFlags: "SYN",
            srcIsPrivate: false,
            srcCountryCode: "DE",
            srcAsn: "205100",
            srcOrg: "F3 Netze e.V.",
            fields: { DPT: "22", SYN: "1" },
          },
        ],
      },
    });
  });

  it("renders LogQL query bar, facets rail, expandable packet fields, and IP lookup drawer", () => {
    render(
      <>
        <FirewallPage />
        <IpLookupDrawer />
      </>
    );

    expect(screen.getByTestId("firewall-query-bar")).toBeInTheDocument();
    expect(screen.getByTestId("firewall-facets-rail")).toBeInTheDocument();
    expect(screen.getByTestId("firewall-matched-count")).toHaveTextContent("10 matched events");

    // Append facet filter from rail
    fireEvent.click(screen.getByRole("button", { name: "Include dpt 22" }));
    expect(useSkopraStore.getState().firewallQuery).toContain('dpt="22"');

    // Expand detected fields & raw kernel line
    fireEvent.click(screen.getByRole("button", { name: "Toggle packet fields" }));
    expect(screen.getByText(/Raw Kernel \/ UFW Log Line/i)).toBeInTheDocument();

    // Populate IP lookup drawer result cleanly
    act(() => {
      useSkopraStore.setState({
        ipLookupTarget: "185.220.101.4",
        ipLookupLoading: false,
        ipLookupResult: {
          ip: "185.220.101.4",
          ipVersion: 4,
          isPrivate: false,
          scope: "Public",
          rdns: "exit.example.de",
          asn: "AS205100",
          org: "F3 Netze e.V.",
          isp: "F3 Netze e.V.",
          countryCode: "DE",
          country: "Germany",
          region: "Berlin",
          city: "Berlin",
          cidr: "185.220.101.0/24",
          source: "cymru-dns+ptr",
          lookedUpAt: new Date().toISOString(),
          expiresAt: new Date().toISOString(),
        },
      });
    });

    expect(screen.getByTestId("ip-lookup-drawer")).toBeInTheDocument();
    expect(screen.getByText("exit.example.de")).toBeInTheDocument();
    expect(screen.getAllByText("AS205100").length).toBeGreaterThanOrEqual(1);
  });
});

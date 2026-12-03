import { beforeEach, describe, expect, it } from "vitest";
import { act, fireEvent, render, screen, within } from "@testing-library/react";
import App from "@/App";
import { formatBytes, formatBytesPerSec, formatDuration } from "@/lib/utils";
import { THEME_STORAGE_KEY } from "@/lib/themes";
import { useSkopraStore } from "@/store/useSkopraStore";

describe("format utilities", () => {
  it("formats byte sizes and rates accurately", () => {
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(1024)).toBe("1.0 KiB");
    expect(formatBytes(5 * 1024 * 1024)).toBe("5.0 MiB");
    expect(formatBytesPerSec(2048)).toBe("2.0 KiB/s");
    expect(formatDuration(3661)).toBe("1h 1m 1s");
  });
});

describe("Skopra App & Themes", () => {
  beforeEach(() => {
    localStorage.clear();
    document.documentElement.setAttribute("data-theme", "blue");
    useSkopraStore.setState({
      activeSection: "overview",
      theme: "blue",
      matrixRainEnabled: false,
      openVpn3AuthPrompt: null,
      network: null,
    });
  });

  it("renders sidebar navigation and switches views via click and keyboard shortcuts", () => {
    render(<App />);

    expect(screen.getByText("SKOPRA")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Overview/i })).toBeInTheDocument();

    const nav = screen.getByRole("navigation", { name: "Primary navigation" });
    fireEvent.click(within(nav).getByRole("button", { name: /Networking/i }));
    expect(screen.getByTestId("networking-tab-vpn")).toBeInTheDocument();

    fireEvent.click(screen.getByTestId("networking-tab-firewall"));
    expect(
      screen.getByTestId("firewall-query-bar")
    ).toBeInTheDocument();

    fireEvent.keyDown(window, { key: "6" });
    expect(screen.getByTestId("journal-scope-user")).toBeInTheDocument();

    fireEvent.keyDown(window, { key: "8" });
    expect(screen.getByTestId("features-settings-card")).toBeInTheDocument();
    expect(screen.getByTestId("notifications-settings-card")).toBeInTheDocument();
    expect(screen.getByTestId("author-license-section")).toBeInTheDocument();
  });

  it("switches between blue, orange, and matrix themes, persists to localStorage, and adapts OpenVPN3 badges", () => {
    useSkopraStore.setState({
      activeSection: "network",
      network: {
        timestamp: new Date().toISOString(),
        defaultGateway: "192.168.29.1",
        defaultInterface: "wlo1",
        nmConnectivity: "full",
        interfaces: [
          {
            name: "tun0",
            operState: "up",
            mac: null,
            ipv4Addrs: ["192.168.15.6/30"],
            ipv6Addrs: [],
            mtu: 1500,
            isWireless: false,
            isVpn: true,
            rxBytes: 1024,
            txBytes: 512,
            rxPackets: 10,
            txPackets: 8,
            rxErrors: 0,
            txErrors: 0,
            rxDrops: 0,
            txDrops: 0,
            rxRateBps: 100,
            txRateBps: 50,
          },
        ],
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
            name: "TIBLE-NEW",
            provider: "OpenVPN3",
            state: "Connected",
            interface: "tun0",
            localIp: "192.168.15.6/30",
            remoteIp: null,
            serviceUnit: "openvpn3-session@TIBLE-NEW.service",
            details: "systemd active/running · OpenVPN3 v27.1",
          },
        ],
        pingStats: [],
      },
      openVpn3AuthPrompt: {
        sessionPath: "/net/openvpn/v3/sessions/test1",
        configName: "TIBLE-NEW",
        authKind: "oauth_url",
        authUrl: "https://openvpn2-auth-oauth2.tible.com/oauth2/start?state=xyz",
        message: "Complete OAuth2 authentication in your browser to activate the OpenVPN3 tunnel.",
        timestamp: new Date().toISOString(),
      },
    });

    const { container } = render(<App />);

    // Default blue theme uses solid orange OpenVPN3 identity badge
    expect(document.documentElement.getAttribute("data-theme")).toBe("blue");
    expect(container.querySelector('[data-ovpn3-badge="solid"]')).not.toBeNull();
    expect(screen.getByTestId("openvpn3-oauth-banner")).toBeInTheDocument();

    // Switch to orange theme -> OpenVPN3 provider badge becomes outlined
    act(() => {
      useSkopraStore.getState().setTheme("orange");
    });
    expect(document.documentElement.getAttribute("data-theme")).toBe("orange");
    expect(localStorage.getItem(THEME_STORAGE_KEY)).toBe("orange");
    expect(container.querySelector('[data-ovpn3-badge="outlined"]')).not.toBeNull();

    // Switch to matrix theme -> solid orange identity badge restored; rain off by default
    act(() => {
      useSkopraStore.getState().setTheme("matrix");
    });
    expect(document.documentElement.getAttribute("data-theme")).toBe("matrix");
    expect(container.querySelector('[data-ovpn3-badge="solid"]')).not.toBeNull();
    expect(screen.queryByTestId("matrix-rain-canvas")).toBeNull();

    // Enable matrix digital rain
    act(() => {
      useSkopraStore.getState().setMatrixRainEnabled(true);
    });
    expect(screen.getByTestId("matrix-rain-canvas")).toBeInTheDocument();
  });

  it("renders Smooth (Skopra Dark/Light) & Classic (Blue/Orange/Matrix) theme preset cards", () => {
    useSkopraStore.setState({ activeSection: "settings" });
    render(<App />);

    const skopraDarkCard = screen.getByTestId("theme-card-skopra-dark");
    const skopraLightCard = screen.getByTestId("theme-card-skopra-light");
    const blueCard = screen.getByTestId("theme-card-blue");
    const orangeCard = screen.getByTestId("theme-card-orange");
    const matrixCard = screen.getByTestId("theme-card-matrix");
    expect(skopraDarkCard).toBeInTheDocument();
    expect(skopraLightCard).toBeInTheDocument();
    expect(blueCard).toBeInTheDocument();
    expect(orangeCard).toBeInTheDocument();
    expect(matrixCard).toBeInTheDocument();

    fireEvent.click(skopraLightCard);
    expect(document.documentElement.getAttribute("data-theme")).toBe("skopra-light");

    fireEvent.click(matrixCard);
    expect(document.documentElement.getAttribute("data-theme")).toBe("matrix");
    expect(localStorage.getItem(THEME_STORAGE_KEY)).toBe("matrix");
  });
});

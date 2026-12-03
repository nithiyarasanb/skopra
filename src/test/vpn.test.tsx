import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import { NetworkVpnPage } from "@/pages/NetworkVpnPage";
import { useAuthStore } from "@/store/useAuthStore";
import { DEFAULT_FEATURES, useFeatureStore } from "@/store/useFeatureStore";
import { useSentinelStore } from "@/store/useSentinelStore";

describe("Phase 13 OpenVPN3 Connect / Disconnect / Cancel UI", () => {
  beforeEach(() => {
    useAuthStore.setState({ status: "unlocked", loading: false });
    useFeatureStore.setState({
      features: DEFAULT_FEATURES.map((f) =>
        f.id === "vpnManager" ? { ...f, enabled: true } : { ...f }
      ),
    });
    useSentinelStore.setState({
      theme: "blue",
      network: null,
      networkEvents: [],
      openVpn3AuthPrompt: null,
      openVpn3Profiles: [
        {
          name: "corp-vpn",
          dbusPath: "/net/openvpn/v3/configuration/1",
          persistent: true,
          activeState: "disconnected",
          activeSessionPath: null,
          serviceUnit: null,
          managedBy: "user-dbus",
          details: "user config",
        },
        {
          name: "prod-vpn",
          dbusPath: "/net/openvpn/v3/configuration/2",
          persistent: true,
          activeState: "connected",
          activeSessionPath: "/net/openvpn/v3/sessions/2",
          serviceUnit: "openvpn3-session@prod-vpn.service",
          managedBy: "user-dbus",
          details: "connected",
        },
      ],
      vpnSessions: [
        {
          profile: "prod-vpn",
          configPath: "/net/openvpn/v3/configuration/2",
          sessionPath: "/net/openvpn/v3/sessions/2",
          state: "awaiting-auth",
          since: null,
          connectedSecs: null,
          interface: null,
          localIp: null,
          remoteIp: null,
          bytesIn: 0,
          bytesOut: 0,
          message: "Complete OAuth2 login in your browser",
          timeoutRemainingSecs: 95,
          oauthPending: true,
        },
      ],
      vpnEvents: [
        {
          id: 1,
          timestamp: new Date().toISOString(),
          profile: "prod-vpn",
          action: "connect",
          outcome: "awaiting-auth",
          detail: "OAuth2 step issued",
        },
      ],
    });
  });

  it("renders per-profile Connect / Cancel / OAuth step and audited VPN history", () => {
    const cancelMock = vi.fn().mockResolvedValue(undefined);
    useSentinelStore.setState({ cancelVpnConnect: cancelMock });

    render(<NetworkVpnPage />);

    expect(screen.getByTestId("vpn-connect-corp-vpn")).toBeInTheDocument();
    expect(screen.getByTestId("vpn-cancel-prod-vpn")).toBeInTheDocument();
    expect(screen.getByTestId("vpn-oauth-step-prod-vpn")).toBeInTheDocument();
    expect(screen.getByText(/Times out in 01:35/i)).toBeInTheDocument();
    expect(screen.getByTestId("vpn-history-list")).toHaveTextContent("OAuth2 step issued");

    fireEvent.click(screen.getByTestId("vpn-cancel-prod-vpn"));
    expect(cancelMock).toHaveBeenCalledWith("prod-vpn");
  });
});

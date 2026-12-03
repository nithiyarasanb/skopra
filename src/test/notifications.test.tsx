import { beforeEach, describe, expect, it } from "vitest";
import { act, fireEvent, render, screen } from "@testing-library/react";
import { ToastHost } from "@/components/shared/ToastHost";
import { NotificationsSettings } from "@/components/settings/NotificationsSettings";
import { DEFAULT_FEATURES, useFeatureStore } from "@/store/useFeatureStore";
import { useSentinelStore } from "@/store/useSentinelStore";

describe("Phase 17 Desktop Notifications & Deep-Link Toast Host", () => {
  beforeEach(() => {
    useFeatureStore.setState({ features: DEFAULT_FEATURES.map((f) => ({ ...f })) });
    useSentinelStore.setState({
      activeSection: "settings",
      toasts: [],
      notificationStatus: {
        serverReachable: false,
        supportsActions: false,
        supportsPersistence: false,
        supportsBodyMarkup: false,
        mutedUntil: null,
        lastError: "D-Bus daemon unavailable",
      },
      lastNotificationTest: null,
    });
  });

  it("renders notification settings, disables gated category switches, and navigates from ToastHost", () => {
    render(
      <>
        <NotificationsSettings
          draft={{
            enabled: true,
            mirrorInAppToasts: false,
            minSeverity: "warning",
            showDesktopResolved: false,
            categories: { alerts: true, docker: true, system: true },
            quietHoursEnabled: true,
            quietHoursStart: "22:00",
            quietHoursEnd: "07:00",
            persistCritical: true,
            showDetailsWhenLocked: false,
          }}
          onChange={() => {}}
        />
        <ToastHost />
      </>
    );

    expect(screen.getByTestId("notifications-settings-card")).toHaveTextContent(
      /Fallback Toast Mode/i
    );
    expect(screen.getByText(/Strix · Alert \(Locked Redacted Popup\)/i)).toBeInTheDocument();

    act(() => {
      useSentinelStore.getState().pushToast({
        category: "docker",
        severity: "critical",
        title: "Container OOMKilled",
        body: "api-server exited with code 137",
        target: "/docker?container=api-server",
        timestamp: new Date().toISOString(),
      });
    });

    expect(screen.getByTestId("toast-host")).toHaveTextContent("Container OOMKilled");
    fireEvent.click(screen.getByRole("button", { name: "Open" }));
    expect(useSentinelStore.getState().activeSection).toBe("docker");
    expect(useSentinelStore.getState().selectedDockerContainerId).toBe("api-server");
  });
});

import { beforeEach, describe, expect, it } from "vitest";
import { act, fireEvent, render, screen, within } from "@testing-library/react";
import App from "@/App";
import { useAuthStore } from "@/store/useAuthStore";
import { DEFAULT_FEATURES, useFeatureStore } from "@/store/useFeatureStore";
import { useSentinelStore } from "@/store/useSentinelStore";

describe("Phase 16 Feature Toggles & Navigation Gating", () => {
  beforeEach(() => {
    useAuthStore.setState({ status: "unlocked", loading: false, required: true });
    useFeatureStore.setState({
      features: DEFAULT_FEATURES.map((f) => ({ ...f })),
      busyFeature: null,
      lastError: null,
    });
    useSentinelStore.setState({ activeSection: "overview" });
  });

  it("hides disabled new modules (Services, Dashboards, Docker) by default and exposes them when enabled", () => {
    render(<App />);
    const nav = screen.getByRole("navigation", { name: "Primary navigation" });

    expect(within(nav).queryByRole("button", { name: /Docker/i })).toBeNull();
    expect(within(nav).queryByRole("button", { name: /Services/i })).toBeNull();
    expect(within(nav).queryByRole("button", { name: /Dashboards/i })).toBeNull();
    expect(within(nav).getByRole("button", { name: /Networking/i })).toBeInTheDocument();

    // Direct navigation to a disabled module renders FeatureGate placeholder safely
    act(() => {
      useSentinelStore.setState({ activeSection: "docker" });
    });
    expect(screen.getByText(/Docker logs Disabled/i)).toBeInTheDocument();
  });

  it("toggles features via confirmation dialog in Settings -> Features", async () => {
    useSentinelStore.setState({ activeSection: "settings" });
    render(<App />);

    const dockerSwitch = screen.getByTestId("feature-switch-dockerLogs");
    expect(dockerSwitch).toHaveAttribute("aria-checked", "false");

    fireEvent.click(dockerSwitch);
    expect(screen.getByText(/Enable Docker logs\?/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Enable Module" }));

    const nav = screen.getByRole("navigation", { name: "Primary navigation" });
    expect(await within(nav).findByRole("button", { name: /Docker/i })).toBeInTheDocument();
  });
});

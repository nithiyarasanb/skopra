import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen } from "@testing-library/react";
import App from "@/App";
import { useAuthStore } from "@/store/useAuthStore";
import { DEFAULT_FEATURES, useFeatureStore } from "@/store/useFeatureStore";
import { useSentinelStore } from "@/store/useSentinelStore";
import { useDockerLogStore } from "@/store/useDockerLogStore";

describe("Phase 14 AuthGate & Lock Screen", () => {
  beforeEach(() => {
    useFeatureStore.setState({ features: DEFAULT_FEATURES });
    useSentinelStore.setState({ activeSection: "overview" });
    useAuthStore.setState({
      status: "unlocked",
      required: true,
      idleLockMinutes: 10,
      retryAfterSecs: 0,
      loading: false,
      busy: false,
      error: null,
    });
  });

  afterEach(() => {
    vi.useRealTimers();
    useAuthStore.setState({
      status: "unlocked",
      retryAfterSecs: 0,
      error: null,
      loading: false,
    });
  });

  it("renders SetPasswordForm when unset and enforces 12-char password requirement", () => {
    useAuthStore.setState({ status: "unset" });
    render(<App />);

    expect(screen.getByTestId("set-password-form")).toBeInTheDocument();
    expect(screen.getByText("Too short")).toBeInTheDocument();

    const submit = screen.getByRole("button", { name: /Set Password & Unlock/i });
    expect(submit).toBeDisabled();

    fireEvent.change(screen.getByLabelText("New Password"), {
      target: { value: "Str0ng!StrixPass99" },
    });
    expect(screen.getByText("Strong")).toBeInTheDocument();
    expect(submit).not.toBeDisabled();
  });

  it("renders LockScreen when locked, blocks telemetry views, shows backoff countdown, and toggles mask", () => {
    useAuthStore.setState({ status: "locked", retryAfterSecs: 14, error: "invalid password" });
    render(<App />);

    expect(screen.getByTestId("login-form")).toBeInTheDocument();
    expect(screen.queryByRole("navigation", { name: "Primary navigation" })).toBeNull();
    expect(screen.getByTestId("auth-backoff-banner")).toHaveTextContent("00:14 (14s)");

    const pwInput = screen.getByLabelText("Password") as HTMLInputElement;
    expect(pwInput.type).toBe("password");
    fireEvent.click(screen.getByLabelText("Toggle password visibility"));
    expect(pwInput.type).toBe("text");
  });

  it("locks console on Ctrl+L and clears sensitive buffers", async () => {
    useDockerLogStore.setState({
      tabs: [
        {
          containerId: "c1",
          containerName: "api",
          lines: [{ stream: "stdout", timestamp: null, text: "secret", level: "info", truncated: false }],
          droppedCount: 0,
          paused: false,
          streaming: true,
          streamEnded: false,
          endReason: null,
          tail: 200,
          since: "",
          regexFilter: "",
          showStdout: true,
          showStderr: true,
          showTimestamps: true,
          autoScroll: true,
          wrapLines: false,
          jsonExpand: false,
        },
      ],
      activeContainerId: "c1",
    });

    render(<App />);
    await act(async () => {});
    expect(screen.getByRole("navigation", { name: "Primary navigation" })).toBeInTheDocument();

    await act(async () => {
      fireEvent.keyDown(window, { key: "l", ctrlKey: true });
    });

    expect(useAuthStore.getState().status).toBe("locked");
    expect(useDockerLogStore.getState().tabs).toHaveLength(0);
    expect(screen.getByTestId("login-form")).toBeInTheDocument();
  });
});

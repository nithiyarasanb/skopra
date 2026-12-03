import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import { LogsPage } from "@/pages/LogsPage";
import { useSentinelStore } from "@/store/useSentinelStore";

describe("User-Based Journal Logs Filtering & Scopes", () => {
  beforeEach(() => {
    useSentinelStore.setState({
      journalRetention: {
        diskUsage: "120M",
        configuredMaxUse: "500M",
        configuredMaxFileSec: null,
        configPath: "/etc/systemd/journald.conf",
        permissionError: null,
      },
      journalEntries: [
        {
          cursor: "c1",
          timestamp: new Date().toISOString(),
          unit: "ssh.service",
          syslogIdentifier: "sshd",
          priority: 4,
          severity: "warning",
          category: "Auth",
          hostname: "strix-host",
          message: "System SSH auth warning",
          pid: 101,
          uid: 0,
          username: "root",
          scope: "system",
        },
        {
          cursor: "c2",
          timestamp: new Date().toISOString(),
          unit: "pipewire.service",
          syslogIdentifier: "pipewire",
          priority: 6,
          severity: "info",
          category: "Application",
          hostname: "strix-host",
          message: "User audio session active",
          pid: 2044,
          uid: 1000,
          username: "pepper",
          scope: "user",
        },
      ],
    });
  });

  it("filters user vs system journal scopes and invokes query with UID/scope parameters", () => {
    const fetchMock = vi.fn().mockResolvedValue(undefined);
    useSentinelStore.setState({ fetchJournalLogs: fetchMock });

    render(<LogsPage />);

    expect(screen.getByText(/System SSH auth warning/i)).toBeInTheDocument();
    expect(screen.getByText(/User audio session active/i)).toBeInTheDocument();

    fireEvent.click(screen.getByTestId("journal-scope-user"));
    expect(fetchMock).toHaveBeenCalledWith(expect.objectContaining({ scope: "user" }));
    expect(screen.queryByText(/System SSH auth warning/i)).toBeNull();
    expect(screen.getByText(/User audio session active/i)).toBeInTheDocument();

    fireEvent.click(screen.getByTestId("journal-scope-system"));
    expect(fetchMock).toHaveBeenCalledWith(expect.objectContaining({ scope: "system" }));
    expect(screen.getByText(/System SSH auth warning/i)).toBeInTheDocument();
    expect(screen.queryByText(/User audio session active/i)).toBeNull();

    fireEvent.click(screen.getByTestId("journal-scope-all"));
    fireEvent.change(screen.getByLabelText("Filter by username or UID"), {
      target: { value: "1000" },
    });
    expect(screen.queryByText(/System SSH auth warning/i)).toBeNull();
    expect(screen.getByText(/User audio session active/i)).toBeInTheDocument();
  });
});

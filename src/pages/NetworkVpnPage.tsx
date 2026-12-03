import { useMemo, useRef, useState } from "react";
import type { ColumnDef } from "@tanstack/react-table";
import {
  Activity,
  ChevronRight,
  Copy,
  ExternalLink,
  FileUp,
  Globe,
  Lock,
  Network,
  Play,
  Plus,
  Radio,
  Shield,
  ShieldAlert,
  Wifi,
  X,
} from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { MetricCard } from "@/components/shared/MetricCard";
import { StatusBadge, severityToLevel } from "@/components/shared/StatusBadge";
import { DataTable } from "@/components/shared/DataTable";
import { ConfirmDialog } from "@/components/shared/ConfirmDialog";
import { FeatureGate } from "@/components/shared/FeatureGate";
import { VpnProfileCard } from "@/components/vpn/VpnProfileCard";
import { VpnHistoryList } from "@/components/vpn/VpnHistoryList";
import { NetworkFlowDiagram } from "@/components/network/NetworkFlowDiagram";
import { FirewallPage } from "@/pages/FirewallPage";
import { DnsPage } from "@/pages/DnsPage";
import { useFeature } from "@/store/useFeatureStore";
import { formatBytes, formatBytesPerSec, formatDateTime } from "@/lib/utils";
import type {
  NetworkingSubTab,
  NetworkInterfaceInfo,
  VpnConnection,
} from "@/types/telemetry";
import { useSkopraStore } from "@/store/useSkopraStore";

function isOpenVpn3(vpn: VpnConnection): boolean {
  return vpn.provider.toLowerCase().includes("openvpn3");
}

function sanitizeProfileName(filename: string): string {
  return filename
    .replace(/\.(ovpn|conf)$/i, "")
    .replace(/[^A-Za-z0-9._-]/g, "-")
    .replace(/^[-.]+/, "")
    .slice(0, 64);
}

const NETWORKING_TABS: Array<{
  id: NetworkingSubTab;
  label: string;
  icon: typeof Lock;
}> = [
  { id: "vpn", label: "VPN & Interfaces", icon: Lock },
  { id: "flow", label: "Traffic Flow", icon: Activity },
  { id: "firewall", label: "Firewall", icon: ShieldAlert },
  { id: "dns", label: "DNS", icon: Globe },
];

export function NetworkVpnPage() {
  const network = useSkopraStore((s) => s.network);
  const networkEvents = useSkopraStore((s) => s.networkEvents);
  const config = useSkopraStore((s) => s.config);
  const openVpn3Profiles = useSkopraStore((s) => s.openVpn3Profiles);
  const openVpn3AuthPrompt = useSkopraStore((s) => s.openVpn3AuthPrompt);
  const vpnSessions = useSkopraStore((s) => s.vpnSessions);
  const vpnEvents = useSkopraStore((s) => s.vpnEvents);
  const theme = useSkopraStore((s) => s.theme);
  const networkingTab = useSkopraStore((s) => s.networkingTab);
  const setNetworkingTab = useSkopraStore((s) => s.setNetworkingTab);
  const setActiveSection = useSkopraStore((s) => s.setActiveSection);
  const openIpLookup = useSkopraStore((s) => s.openIpLookup);
  const importOpenVpn3Profile = useSkopraStore((s) => s.importOpenVpn3Profile);
  const connectOpenVpn3Profile = useSkopraStore((s) => s.connectOpenVpn3Profile);
  const disconnectOpenVpn3Profile = useSkopraStore((s) => s.disconnectOpenVpn3Profile);
  const cancelVpnConnect = useSkopraStore((s) => s.cancelVpnConnect);
  const removeOpenVpn3Profile = useSkopraStore((s) => s.removeOpenVpn3Profile);
  const fetchVpnOAuthUrl = useSkopraStore((s) => s.fetchVpnOAuthUrl);
  const openVpnOAuthUrl = useSkopraStore((s) => s.openVpnOAuthUrl);
  const clearVpnAuthPrompt = useSkopraStore((s) => s.clearVpnAuthPrompt);

  const vpnManagerEnabled = useFeature("vpnManager");
  const firewallEnabled = useFeature("firewallMonitor");
  const dnsEnabled = useFeature("dnsDiagnostics");

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [importOpen, setImportOpen] = useState(false);
  const [profileName, setProfileName] = useState("");
  const [ovpnContent, setOvpnContent] = useState("");
  const [selectedFileName, setSelectedFileName] = useState<string | null>(null);
  const [overwrite, setOverwrite] = useState(true);
  const [autoOpenBrowser, setAutoOpenBrowser] = useState(true);
  const [connectAfterImport, setConnectAfterImport] = useState(true);
  const [vpnFeedback, setVpnFeedback] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const [pendingAction, setPendingAction] = useState<
    | { kind: "import" }
    | { kind: "connect"; name: string }
    | { kind: "disconnect"; name: string }
    | { kind: "remove"; name: string }
    | null
  >(null);

  const isOrangeTheme = theme === "orange";
  const compressionMode = config?.vpn?.allowCompression ?? "asym";

  const openVpn3Interfaces = useMemo(() => {
    const set = new Set<string>();
    for (const vpn of network?.vpnConnections ?? []) {
      if (isOpenVpn3(vpn) && vpn.interface) {
        set.add(vpn.interface);
      }
    }
    return set;
  }, [network]);

  const activeVpns = useMemo(
    () =>
      (network?.vpnConnections ?? []).filter(
        (v) => v.state.toLowerCase() === "connected" || v.state.toLowerCase() === "connecting"
      ),
    [network]
  );

  const openVpn3Active = useMemo(
    () => activeVpns.some((v) => isOpenVpn3(v)),
    [activeVpns]
  );

  const nonOvpn3Connections = useMemo(
    () => (network?.vpnConnections ?? []).filter((v) => !isOpenVpn3(v)),
    [network]
  );

  const onFilePicked = async (file: File | undefined) => {
    if (!file) return;
    setVpnFeedback(null);
    if (file.size > 512 * 1024) {
      setVpnFeedback("Error: .ovpn file exceeds 512 KiB limit.");
      return;
    }
    const text = await file.text();
    setSelectedFileName(file.name);
    setOvpnContent(text);
    if (!profileName.trim()) {
      setProfileName(sanitizeProfileName(file.name));
    }
  };

  const executeConfirmedAction = async () => {
    if (!pendingAction) return;
    setBusy(true);
    setVpnFeedback(null);
    try {
      if (pendingAction.kind === "import") {
        const targetName = profileName.trim();
        const imported = await importOpenVpn3Profile(targetName, ovpnContent, overwrite, true);
        setVpnFeedback(
          `Imported OpenVPN3 profile '${imported.name}' with allow-compression '${compressionMode}'.`
        );
        setImportOpen(false);
        if (connectAfterImport && vpnManagerEnabled) {
          const prompt = await connectOpenVpn3Profile(imported.name, autoOpenBrowser, true);
          setVpnFeedback(prompt.message);
        }
      } else if (pendingAction.kind === "connect") {
        const prompt = await connectOpenVpn3Profile(pendingAction.name, autoOpenBrowser, true);
        setVpnFeedback(prompt.message);
      } else if (pendingAction.kind === "disconnect") {
        await disconnectOpenVpn3Profile(pendingAction.name, true);
        setVpnFeedback(`Disconnected OpenVPN3 session '${pendingAction.name}'.`);
      } else if (pendingAction.kind === "remove") {
        await removeOpenVpn3Profile(pendingAction.name, true);
        setVpnFeedback(`Removed OpenVPN3 profile '${pendingAction.name}'.`);
      }
    } catch (err) {
      setVpnFeedback(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const ifaceColumns = useMemo<ColumnDef<NetworkInterfaceInfo, unknown>[]>(
    () => [
      {
        accessorKey: "name",
        header: "Interface",
        cell: ({ row }) => {
          const isOvpn3Iface = openVpn3Interfaces.has(row.original.name);
          return (
            <div className="flex items-center gap-1.5 font-mono">
              <span
                className={
                  isOvpn3Iface
                    ? isOrangeTheme
                      ? "text-[var(--accent)] font-semibold"
                      : "text-[var(--ovpn3-text)] font-semibold"
                    : "text-[var(--accent)]"
                }
              >
                {row.original.name}
              </span>
              {row.original.isWireless && <StatusBadge level="info" label="WIFI" />}
              {row.original.isVpn && (
                <StatusBadge
                  level={isOvpn3Iface ? "orange" : "ok"}
                  label={isOvpn3Iface ? "OPENVPN3" : "VPN"}
                />
              )}
            </div>
          );
        },
      },
      {
        accessorKey: "operState",
        header: "State",
        cell: ({ row }) => (
          <StatusBadge
            level={row.original.operState.toLowerCase() === "up" ? "ok" : "muted"}
            label={row.original.operState.toUpperCase()}
          />
        ),
      },
      {
        accessorKey: "ipv4Addrs",
        header: "IPv4 / IPv6",
        cell: ({ row }) => {
          const allIps = [...row.original.ipv4Addrs, ...row.original.ipv6Addrs.slice(0, 1)];
          if (allIps.length === 0) return <span className="font-mono text-[11px]">—</span>;
          return (
            <div className="flex flex-wrap gap-1.5 font-mono text-[11px]">
              {allIps.map((cidr) => {
                const rawIp = cidr.split("/")[0];
                return (
                  <button
                    key={cidr}
                    type="button"
                    onClick={() => void openIpLookup(rawIp)}
                    className="text-[var(--accent)] hover:underline"
                    title={`Lookup IP ${rawIp}`}
                  >
                    {cidr}
                  </button>
                );
              })}
            </div>
          );
        },
      },
      {
        accessorKey: "rxRateBps",
        header: "RX / TX Rate",
        cell: ({ row }) => (
          <span className="font-mono tabular-nums">
            {formatBytesPerSec(row.original.rxRateBps)} /{" "}
            {formatBytesPerSec(row.original.txRateBps)}
          </span>
        ),
      },
      {
        accessorKey: "rxBytes",
        header: "Total RX / TX",
        cell: ({ row }) => (
          <span className="font-mono text-[var(--text-secondary)] tabular-nums">
            {formatBytes(row.original.rxBytes)} / {formatBytes(row.original.txBytes)}
          </span>
        ),
      },
      {
        accessorKey: "rxErrors",
        header: "Err / Drop",
        cell: ({ row }) => (
          <span className="font-mono text-[var(--text-secondary)] tabular-nums">
            {row.original.rxErrors + row.original.txErrors} /{" "}
            {row.original.rxDrops + row.original.txDrops}
          </span>
        ),
      },
    ],
    [openVpn3Interfaces, isOrangeTheme]
  );

  const wifi = network?.wifi;
  const ovpn3BorderClass = isOrangeTheme
    ? "border-[var(--accent)]"
    : "border-[var(--ovpn3-border)]";
  const ovpn3CardBg = isOrangeTheme ? "bg-[var(--accent-soft)]" : "bg-[var(--ovpn3-soft)]";
  const ovpn3TitleColor = isOrangeTheme
    ? "text-[var(--accent)]"
    : "text-[var(--ovpn3-text)]";

  return (
    <div className="space-y-4">
      {/* Header + Sub-Module Navigation */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-base font-semibold tracking-tight text-[var(--text-primary)]">
            Networking
          </h1>
          <p className="text-xs text-[var(--text-secondary)]">
            VPN tunnels, interfaces, live service traffic map, UFW firewall, and DNS resolver health
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {openVpn3Active && <StatusBadge level="orange" label="OPENVPN3" />}
          <StatusBadge level="muted" label={`Compression: ${compressionMode}`} />
          <Button
            size="sm"
            variant={importOpen ? "outline" : "signal"}
            data-testid="toggle-ovpn-import-btn"
            onClick={() => {
              if (networkingTab !== "vpn") setNetworkingTab("vpn");
              setImportOpen((v) => !v);
            }}
          >
            {importOpen ? <X className="h-3.5 w-3.5" /> : <Plus className="h-3.5 w-3.5" />}
            {importOpen ? "Close Import" : "Import .ovpn"}
          </Button>
        </div>
      </div>

      {/* Segregated Networking Sub-Modules */}
      <div
        role="tablist"
        aria-label="Networking Sub-Modules"
        className="flex flex-wrap items-center gap-1.5 rounded-lg border border-[var(--border)] bg-[var(--card)] p-1"
      >
        {NETWORKING_TABS.map((tab) => {
          const Icon = tab.icon;
          const active = networkingTab === tab.id;
          const featureOff =
            (tab.id === "firewall" && !firewallEnabled) ||
            (tab.id === "dns" && !dnsEnabled);
          return (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={active}
              data-testid={`networking-tab-${tab.id}`}
              onClick={() => setNetworkingTab(tab.id)}
              className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
                active
                  ? "bg-[var(--cta)] text-[var(--on-cta)] shadow-xs"
                  : "text-[var(--text-secondary)] hover:bg-[var(--card-hover)] hover:text-[var(--text-primary)]"
              }`}
            >
              <Icon className="h-3.5 w-3.5" />
              <span>{tab.label}</span>
              {tab.id === "vpn" && activeVpns.length > 0 && (
                <span
                  className={`rounded px-1 text-[10px] font-mono ${
                    active
                      ? "bg-[var(--card)]/20 text-[var(--on-cta)]"
                      : "bg-[var(--accent-soft)] text-[var(--accent)]"
                  }`}
                >
                  {activeVpns.length}
                </span>
              )}
              {featureOff && (
                <span
                  className={`rounded px-1 text-[9px] uppercase ${
                    active
                      ? "bg-[var(--card)]/20 text-[var(--on-cta)]"
                      : "bg-[var(--bg)] text-[var(--text-muted)]"
                  }`}
                >
                  off
                </span>
              )}
            </button>
          );
        })}
      </div>

      {/* OAuth2 Prompt Banner & Global VPN Feedback */}
      {openVpn3AuthPrompt && (
        <div
          data-testid="openvpn3-oauth-banner"
          className={`skopra-card rounded-lg border p-3.5 text-xs space-y-2 ${ovpn3BorderClass} ${ovpn3CardBg}`}
        >
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Shield
                className={`h-4 w-4 shrink-0 ${
                  isOrangeTheme ? "text-[var(--accent)]" : "text-[var(--ovpn3)]"
                }`}
              />
              <span className={`font-semibold ${ovpn3TitleColor}`}>
                OpenVPN3 OAuth2 Session — {openVpn3AuthPrompt.configName}
              </span>
              <StatusBadge level="orange" label={openVpn3AuthPrompt.authKind.toUpperCase()} />
            </div>
            <button
              type="button"
              onClick={clearVpnAuthPrompt}
              className="rounded p-1 text-[var(--text-secondary)] hover:bg-[var(--card-hover)]"
              aria-label="Dismiss OAuth banner"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
          <p className="text-[var(--text-primary)]">{openVpn3AuthPrompt.message}</p>
          {openVpn3AuthPrompt.authUrl && (
            <div className="flex flex-wrap items-center gap-2 pt-1">
              <Button
                size="sm"
                variant="signal"
                onClick={() => void openVpnOAuthUrl(openVpn3AuthPrompt.authUrl!)}
              >
                <ExternalLink className="h-3.5 w-3.5" />
                Open OAuth2 Login in Browser
              </Button>
              <Button
                size="sm"
                variant="outline"
                onClick={() => {
                  void navigator.clipboard?.writeText(openVpn3AuthPrompt.authUrl!);
                  setVpnFeedback("Copied OAuth2 login URL to clipboard.");
                }}
              >
                <Copy className="h-3.5 w-3.5" />
                Copy OAuth URL
              </Button>
              <span className="truncate max-w-md font-mono text-[11px] text-[var(--text-secondary)]">
                {openVpn3AuthPrompt.authUrl}
              </span>
            </div>
          )}
        </div>
      )}

      {vpnFeedback && networkingTab === "vpn" && (
        <div className="flex items-center justify-between gap-2 rounded-md border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-3 py-2 font-mono text-[11px] text-[var(--text-primary)]">
          <span>{vpnFeedback}</span>
          <button
            type="button"
            onClick={() => setVpnFeedback(null)}
            className="text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
            aria-label="Dismiss feedback"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {/* SUB-MODULE 1: VPN & INTERFACES (PDF Page 4 Layout) */}
      {networkingTab === "vpn" && (
        <div className="space-y-4">
          {importOpen && (
            <Card className={ovpn3BorderClass}>
              <CardHeader>
                <CardTitle className={`flex items-center gap-2 ${ovpn3TitleColor}`}>
                  <FileUp className="h-3.5 w-3.5" />
                  Import OpenVPN3 Profile (.ovpn)
                </CardTitle>
                <div className="flex items-center gap-1.5">
                  <StatusBadge level="orange" label={`allow-compression: ${compressionMode}`} />
                  <StatusBadge level="muted" label="User-Confirmed Actions" />
                </div>
              </CardHeader>
              <CardContent className="space-y-3 text-xs">
                <p className="text-[11px] text-[var(--text-secondary)]">
                  Imports directly into OpenVPN3 via D-Bus with{" "}
                  <code className="font-mono text-[var(--text-primary)]">
                    allow-compression = &quot;{compressionMode}&quot;
                  </code>{" "}
                  automatically enabled so legacy compressed `.ovpn` profiles connect cleanly.
                </p>
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".ovpn,.conf"
                  className="hidden"
                  onChange={(e) => void onFilePicked(e.target.files?.[0])}
                />
                <div className="flex flex-wrap items-center gap-2">
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    onClick={() => fileInputRef.current?.click()}
                  >
                    <FileUp className="h-3.5 w-3.5" />
                    Choose .ovpn File
                  </Button>
                  <span className="truncate font-mono text-[11px] text-[var(--text-secondary)]">
                    {selectedFileName ?? "No file selected"}
                  </span>
                </div>

                <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
                  <div>
                    <label className="mb-1 block text-[11px] text-[var(--text-secondary)]">
                      Profile Name
                    </label>
                    <Input
                      value={profileName}
                      onChange={(e) => setProfileName(e.target.value)}
                      placeholder="corp-oauth-vpn"
                    />
                  </div>
                  <label className="flex items-center justify-between rounded border border-[var(--border)] bg-[var(--bg)] px-3 py-2 text-[11px] text-[var(--text-primary)]">
                    <span>Overwrite existing</span>
                    <Switch tone="signal" checked={overwrite} onCheckedChange={setOverwrite} />
                  </label>
                  <label className="flex items-center justify-between rounded border border-[var(--border)] bg-[var(--bg)] px-3 py-2 text-[11px] text-[var(--text-primary)]">
                    <span>Connect via OAuth2 after import</span>
                    <Switch
                      tone="signal"
                      checked={connectAfterImport}
                      onCheckedChange={setConnectAfterImport}
                    />
                  </label>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                  <label className="flex items-center gap-2 text-[11px] text-[var(--text-primary)]">
                    <Switch
                      tone="signal"
                      checked={autoOpenBrowser}
                      onCheckedChange={setAutoOpenBrowser}
                    />
                    <span>Auto-open OAuth2 URL in browser</span>
                  </label>
                  <Button
                    size="sm"
                    variant="signal"
                    disabled={busy || !profileName.trim() || !ovpnContent.trim()}
                    onClick={() => setPendingAction({ kind: "import" })}
                  >
                    <Play className="h-3.5 w-3.5" />
                    {connectAfterImport && vpnManagerEnabled
                      ? "Import & Connect OAuth2"
                      : "Import .ovpn"}
                  </Button>
                </div>
              </CardContent>
            </Card>
          )}

          {!vpnManagerEnabled && (
            <div
              data-testid="vpn-manager-disabled-banner"
              className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[var(--border)] bg-[var(--card)] px-3.5 py-2.5 text-xs text-[var(--text-secondary)]"
            >
              <span>
                VPN Manager is disabled — Connect / Disconnect controls and audit history are off.
              </span>
              <Button size="sm" variant="outline" onClick={() => setActiveSection("settings")}>
                Enable VPN Manager
              </Button>
            </div>
          )}

          <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
            {/* Left col-span-8: OpenVPN3 Profiles & Connections */}
            <div className="space-y-4 xl:col-span-8">
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Shield
                      className={`h-3.5 w-3.5 ${
                        isOrangeTheme ? "text-[var(--accent)]" : "text-[var(--ovpn3)]"
                      }`}
                    />
                    <span>VPN Profiles &amp; Active Tunnels ({openVpn3Profiles.length})</span>
                  </CardTitle>
                  <StatusBadge level="orange" label={`asym (${compressionMode})`} />
                </CardHeader>
                <CardContent className="space-y-2.5">
                  {openVpn3Profiles.length === 0 ? (
                    <div className="rounded-md border border-dashed border-[var(--border)] bg-[var(--bg)] py-8 text-center text-xs text-[var(--text-secondary)]">
                      No OpenVPN3 profiles imported yet. Click{" "}
                      <button
                        type="button"
                        onClick={() => setImportOpen(true)}
                        className="font-medium text-[var(--accent)] hover:underline"
                      >
                        Import .ovpn
                      </button>{" "}
                      to configure a tunnel.
                    </div>
                  ) : (
                    <div className="space-y-2.5">
                      {openVpn3Profiles.map((prof) => {
                        const session = vpnSessions.find((s) => s.profile === prof.name);
                        const inlineUrl =
                          openVpn3AuthPrompt?.configName === prof.name
                            ? openVpn3AuthPrompt.authUrl
                            : null;
                        return (
                          <VpnProfileCard
                            key={`${prof.name}-${prof.managedBy}`}
                            profile={prof}
                            session={session}
                            vpnManagerEnabled={vpnManagerEnabled}
                            isOrangeTheme={isOrangeTheme}
                            busy={busy}
                            inlineOAuthUrl={inlineUrl}
                            onConnect={(name) => setPendingAction({ kind: "connect", name })}
                            onDisconnect={(name) => setPendingAction({ kind: "disconnect", name })}
                            onCancel={(name) => {
                              setBusy(true);
                              void cancelVpnConnect(name)
                                .then(() => setVpnFeedback(`Cancelled connect attempt for '${name}'.`))
                                .catch((e) =>
                                  setVpnFeedback(e instanceof Error ? e.message : String(e))
                                )
                                .finally(() => setBusy(false));
                            }}
                            onRemove={(name) => setPendingAction({ kind: "remove", name })}
                            onFetchOAuthUrl={fetchVpnOAuthUrl}
                            onOpenBrowser={openVpnOAuthUrl}
                            onFeedback={setVpnFeedback}
                          />
                        );
                      })}
                    </div>
                  )}

                  {nonOvpn3Connections.length > 0 && (
                    <div className="pt-2 space-y-2">
                      <div className="text-[11px] font-medium uppercase tracking-wider text-[var(--text-muted)]">
                        NetworkManager &amp; Systemd VPNs
                      </div>
                      {nonOvpn3Connections.map((vpn, i) => (
                        <div
                          key={`${vpn.name}-${i}`}
                          data-vpn-provider="other"
                          className="rounded-md border border-[var(--border)] bg-[var(--bg)] p-3 text-xs space-y-1"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-semibold text-[var(--text-primary)]">
                              {vpn.name}
                            </span>
                            <StatusBadge level={severityToLevel(vpn.state)} label={vpn.state} />
                          </div>
                          <div className="font-mono text-[11px] text-[var(--text-secondary)]">
                            {vpn.provider} · Iface: {vpn.interface ?? "—"} · IP: {vpn.localIp ?? "—"}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </CardContent>
              </Card>
            </div>

            {/* Right col-span-4: Compact Interfaces + VPN Audit History */}
            <div className="space-y-4 xl:col-span-4">
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-1.5">
                    <Network className="h-3.5 w-3.5 text-[var(--accent)]" />
                    <span>Interfaces ({network?.interfaces.length ?? 0})</span>
                  </CardTitle>
                  <button
                    type="button"
                    onClick={() => setNetworkingTab("flow")}
                    className="inline-flex items-center gap-0.5 text-[11px] text-[var(--accent)] hover:underline"
                  >
                    <span>Flow</span>
                    <ChevronRight className="h-3 w-3" />
                  </button>
                </CardHeader>
                <CardContent className="space-y-1.5">
                  {(network?.interfaces ?? []).length === 0 ? (
                    <div className="py-4 text-center text-xs text-[var(--text-secondary)]">
                      Awaiting interface snapshot…
                    </div>
                  ) : (
                    (network?.interfaces ?? []).slice(0, 6).map((iface) => {
                      const up = iface.operState.toLowerCase() === "up";
                      const ovpn3 = openVpn3Interfaces.has(iface.name);
                      return (
                        <div
                          key={iface.name}
                          className="flex items-center justify-between gap-2 rounded border border-[var(--border)] bg-[var(--bg)] px-2.5 py-2 text-xs"
                        >
                          <div className="min-w-0">
                            <div className="flex items-center gap-1.5 font-mono">
                              <span
                                className={`h-1.5 w-1.5 rounded-full ${
                                  up ? "bg-[var(--ok)]" : "bg-[var(--text-muted)]"
                                }`}
                              />
                              <span className="font-medium text-[var(--text-primary)] truncate">
                                {iface.name}
                              </span>
                              {ovpn3 && <StatusBadge level="orange" label="OVPN3" />}
                              {iface.isWireless && !ovpn3 && (
                                <StatusBadge level="info" label="WIFI" />
                              )}
                            </div>
                            <div className="pl-3 font-mono text-[10px] text-[var(--text-secondary)] truncate">
                              {iface.ipv4Addrs[0] ? (
                                <button
                                  type="button"
                                  onClick={() => void openIpLookup(iface.ipv4Addrs[0].split("/")[0])}
                                  className="text-[var(--accent)] hover:underline"
                                >
                                  {iface.ipv4Addrs[0]}
                                </button>
                              ) : (
                                "no ipv4"
                              )}
                            </div>
                          </div>
                          <div className="text-right font-mono text-[10px] text-[var(--text-primary)] tabular-nums shrink-0">
                            <div>↓ {formatBytesPerSec(iface.rxRateBps)}</div>
                            <div className="text-[var(--text-secondary)]">
                              ↑ {formatBytesPerSec(iface.txRateBps)}
                            </div>
                          </div>
                        </div>
                      );
                    })
                  )}
                </CardContent>
              </Card>

              {vpnManagerEnabled && (
                <Card>
                  <CardHeader>
                    <CardTitle>Audit History ({vpnEvents.length})</CardTitle>
                    <StatusBadge level="muted" label="Redacted" />
                  </CardHeader>
                  <CardContent>
                    <VpnHistoryList events={vpnEvents} />
                  </CardContent>
                </Card>
              )}
            </div>
          </div>
        </div>
      )}

      {/* SUB-MODULE 2: REAL-TIME SERVICE & TRAFFIC FLOW MAP */}
      {networkingTab === "flow" && (
        <div className="space-y-4">
          <NetworkFlowDiagram />

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
            <MetricCard
              title="Wi-Fi Association"
              value={
                wifi?.connected
                  ? wifi.ssid ?? "Connected"
                  : wifi?.available
                    ? "Disconnected"
                    : "No Wi-Fi"
              }
              subtitle={
                wifi?.connected
                  ? `${wifi.signalDbm ?? "—"} dBm (${wifi.signalQualityPct ?? "—"}%) · Ch ${wifi.channel ?? "—"}`
                  : wifi?.linkState
              }
              status={wifi?.connected ? "ok" : wifi?.available ? "warning" : "neutral"}
              progressPct={wifi?.signalQualityPct ?? undefined}
              icon={<Wifi className="h-3.5 w-3.5 text-[var(--accent)]" />}
            />
            <MetricCard
              title="Default Gateway"
              value={network?.defaultGateway ?? "None"}
              subtitle={`Interface: ${network?.defaultInterface ?? "—"} · NM: ${network?.nmConnectivity ?? "unknown"}`}
              status={network?.defaultGateway ? "ok" : "critical"}
              icon={<Network className="h-3.5 w-3.5 text-[var(--ok)]" />}
            />
            <MetricCard
              title="Active VPN Tunnels"
              value={String(activeVpns.length)}
              subtitle={
                network?.vpnConnections.map((v) => `${v.name} (${v.state})`).join(", ") ||
                "No OpenVPN / NM VPN active"
              }
              rightBadge={
                openVpn3Active ? <StatusBadge level="orange" label="OPENVPN3" /> : undefined
              }
              status={
                network?.vpnConnections.some((v) => v.state.toLowerCase() === "error")
                  ? "critical"
                  : openVpn3Active
                    ? "orange"
                    : activeVpns.length > 0
                      ? "ok"
                      : "neutral"
              }
              icon={<Lock className="h-3.5 w-3.5 text-[var(--info)]" />}
            />
            <MetricCard
              title="Latency & Packet Loss"
              value={
                network?.pingStats[0]?.avgLatencyMs != null
                  ? `${network.pingStats[0].avgLatencyMs.toFixed(1)} ms`
                  : "—"
              }
              subtitle={
                network?.pingStats[0]
                  ? `${network.pingStats[0].target} · ${network.pingStats[0].packetLossPct.toFixed(0)}% loss`
                  : "No probe targets"
              }
              status={(network?.pingStats[0]?.packetLossPct ?? 0) > 10 ? "warning" : "ok"}
              icon={<Radio className="h-3.5 w-3.5 text-[var(--warn)]" />}
            />
          </div>

          <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
            <Card className="xl:col-span-5">
              <CardHeader>
                <CardTitle>Connectivity Probes &amp; Transitions</CardTitle>
              </CardHeader>
              <CardContent className="space-y-2">
                {(network?.pingStats ?? []).map((p) => (
                  <div
                    key={p.target}
                    className="flex items-center justify-between rounded border border-[var(--border)] bg-[var(--bg)] px-3 py-2 text-xs"
                  >
                    <button
                      type="button"
                      onClick={() => void openIpLookup(p.target)}
                      className="font-mono text-[var(--accent)] hover:underline"
                    >
                      {p.target}
                    </button>
                    <span className="font-mono text-[var(--text-primary)] tabular-nums">
                      {p.received}/{p.transmitted} rx · {p.packetLossPct.toFixed(0)}% loss ·{" "}
                      {p.avgLatencyMs != null ? `${p.avgLatencyMs.toFixed(1)} ms` : "timeout"}
                    </span>
                  </div>
                ))}
                <div className="pt-2 space-y-1.5 max-h-48 overflow-y-auto">
                  {networkEvents.slice(0, 8).map((ev, i) => (
                    <div
                      key={`${ev.timestamp}-${i}`}
                      className="flex items-center justify-between text-[11px] text-[var(--text-secondary)] border-b border-[var(--border)] pb-1"
                    >
                      <span className="truncate pr-2">
                        <strong className="text-[var(--text-primary)]">{ev.eventType}</strong> —{" "}
                        {ev.summary}
                      </span>
                      <span className="font-mono text-[var(--text-secondary)] shrink-0">
                        {formatDateTime(ev.timestamp)}
                      </span>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>

            <Card className="xl:col-span-7">
              <CardHeader>
                <CardTitle>Network Interfaces ({network?.interfaces.length ?? 0})</CardTitle>
              </CardHeader>
              <CardContent>
                <DataTable columns={ifaceColumns} data={network?.interfaces ?? []} pageSize={8} />
              </CardContent>
            </Card>
          </div>
        </div>
      )}

      {/* SUB-MODULE 3: FIREWALL */}
      {networkingTab === "firewall" && (
        <FeatureGate feature="firewallMonitor">
          <FirewallPage embedded />
        </FeatureGate>
      )}

      {/* SUB-MODULE 4: DNS */}
      {networkingTab === "dns" && (
        <FeatureGate feature="dnsDiagnostics">
          <DnsPage embedded />
        </FeatureGate>
      )}

      <ConfirmDialog
        open={pendingAction != null}
        onOpenChange={(open) => !open && setPendingAction(null)}
        title={
          pendingAction?.kind === "import"
            ? `Import OpenVPN3 Profile '${profileName.trim()}'`
            : pendingAction?.kind === "connect"
              ? `Connect OpenVPN3 Profile '${pendingAction.name}'`
              : pendingAction?.kind === "disconnect"
                ? `Disconnect OpenVPN3 Session '${pendingAction.name}'`
                : pendingAction?.kind === "remove"
                  ? `Remove OpenVPN3 Profile '${pendingAction.name}'`
                  : "Confirm VPN Action"
        }
        description={
          pendingAction?.kind === "import"
            ? `This imports the .ovpn configuration into OpenVPN3's D-Bus daemon with allow-compression='${compressionMode}' (without storing credentials in Skopra).`
            : pendingAction?.kind === "connect"
              ? "Starts the OpenVPN3 tunnel and opens your browser if OAuth2 authentication is requested."
              : pendingAction?.kind === "disconnect"
                ? "Disconnects the active user-owned OpenVPN3 tunnel."
                : "Removes the selected OpenVPN3 configuration profile."
        }
        confirmLabel="Confirm"
        destructive={pendingAction?.kind === "remove"}
        onConfirm={() => void executeConfirmedAction()}
      />
    </div>
  );
}

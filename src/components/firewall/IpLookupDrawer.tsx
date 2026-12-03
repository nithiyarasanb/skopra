import { ExternalLink, Globe, RefreshCw, Search, Shield, X } from "lucide-react";
import { Button } from "@/components/ui/button";
import { StatusBadge } from "@/components/shared/StatusBadge";
import { formatDateTime } from "@/lib/utils";
import { useSkopraStore } from "@/store/useSkopraStore";

export function IpLookupDrawer() {
  const targetIp = useSkopraStore((s) => s.ipLookupTarget);
  const record = useSkopraStore((s) => s.ipLookupResult);
  const loading = useSkopraStore((s) => s.ipLookupLoading);
  const error = useSkopraStore((s) => s.ipLookupError);
  const openIpLookup = useSkopraStore((s) => s.openIpLookup);
  const closeIpLookup = useSkopraStore((s) => s.closeIpLookup);
  const setFirewallQuery = useSkopraStore((s) => s.setFirewallQuery);
  const queryFirewallExplorer = useSkopraStore((s) => s.queryFirewallExplorer);
  const setNetworkingTab = useSkopraStore((s) => s.setNetworkingTab);
  const setActiveSection = useSkopraStore((s) => s.setActiveSection);

  if (!targetIp) return null;

  const filterFirewallByIp = (ip: string) => {
    const q = `ip="${ip}"`;
    setFirewallQuery(q);
    void queryFirewallExplorer({ query: q });
    setNetworkingTab("firewall");
    setActiveSection("network");
    closeIpLookup();
  };

  return (
    <div
      role="dialog"
      aria-label={`IP Lookup ${targetIp}`}
      data-testid="ip-lookup-drawer"
      className="fixed inset-0 z-50 flex justify-end bg-black/50 backdrop-blur-[1px]"
      onClick={closeIpLookup}
    >
      <div
        className="skopra-surface flex h-full w-full max-w-md flex-col border-l border-[var(--border)] bg-[var(--bg-elevated)] shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between border-b border-[var(--border)] px-5 py-4">
          <div className="flex items-center gap-2.5 min-w-0">
            <Globe className="h-4 w-4 text-[var(--accent)] shrink-0" />
            <div className="min-w-0">
              <div className="truncate font-mono text-sm font-semibold text-[var(--text-primary)]">
                {targetIp}
              </div>
              <div className="text-[11px] text-[var(--text-secondary)]">
                IP Intelligence, PTR, ASN &amp; Geo Enrichment
              </div>
            </div>
          </div>
          <div className="flex items-center gap-1.5">
            <Button
              size="sm"
              variant="outline"
              disabled={loading}
              onClick={() => void openIpLookup(targetIp, true)}
              title="Refresh IP lookup bypassing 24h SQLite cache"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
              Refresh
            </Button>
            <Button size="icon" variant="ghost" onClick={closeIpLookup} aria-label="Close IP drawer">
              <X className="h-4 w-4" />
            </Button>
          </div>
        </div>

        <div className="flex-1 overflow-y-auto p-5 space-y-4 text-xs">
          {loading && !record && (
            <div className="rounded-lg border border-[var(--border)] bg-[var(--card)] p-4 text-[var(--text-secondary)]">
              Querying offline classifier, reverse DNS PTR, Team Cymru ASN, and cached GeoIP...
            </div>
          )}

          {error && (
            <div className="rounded-lg border border-[var(--crit)] bg-[var(--crit-soft)] p-3 text-[var(--crit)]">
              {error}
            </div>
          )}

          {record && (
            <>
              <div className="flex flex-wrap items-center gap-2">
                <StatusBadge
                  level={record.isPrivate ? "info" : "warning"}
                  label={`IPv${record.ipVersion} · ${record.scope}`}
                />
                {record.countryCode && (
                  <StatusBadge
                    level="muted"
                    label={`${record.countryCode}${record.country ? ` · ${record.country}` : ""}`}
                  />
                )}
                {record.asn && <StatusBadge level="ok" label={record.asn} />}
                <StatusBadge level="muted" label={record.source} />
              </div>

              <div className="rounded-lg border border-[var(--border)] bg-[var(--card)] divide-y divide-[var(--border)]">
                <InfoRow label="IP Address" value={record.ip} mono />
                <InfoRow label="Classification" value={`${record.scope} (${record.isPrivate ? "Private/Non-routable" : "Public Internet"})`} />
                <InfoRow label="Reverse DNS (PTR)" value={record.rdns ?? "No PTR record"} mono />
                <InfoRow label="ASN" value={record.asn ?? "Unknown"} mono />
                <InfoRow label="Organization" value={record.org ?? "Unknown"} />
                <InfoRow label="ISP / Carrier" value={record.isp ?? record.org ?? "Unknown"} />
                <InfoRow label="Announced CIDR" value={record.cidr ?? "—"} mono />
                <InfoRow
                  label="Location"
                  value={
                    [record.city, record.region, record.country, record.countryCode]
                      .filter(Boolean)
                      .join(", ") || "Unavailable (private/offline)"
                  }
                />
                <InfoRow label="Enrichment Source" value={record.source} mono />
                <InfoRow label="Looked Up" value={formatDateTime(record.lookedUpAt)} mono />
                <InfoRow label="Cache Expires" value={formatDateTime(record.expiresAt)} mono />
              </div>

              <div className="rounded-lg border border-[var(--border)] bg-[var(--bg)] p-3 text-[11px] text-[var(--text-secondary)]">
                Private/LAN, loopback, link-local, and CGNAT addresses are classified offline and never transmitted to external GeoIP services.
              </div>
            </>
          )}
        </div>

        <div className="flex items-center justify-between gap-2 border-t border-[var(--border)] px-5 py-3">
          <Button
            size="sm"
            variant="signal"
            onClick={() => filterFirewallByIp(targetIp)}
          >
            <Search className="h-3.5 w-3.5" />
            Filter Firewall Logs
          </Button>
          <span className="inline-flex items-center gap-1 text-[11px] text-[var(--text-muted)]">
            <Shield className="h-3 w-3" />
            SQLite 24h cache
            <ExternalLink className="h-2.5 w-2.5 hidden" />
          </span>
        </div>
      </div>
    </div>
  );
}

function InfoRow({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return (
    <div className="grid grid-cols-12 items-start gap-2 px-3.5 py-2.5">
      <span className="col-span-4 text-[var(--text-secondary)]">{label}</span>
      <span
        className={`col-span-8 break-all text-right text-[var(--text-primary)] ${mono ? "font-mono text-[11px]" : ""}`}
      >
        {value}
      </span>
    </div>
  );
}

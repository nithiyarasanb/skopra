import { Globe, Minus, Plus } from "lucide-react";
import type { FacetCount, FirewallFacets } from "@/types/telemetry";

interface FacetGroupProps {
  title: string;
  fieldKey: string;
  items: FacetCount[];
  onFilter: (expr: string) => void;
  onLookupIp?: (ip: string) => void;
}

function FacetGroup({ title, fieldKey, items, onFilter, onLookupIp }: FacetGroupProps) {
  if (items.length === 0) return null;
  const max = Math.max(1, items[0]?.count ?? 1);

  return (
    <div className="space-y-1.5 border-b border-[var(--border)] pb-3 last:border-b-0 last:pb-0">
      <div className="text-[11px] font-semibold uppercase tracking-wide text-[var(--text-secondary)]">
        {title}
      </div>
      <div className="space-y-1">
        {items.slice(0, 7).map((item) => {
          const pct = Math.max(6, Math.round((item.count / max) * 100));
          const display = item.label ? `${item.value} (${item.label})` : item.value;
          return (
            <div key={`${fieldKey}-${item.value}`} className="group space-y-0.5">
              <div className="flex items-center justify-between gap-1 text-[11px]">
                <button
                  type="button"
                  onClick={() => onFilter(`${fieldKey}="${item.value}"`)}
                  className="truncate font-mono text-left text-[var(--text-primary)] hover:text-[var(--accent)]"
                  title={`Filter ${fieldKey}="${item.value}"`}
                >
                  {display}
                </button>
                <div className="flex items-center gap-0.5 shrink-0">
                  {onLookupIp && (
                    <button
                      type="button"
                      onClick={() => onLookupIp(item.value)}
                      className="rounded p-0.5 text-[var(--text-muted)] hover:bg-[var(--card-hover)] hover:text-[var(--accent)]"
                      title={`IP Lookup ${item.value}`}
                      aria-label={`Lookup IP ${item.value}`}
                    >
                      <Globe className="h-3 w-3" />
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => onFilter(`${fieldKey}="${item.value}"`)}
                    className="rounded p-0.5 text-[var(--text-muted)] hover:bg-[var(--ok-soft)] hover:text-[var(--ok)]"
                    title={`Include ${fieldKey}="${item.value}"`}
                    aria-label={`Include ${fieldKey} ${item.value}`}
                  >
                    <Plus className="h-3 w-3" />
                  </button>
                  <button
                    type="button"
                    onClick={() => onFilter(`${fieldKey}!="${item.value}"`)}
                    className="rounded p-0.5 text-[var(--text-muted)] hover:bg-[var(--crit-soft)] hover:text-[var(--crit)]"
                    title={`Exclude ${fieldKey}!="${item.value}"`}
                    aria-label={`Exclude ${fieldKey} ${item.value}`}
                  >
                    <Minus className="h-3 w-3" />
                  </button>
                  <span className="ml-1 font-mono text-[10px] text-[var(--text-secondary)] tabular-nums">
                    {item.count}
                  </span>
                </div>
              </div>
              <div className="h-1 w-full overflow-hidden rounded-full bg-[var(--bg)]">
                <div
                  className="h-full rounded-full bg-[var(--accent)]/60"
                  style={{ width: `${pct}%` }}
                />
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}

export function FirewallFacetsRail({
  facets,
  onAppendFilter,
  onLookupIp,
}: {
  facets: FirewallFacets;
  onAppendFilter: (expr: string) => void;
  onLookupIp: (ip: string) => void;
}) {
  const hasAny =
    facets.actions.length > 0 ||
    facets.protocols.length > 0 ||
    facets.destPorts.length > 0 ||
    facets.sourceIps.length > 0;

  if (!hasAny) {
    return (
      <div className="rounded-lg border border-[var(--border)] bg-[var(--bg)] p-3 text-[11px] text-[var(--text-secondary)]">
        Top field facets will populate as firewall packets match.
      </div>
    );
  }

  return (
    <div
      data-testid="firewall-facets-rail"
      className="skopra-card rounded-[var(--ui-radius-card)] border border-[var(--border)] bg-[var(--card)] p-3.5 space-y-3"
    >
      <FacetGroup title="Action" fieldKey="action" items={facets.actions} onFilter={onAppendFilter} />
      <FacetGroup title="Source IPs" fieldKey="src" items={facets.sourceIps} onFilter={onAppendFilter} onLookupIp={onLookupIp} />
      <FacetGroup title="Dest Ports" fieldKey="dpt" items={facets.destPorts} onFilter={onAppendFilter} />
      <FacetGroup title="Protocol" fieldKey="proto" items={facets.protocols} onFilter={onAppendFilter} />
      <FacetGroup title="Countries" fieldKey="country" items={facets.countries} onFilter={onAppendFilter} />
      <FacetGroup title="ASNs" fieldKey="asn" items={facets.asns} onFilter={onAppendFilter} />
      <FacetGroup title="Interfaces" fieldKey="in" items={facets.interfaces} onFilter={onAppendFilter} />
      <FacetGroup title="TCP Flags" fieldKey="flags" items={facets.tcpFlags} onFilter={onAppendFilter} />
    </div>
  );
}

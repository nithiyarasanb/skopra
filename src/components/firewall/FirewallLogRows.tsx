import { useState } from "react";
import { ChevronDown, ChevronRight, Globe, Minus, Plus } from "lucide-react";
import { StatusBadge } from "@/components/shared/StatusBadge";
import { formatDateTime } from "@/lib/utils";
import type { FirewallEvent } from "@/types/telemetry";

export function FirewallLogRows({
  events,
  onAppendFilter,
  onLookupIp,
}: {
  events: FirewallEvent[];
  onAppendFilter: (expr: string) => void;
  onLookupIp: (ip: string) => void;
}) {
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});

  if (events.length === 0) {
    return (
      <div className="rounded-lg border border-dashed border-[var(--border)] bg-[var(--card)] py-12 text-center text-xs text-[var(--text-secondary)]">
        No firewall packet events matched this LogQL filter.
      </div>
    );
  }

  return (
    <div
      data-testid="firewall-log-rows"
      className="skopra-card rounded-[var(--ui-radius-card)] border border-[var(--border)] bg-[var(--card)] divide-y divide-[var(--border)]"
    >
      {events.map((ev, idx) => {
        const key = `${ev.id ?? "live"}-${ev.timestamp}-${ev.sourceIp}-${idx}`;
        const isOpen = Boolean(expanded[key]);
        const level =
          ev.action === "BLOCK"
            ? "critical"
            : ev.action === "ALLOW"
              ? "ok"
              : ev.action === "AUDIT"
                ? "warning"
                : "muted";

        const detectedFields: Array<[string, string]> = [
          ["action", ev.action],
          ["source_ip", ev.sourceIp],
          ["dest_ip", ev.destIp],
          ["protocol", ev.protocol],
          ...(ev.sourcePort ? [["source_port", String(ev.sourcePort)] as [string, string]] : []),
          ...(ev.destPort ? [["dest_port", String(ev.destPort)] as [string, string]] : []),
          ...(ev.interfaceIn ? [["in", ev.interfaceIn] as [string, string]] : []),
          ...(ev.interfaceOut ? [["out", ev.interfaceOut] as [string, string]] : []),
          ...(ev.tcpFlags ? [["tcp_flags", ev.tcpFlags] as [string, string]] : []),
          ...(ev.ttl !== null && ev.ttl !== undefined ? [["ttl", String(ev.ttl)] as [string, string]] : []),
          ...(ev.packetLen !== null && ev.packetLen !== undefined
            ? [["packet_len", String(ev.packetLen)] as [string, string]]
            : []),
          ...(ev.srcCountryCode ? [["country", ev.srcCountryCode] as [string, string]] : []),
          ...(ev.srcAsn ? [["asn", ev.srcAsn] as [string, string]] : []),
          ...(ev.srcOrg ? [["org", ev.srcOrg] as [string, string]] : []),
          ...(ev.srcRdns ? [["rdns", ev.srcRdns] as [string, string]] : []),
          ...(ev.sourceKind ? [["source", ev.sourceKind] as [string, string]] : []),
          ...Object.entries(ev.fields ?? {}).slice(0, 12),
        ];

        return (
          <div key={key} className="text-xs">
            <div className="flex items-start gap-2 px-3 py-2 hover:bg-[var(--card-hover)] transition-colors">
              <button
                type="button"
                onClick={() => setExpanded((prev) => ({ ...prev, [key]: !isOpen }))}
                className="mt-0.5 rounded p-0.5 text-[var(--text-muted)] hover:text-[var(--text-primary)] shrink-0"
                aria-label="Toggle packet fields"
              >
                {isOpen ? (
                  <ChevronDown className="h-3.5 w-3.5" />
                ) : (
                  <ChevronRight className="h-3.5 w-3.5" />
                )}
              </button>

              <div className="min-w-0 flex-1 space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-[11px] text-[var(--text-muted)] tabular-nums shrink-0">
                    {formatDateTime(ev.timestamp)}
                  </span>
                  <StatusBadge level={level} label={ev.action} />

                  <button
                    type="button"
                    onClick={() => onLookupIp(ev.sourceIp)}
                    data-testid={`fw-ip-btn-${ev.sourceIp}`}
                    className="inline-flex items-center gap-1 rounded bg-[var(--bg)] px-1.5 py-0.5 font-mono text-[11px] text-[var(--accent)] hover:underline"
                    title="Inspect IP Lookup (PTR, ASN, Org, Geo)"
                  >
                    <Globe className="h-3 w-3 shrink-0" />
                    <span>
                      {ev.sourceIp}
                      {ev.sourcePort ? `:${ev.sourcePort}` : ""}
                    </span>
                  </button>

                  {ev.srcCountryCode && (
                    <span className="rounded border border-[var(--border)] bg-[var(--bg)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--text-secondary)]">
                      {ev.srcCountryCode}
                      {ev.srcAsn ? ` · AS${ev.srcAsn.replace(/^AS/i, "")}` : ""}
                    </span>
                  )}

                  {ev.srcIsPrivate && (
                    <span className="rounded bg-[var(--info-soft)] px-1.5 py-0.5 text-[10px] text-[var(--info)]">
                      LAN
                    </span>
                  )}

                  <span className="text-[var(--text-muted)]">→</span>

                  <button
                    type="button"
                    onClick={() => onLookupIp(ev.destIp)}
                    className="font-mono text-[11px] text-[var(--text-primary)] hover:text-[var(--accent)]"
                    title="Lookup destination IP"
                  >
                    {ev.destIp}
                    {ev.destPort ? `:${ev.destPort}` : ""}
                  </button>

                  <span className="rounded bg-[var(--bg)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--text-secondary)]">
                    {ev.protocol}
                    {ev.tcpFlags ? ` [${ev.tcpFlags}]` : ""}
                  </span>

                  {ev.interfaceIn && (
                    <span className="font-mono text-[10px] text-[var(--text-muted)]">
                      in={ev.interfaceIn}
                    </span>
                  )}

                  {ev.repeatCount > 1 && (
                    <StatusBadge level="warning" label={`×${ev.repeatCount}`} />
                  )}
                </div>

                <div className="truncate font-mono text-[11px] text-[var(--text-secondary)]">
                  {ev.rawSummary}
                </div>
              </div>
            </div>

            {isOpen && (
              <div className="border-t border-[var(--border)] bg-[var(--bg)] px-9 py-3 space-y-3">
                <div>
                  <div className="mb-1 text-[10px] font-semibold uppercase tracking-wide text-[var(--text-secondary)]">
                    Detected Fields
                  </div>
                  <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2 lg:grid-cols-3">
                    {detectedFields.map(([fk, fv]) => {
                      const filterKey =
                        fk === "source_ip"
                          ? "src"
                          : fk === "dest_ip"
                            ? "dst"
                            : fk === "dest_port"
                              ? "dpt"
                              : fk === "source_port"
                                ? "spt"
                                : fk === "protocol"
                                  ? "proto"
                                  : fk === "tcp_flags"
                                    ? "flags"
                                    : fk;
                      const supportsQuickFilter = [
                        "action",
                        "src",
                        "dst",
                        "dpt",
                        "spt",
                        "proto",
                        "in",
                        "out",
                        "country",
                        "asn",
                        "flags",
                        "source",
                      ].includes(filterKey);

                      return (
                        <div
                          key={`${fk}-${fv}`}
                          className="flex items-center justify-between gap-1 rounded border border-[var(--border)] bg-[var(--card)] px-2 py-1 font-mono text-[11px]"
                        >
                          <span className="truncate">
                            <span className="text-[var(--text-muted)]">{fk}=</span>
                            <span className="text-[var(--text-primary)]">{fv}</span>
                          </span>
                          {supportsQuickFilter && (
                            <span className="flex items-center gap-0.5 shrink-0">
                              <button
                                type="button"
                                onClick={() => onAppendFilter(`${filterKey}="${fv}"`)}
                                className="rounded p-0.5 text-[var(--text-muted)] hover:text-[var(--ok)]"
                                title={`Filter + ${filterKey}="${fv}"`}
                              >
                                <Plus className="h-3 w-3" />
                              </button>
                              <button
                                type="button"
                                onClick={() => onAppendFilter(`${filterKey}!="${fv}"`)}
                                className="rounded p-0.5 text-[var(--text-muted)] hover:text-[var(--crit)]"
                                title={`Filter - ${filterKey}!="${fv}"`}
                              >
                                <Minus className="h-3 w-3" />
                              </button>
                            </span>
                          )}
                        </div>
                      );
                    })}
                  </div>
                </div>

                {ev.rawLine && (
                  <div>
                    <div className="mb-1 text-[10px] font-semibold uppercase tracking-wide text-[var(--text-secondary)]">
                      Raw Kernel / UFW Log Line
                    </div>
                    <pre className="overflow-x-auto rounded border border-[var(--border)] bg-[var(--card)] p-2 font-mono text-[11px] text-[var(--text-primary)] whitespace-pre-wrap break-all">
                      {ev.rawLine}
                    </pre>
                  </div>
                )}
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
}

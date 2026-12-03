import { useMemo, useState } from "react";
import { Play, Search } from "lucide-react";
import { StatusBadge } from "@/components/shared/StatusBadge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { formatBytes } from "@/lib/utils";
import type { DockerContainerInfo } from "@/types/telemetry";

type ContainerFilter = "all" | "running" | "unhealthy";

export function ContainerTable({
  containers,
  activeContainerId,
  onSelectFollow,
}: {
  containers: DockerContainerInfo[];
  activeContainerId: string | null;
  onSelectFollow: (container: DockerContainerInfo) => void;
}) {
  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState<ContainerFilter>("all");
  const [groupByCompose, setGroupByCompose] = useState(true);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return containers.filter((c) => {
      if (filter === "running" && c.state !== "running") return false;
      if (filter === "unhealthy" && c.health !== "unhealthy" && c.state === "running") {
        return false;
      }
      if (!q) return true;
      return (
        c.name.toLowerCase().includes(q) ||
        c.image.toLowerCase().includes(q) ||
        (c.composeProject?.toLowerCase().includes(q) ?? false)
      );
    });
  }, [containers, filter, search]);

  const groups = useMemo(() => {
    if (!groupByCompose) {
      return [["Containers", filtered] as const];
    }
    const map = new Map<string, DockerContainerInfo[]>();
    for (const c of filtered) {
      const key = c.composeProject || "standalone";
      const list = map.get(key) ?? [];
      list.push(c);
      map.set(key, list);
    }
    return Array.from(map.entries());
  }, [filtered, groupByCompose]);

  return (
    <div className="flex flex-col gap-3 rounded-lg border border-[var(--border)] bg-[var(--card)] p-3 text-xs">
      <div className="relative">
        <Search className="absolute left-2.5 top-2 h-3.5 w-3.5 text-[var(--text-muted)]" />
        <Input
          data-sentinel-search="true"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Filter containers..."
          className="h-8 pl-8 text-xs"
        />
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-1">
          {(["all", "running", "unhealthy"] as const).map((f) => (
            <button
              key={f}
              type="button"
              onClick={() => setFilter(f)}
              className={`rounded px-2 py-1 text-[11px] font-medium border transition-colors ${
                filter === f
                  ? "border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--accent)]"
                  : "border-[var(--border)] bg-[var(--bg)] text-[var(--text-secondary)]"
              }`}
            >
              {f === "all" ? "All" : f === "running" ? "Running" : "Unhealthy"}
            </button>
          ))}
        </div>
        <label className="flex items-center gap-1.5 text-[11px] text-[var(--text-secondary)]">
          <span>Compose group</span>
          <Switch checked={groupByCompose} onCheckedChange={setGroupByCompose} />
        </label>
      </div>

      {filtered.length === 0 ? (
        <div className="py-8 text-center text-xs text-[var(--text-secondary)]">
          No Docker containers match this filter.
        </div>
      ) : (
        <div className="space-y-3 max-h-[34rem] overflow-y-auto pr-1">
          {groups.map(([groupName, items]) => (
            <div key={groupName} className="space-y-1.5">
              {groupByCompose && (
                <div className="text-[10px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                  {groupName} ({items.length})
                </div>
              )}
              {items.map((c) => {
                const isSelected = activeContainerId === c.id;
                const badgeLevel =
                  c.health === "unhealthy"
                    ? "critical"
                    : c.state === "running"
                      ? "ok"
                      : c.state === "restarting"
                        ? "warning"
                        : "muted";
                return (
                  <div
                    key={c.id}
                    data-testid={`docker-container-row-${c.name}`}
                    className={`rounded-md border p-2.5 transition-colors ${
                      isSelected
                        ? "border-[var(--accent)] bg-[var(--accent-soft)]"
                        : "border-[var(--border)] bg-[var(--bg)] hover:bg-[var(--card-hover)]"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="flex items-center gap-1.5 min-w-0">
                        <span
                          className={`h-2 w-2 shrink-0 rounded-full ${
                            c.health === "unhealthy"
                              ? "bg-[var(--crit)]"
                              : c.state === "running"
                                ? "bg-[var(--ok)]"
                                : "bg-[var(--text-muted)]"
                          }`}
                        />
                        <span className="font-mono font-semibold text-[var(--text-primary)] truncate">
                          {c.name}
                        </span>
                      </span>
                      <StatusBadge
                        level={badgeLevel}
                        label={c.health ? `${c.state} · ${c.health}` : c.state}
                      />
                    </div>
                    <div className="mt-0.5 truncate pl-3.5 font-mono text-[10px] text-[var(--text-secondary)]">
                      {c.image}
                    </div>
                    <div className="mt-1.5 flex items-center justify-between gap-2">
                      <span className="font-mono text-[10px] text-[var(--text-secondary)] tabular-nums">
                        CPU {c.cpuPercent != null ? `${c.cpuPercent.toFixed(1)}%` : "—"} · Mem{" "}
                        {c.memoryBytes != null ? formatBytes(c.memoryBytes) : "—"} · ↺ {c.restarts}
                      </span>
                      <Button
                        size="sm"
                        variant={isSelected ? "signal" : "outline"}
                        onClick={() => onSelectFollow(c)}
                        className="h-6 px-2 text-[11px]"
                      >
                        <Play className="h-3 w-3" />
                        Logs
                      </Button>
                    </div>
                  </div>
                );
              })}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

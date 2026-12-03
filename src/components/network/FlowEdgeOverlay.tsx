import { useEffect, useState, type RefObject } from "react";

export type FlowEdgeTone = "uplink" | "vpn" | "openvpn3" | "bridge" | "down";

export interface FlowEdgeSpec {
  id: string;
  from: string;
  to: string;
  direction?: "horizontal" | "vertical";
  tone: FlowEdgeTone;
  active: boolean;
  rateBps?: number;
  label?: string;
}

interface ComputedPath {
  id: string;
  d: string;
  midX: number;
  midY: number;
  tone: FlowEdgeTone;
  active: boolean;
  strokeWidth: number;
  label?: string;
}

const EDGE_COLOR_TOKEN: Record<FlowEdgeTone, string> = {
  uplink: "var(--topology-uplink)",
  vpn: "var(--topology-vpn)",
  openvpn3: "var(--ovpn3)",
  bridge: "var(--topology-bridge)",
  down: "var(--text-muted)",
};

function computeStrokeWidth(tone: FlowEdgeTone, active: boolean, rateBps?: number): number {
  if (tone === "down") return 1.4;
  if (!active || !rateBps || rateBps <= 0) return 1.8;
  // Logarithmic bandwidth scaling between 2px and 3.6px
  const scaled = 1.8 + Math.log10(Math.max(100, rateBps) / 100) * 0.45;
  return Math.min(3.6, Math.max(2, Number(scaled.toFixed(2))));
}

export function FlowEdgeOverlay({
  containerRef,
  edges,
  animate,
  layoutKey,
}: {
  containerRef: RefObject<HTMLDivElement | null>;
  edges: FlowEdgeSpec[];
  animate: boolean;
  layoutKey: string;
}) {
  const [size, setSize] = useState({ width: 0, height: 0 });
  const [paths, setPaths] = useState<ComputedPath[]>([]);

  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;

    const compute = () => {
      const rootRect = container.getBoundingClientRect();
      if (rootRect.width === 0 || rootRect.height === 0) {
        setPaths([]);
        return;
      }
      setSize({ width: rootRect.width, height: rootRect.height });

      const anchorMap = new Map<string, DOMRect>();
      const nodes = container.querySelectorAll<HTMLElement>("[data-flow-node-id]");
      nodes.forEach((el) => {
        const id = el.getAttribute("data-flow-node-id");
        if (id) anchorMap.set(id, el.getBoundingClientRect());
      });

      const next: ComputedPath[] = [];
      for (const edge of edges) {
        const src = anchorMap.get(edge.from);
        const dst = anchorMap.get(edge.to);
        if (!src || !dst) continue;

        const strokeWidth = computeStrokeWidth(edge.tone, edge.active, edge.rateBps);
        if (edge.direction === "vertical") {
          const x1 = src.left + src.width / 2 - rootRect.left;
          const y1 = src.bottom - rootRect.top;
          const x2 = dst.left + dst.width / 2 - rootRect.left;
          const y2 = dst.top - rootRect.top;
          const midX = (x1 + x2) / 2;
          const midY = (y1 + y2) / 2;
          next.push({
            id: edge.id,
            d: `M ${x1} ${y1} C ${x1} ${midY}, ${x2} ${midY}, ${x2} ${y2}`,
            midX,
            midY,
            tone: edge.tone,
            active: edge.active,
            strokeWidth,
            label: edge.label,
          });
        } else {
          const leftToRight = src.left <= dst.left;
          const x1 = (leftToRight ? src.right : src.left) - rootRect.left;
          const y1 = src.top + src.height / 2 - rootRect.top;
          const x2 = (leftToRight ? dst.left : dst.right) - rootRect.left;
          const y2 = dst.top + dst.height / 2 - rootRect.top;
          const dx = Math.max(24, Math.abs(x2 - x1) * 0.45);
          const cx1 = leftToRight ? x1 + dx : x1 - dx;
          const cx2 = leftToRight ? x2 - dx : x2 + dx;
          next.push({
            id: edge.id,
            d: `M ${x1} ${y1} C ${cx1} ${y1}, ${cx2} ${y2}, ${x2} ${y2}`,
            midX: (x1 + x2) / 2,
            midY: (y1 + y2) / 2,
            tone: edge.tone,
            active: edge.active,
            strokeWidth,
            label: edge.label,
          });
        }
      }
      setPaths(next);
    };

    compute();
    const ro =
      typeof ResizeObserver !== "undefined" ? new ResizeObserver(compute) : null;
    ro?.observe(container);
    window.addEventListener("resize", compute);
    return () => {
      ro?.disconnect();
      window.removeEventListener("resize", compute);
    };
  }, [containerRef, edges, layoutKey]);

  if (paths.length === 0 || size.width === 0) return null;

  return (
    <svg
      width={size.width}
      height={size.height}
      viewBox={`0 0 ${size.width} ${size.height}`}
      className="pointer-events-none absolute inset-0 z-0"
      aria-hidden="true"
    >
      <defs>
        {(Object.keys(EDGE_COLOR_TOKEN) as FlowEdgeTone[]).map((tone) => (
          <marker
            key={tone}
            id={`skopra-arrow-${tone}`}
            viewBox="0 0 10 10"
            refX="8"
            refY="5"
            markerWidth="6"
            markerHeight="6"
            orient="auto-start-reverse"
          >
            <path d="M 0 1 L 10 5 L 0 9 z" fill={EDGE_COLOR_TOKEN[tone]} />
          </marker>
        ))}
      </defs>

      {paths.map((p) => {
        const stroke = EDGE_COLOR_TOKEN[p.tone];
        const labelW = p.label ? Math.max(34, p.label.length * 6.2 + 12) : 0;
        return (
          <g key={p.id}>
            <path
              d={p.d}
              fill="none"
              stroke={stroke}
              strokeWidth={p.strokeWidth}
              strokeOpacity={p.tone === "down" ? 0.45 : 0.85}
              strokeDasharray={p.tone === "down" ? "4 4" : undefined}
              markerEnd={`url(#skopra-arrow-${p.tone})`}
              className={animate && p.active && p.tone !== "down" ? "skopra-flow-line-active" : undefined}
            />
            {p.label && (
              <g transform={`translate(${p.midX}, ${p.midY})`}>
                <rect
                  x={-labelW / 2}
                  y={-9}
                  width={labelW}
                  height={18}
                  rx={4}
                  fill="var(--card)"
                  stroke="var(--border-strong)"
                  strokeWidth={1}
                />
                <text
                  x={0}
                  y={3}
                  textAnchor="middle"
                  fill="var(--text-primary)"
                  fontSize="9.5"
                  fontFamily="JetBrains Mono, ui-monospace, monospace"
                >
                  {p.label}
                </text>
              </g>
            )}
          </g>
        );
      })}
    </svg>
  );
}

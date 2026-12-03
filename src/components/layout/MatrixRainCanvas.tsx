import { useEffect, useRef, useState } from "react";
import { useSentinelStore } from "@/store/useSentinelStore";

export function MatrixRainCanvas() {
  const theme = useSentinelStore((s) => s.theme);
  const matrixRainEnabled = useSentinelStore((s) => s.matrixRainEnabled);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [reducedMotion, setReducedMotion] = useState(false);

  useEffect(() => {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") return;
    const mq = window.matchMedia("(prefers-reduced-motion: reduce)");
    setReducedMotion(mq.matches);
    const onChange = (e: MediaQueryListEvent) => setReducedMotion(e.matches);
    mq.addEventListener?.("change", onChange);
    return () => mq.removeEventListener?.("change", onChange);
  }, []);

  const active = theme === "matrix" && matrixRainEnabled && !reducedMotion;

  useEffect(() => {
    if (!active) return;
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const glyphs = "01ABCDEFGHIJKLMNOPQRSTUVWXYZ$+-*/=%\"'#&_(),.;:?!\\|{}<>[]";
    const fontSize = 14;
    let columns = 0;
    let drops: number[] = [];
    let rafId: number | null = null;
    let lastTick = 0;
    let paused = document.hidden;

    const resize = () => {
      canvas.width = window.innerWidth;
      canvas.height = window.innerHeight;
      columns = Math.max(1, Math.floor(canvas.width / fontSize));
      drops = Array.from({ length: columns }, () => Math.floor(Math.random() * -40));
    };

    const accentColor =
      getComputedStyle(document.documentElement).getPropertyValue("--accent").trim() ||
      "currentColor";
    const bgColor =
      getComputedStyle(document.documentElement).getPropertyValue("--bg").trim() ||
      "transparent";

    const draw = (now: number) => {
      if (paused) return;
      if (now - lastTick >= 55) {
        lastTick = now;
        ctx.fillStyle = bgColor;
        ctx.globalAlpha = 0.16;
        ctx.fillRect(0, 0, canvas.width, canvas.height);

        ctx.globalAlpha = 1;
        ctx.fillStyle = accentColor;
        ctx.font = `${fontSize}px "JetBrains Mono", monospace`;

        for (let i = 0; i < drops.length; i++) {
          const text = glyphs[Math.floor(Math.random() * glyphs.length)];
          ctx.fillText(text, i * fontSize, drops[i] * fontSize);
          if (drops[i] * fontSize > canvas.height && Math.random() > 0.975) {
            drops[i] = 0;
          }
          drops[i]++;
        }
      }
      rafId = window.requestAnimationFrame(draw);
    };

    const onVisibility = () => {
      paused = document.hidden;
      if (!paused && rafId == null) {
        lastTick = performance.now();
        rafId = window.requestAnimationFrame(draw);
      } else if (paused && rafId != null) {
        window.cancelAnimationFrame(rafId);
        rafId = null;
      }
    };

    resize();
    window.addEventListener("resize", resize);
    document.addEventListener("visibilitychange", onVisibility);
    if (!paused) {
      rafId = window.requestAnimationFrame(draw);
    }

    return () => {
      window.removeEventListener("resize", resize);
      document.removeEventListener("visibilitychange", onVisibility);
      if (rafId != null) {
        window.cancelAnimationFrame(rafId);
      }
    };
  }, [active]);

  if (!active) return null;

  return (
    <canvas
      ref={canvasRef}
      aria-hidden="true"
      data-testid="matrix-rain-canvas"
      className="pointer-events-none fixed inset-0 z-0 opacity-[0.08]"
    />
  );
}

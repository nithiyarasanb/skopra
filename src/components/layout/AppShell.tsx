import { useEffect, type ReactNode } from "react";
import { AlertTriangle, X } from "lucide-react";
import { getVisibleNavItems } from "@/lib/navRegistry";
import { useAuthStore } from "@/store/useAuthStore";
import { useFeatureStore } from "@/store/useFeatureStore";
import { useSkopraStore } from "@/store/useSkopraStore";
import { ToastHost } from "@/components/shared/ToastHost";
import { IpLookupDrawer } from "@/components/firewall/IpLookupDrawer";
import { Sidebar } from "./Sidebar";
import { TopBar } from "./TopBar";
import { MatrixRainCanvas } from "./MatrixRainCanvas";

export function AppShell({ children }: { children: ReactNode }) {
  const setActiveSection = useSkopraStore((s) => s.setActiveSection);
  const refreshAll = useSkopraStore((s) => s.refreshAll);
  const lastError = useSkopraStore((s) => s.lastError);
  const clearError = useSkopraStore((s) => s.clearError);
  const features = useFeatureStore((s) => s.features);
  const lock = useAuthStore((s) => s.lock);
  const authRequired = useAuthStore((s) => s.required);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      const inInput =
        target &&
        (target.tagName === "INPUT" ||
          target.tagName === "TEXTAREA" ||
          target.isContentEditable);

      if (e.ctrlKey && !e.metaKey && !e.altKey && (e.key === "l" || e.key === "L")) {
        if (authRequired) {
          e.preventDefault();
          void lock();
        }
        return;
      }

      if (e.key === "Escape" && inInput && target) {
        target.blur();
        return;
      }
      if (inInput || e.metaKey || e.ctrlKey || e.altKey) return;

      if (e.key === "/") {
        const searchEl = document.querySelector<HTMLInputElement>(
          '[data-skopra-search="true"]'
        );
        if (searchEl) {
          e.preventDefault();
          searchEl.focus();
        }
        return;
      }

      if (e.key === "r" || e.key === "R") {
        e.preventDefault();
        void refreshAll();
        return;
      }

      const visible = getVisibleNavItems(features);
      const match = visible.find((item) => item.shortcut === e.key);
      if (match) {
        e.preventDefault();
        setActiveSection(match.id);
      }
    };

    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [setActiveSection, refreshAll, features, lock, authRequired]);

  return (
    <div className="skopra-surface relative flex h-screen w-screen overflow-hidden bg-[var(--bg)] text-[var(--text-primary)]">
      <MatrixRainCanvas />
      <Sidebar />
      <div className="relative z-10 flex min-w-0 flex-1 flex-col">
        <TopBar />
        {lastError && (
          <div className="flex items-center justify-between gap-3 border-b border-[var(--warn-border)] bg-[var(--warn-soft)] px-4 py-2 text-xs text-[var(--text-primary)]">
            <span className="flex items-center gap-2">
              <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-[var(--warn)]" />
              <span>{lastError}</span>
            </span>
            <button
              type="button"
              onClick={clearError}
              className="rounded p-0.5 text-[var(--warn)] hover:bg-[var(--card-hover)]"
              aria-label="Dismiss banner"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        )}
        <main className="min-h-0 flex-1 overflow-y-auto p-4 lg:p-5">{children}</main>
        <ToastHost />
        <IpLookupDrawer />
      </div>
    </div>
  );
}

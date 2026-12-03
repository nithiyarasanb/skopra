import { create } from "zustand";
import { isTauriRuntime, sentinelApi } from "@/lib/tauri";
import type { DockerLogBatch, DockerLogLine } from "@/types/telemetry";

export const MAX_STREAM_TABS = 3;
export const MAX_RING_LINES = 5000;

export interface ContainerLogTabState {
  containerId: string;
  containerName: string;
  lines: DockerLogLine[];
  droppedCount: number;
  paused: boolean;
  streaming: boolean;
  streamEnded: boolean;
  endReason: string | null;
  tail: number;
  since: string;
  regexFilter: string;
  showStdout: boolean;
  showStderr: boolean;
  showTimestamps: boolean;
  autoScroll: boolean;
  wrapLines: boolean;
  jsonExpand: boolean;
}

function createEmptyTab(containerId: string, containerName: string): ContainerLogTabState {
  return {
    containerId,
    containerName,
    lines: [],
    droppedCount: 0,
    paused: false,
    streaming: false,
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
  };
}

interface DockerLogStoreState {
  tabs: ContainerLogTabState[];
  activeContainerId: string | null;
  error: string | null;
  openStream: (
    containerId: string,
    containerName: string,
    opts?: { tail?: number; since?: string; regexFilter?: string }
  ) => Promise<void>;
  closeStream: (containerId: string) => Promise<void>;
  setActiveContainerId: (containerId: string | null) => void;
  setPaused: (containerId: string, paused: boolean) => Promise<void>;
  updateTabOptions: (
    containerId: string,
    patch: Partial<
      Pick<
        ContainerLogTabState,
        | "tail"
        | "since"
        | "regexFilter"
        | "showStdout"
        | "showStderr"
        | "showTimestamps"
        | "autoScroll"
        | "wrapLines"
        | "jsonExpand"
      >
    >
  ) => void;
  appendBatch: (batch: DockerLogBatch) => void;
  clearBuffer: (containerId: string) => void;
  clearAllOnLock: () => void;
}

export const useDockerLogStore = create<DockerLogStoreState>((set, get) => ({
  tabs: [],
  activeContainerId: null,
  error: null,

  openStream: async (containerId, containerName, opts) => {
    const state = get();
    const existing = state.tabs.find((t) => t.containerId === containerId);
    if (!existing && state.tabs.length >= MAX_STREAM_TABS) {
      set({
        error: `Maximum ${MAX_STREAM_TABS} concurrent container log streams reached. Close one tab first.`,
      });
      return;
    }

    const tail = opts?.tail ?? existing?.tail ?? 200;
    const since = opts?.since ?? existing?.since ?? "";
    const regexFilter = opts?.regexFilter ?? existing?.regexFilter ?? "";

    const nextTab: ContainerLogTabState = {
      ...(existing ?? createEmptyTab(containerId, containerName)),
      containerName,
      lines: existing ? [] : [],
      droppedCount: 0,
      tail,
      since,
      regexFilter,
      paused: false,
      streaming: true,
      streamEnded: false,
      endReason: null,
    };

    const nextTabs = existing
      ? state.tabs.map((t) => (t.containerId === containerId ? nextTab : t))
      : [...state.tabs, nextTab];

    set({ tabs: nextTabs, activeContainerId: containerId, error: null });

    if (!isTauriRuntime()) return;
    try {
      await sentinelApi.startDockerLogStream({
        id: containerId,
        tail,
        since: since || undefined,
        regexFilter: regexFilter || undefined,
      });
    } catch (err) {
      set((curr) => ({
        error: err instanceof Error ? err.message : String(err),
        tabs: curr.tabs.map((t) =>
          t.containerId === containerId ? { ...t, streaming: false } : t
        ),
      }));
    }
  },

  closeStream: async (containerId) => {
    if (isTauriRuntime()) {
      await sentinelApi.stopDockerLogStream(containerId).catch(() => {});
    }
    set((state) => {
      const remaining = state.tabs.filter((t) => t.containerId !== containerId);
      const nextActive =
        state.activeContainerId === containerId
          ? remaining[remaining.length - 1]?.containerId ?? null
          : state.activeContainerId;
      return { tabs: remaining, activeContainerId: nextActive, error: null };
    });
  },

  setActiveContainerId: (activeContainerId) => set({ activeContainerId }),

  setPaused: async (containerId, paused) => {
    set((state) => ({
      tabs: state.tabs.map((t) => (t.containerId === containerId ? { ...t, paused } : t)),
    }));
    if (isTauriRuntime()) {
      await sentinelApi.setDockerLogPaused(containerId, paused).catch(() => {});
    }
  },

  updateTabOptions: (containerId, patch) => {
    set((state) => ({
      tabs: state.tabs.map((t) => (t.containerId === containerId ? { ...t, ...patch } : t)),
    }));
  },

  appendBatch: (batch) => {
    set((state) => ({
      tabs: state.tabs.map((tab) => {
        if (tab.containerId !== batch.containerId) return tab;
        const combined =
          batch.lines.length > 0 ? [...tab.lines, ...batch.lines].slice(-MAX_RING_LINES) : tab.lines;
        const overflow = Math.max(0, tab.lines.length + batch.lines.length - MAX_RING_LINES);
        return {
          ...tab,
          lines: combined,
          droppedCount: tab.droppedCount + batch.droppedCount + overflow,
          streaming: batch.streamEnded ? false : tab.streaming,
          streamEnded: batch.streamEnded || tab.streamEnded,
          endReason: batch.endReason ?? tab.endReason,
        };
      }),
    }));
  },

  clearBuffer: (containerId) => {
    set((state) => ({
      tabs: state.tabs.map((t) =>
        t.containerId === containerId ? { ...t, lines: [], droppedCount: 0 } : t
      ),
    }));
  },

  clearAllOnLock: () => {
    set({ tabs: [], activeContainerId: null, error: null });
  },
}));

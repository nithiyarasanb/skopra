import { create } from "zustand";
import { isTauriRuntime, sentinelApi } from "@/lib/tauri";
import type { AuthLockState, AuthStatus, CommandError } from "@/types/telemetry";

interface AuthStoreState {
  status: AuthLockState;
  required: boolean;
  idleLockMinutes: number;
  retryAfterSecs: number;
  loading: boolean;
  busy: boolean;
  error: string | null;
  onLockCleanup?: () => void;
  registerLockCleanup: (fn: () => void) => void;
  applyStatus: (status: AuthStatus) => void;
  bootstrapAuth: () => Promise<() => void>;
  setInitialPassword: (password: string) => Promise<void>;
  login: (password: string) => Promise<void>;
  lock: () => Promise<void>;
  changePassword: (currentPassword: string, newPassword: string, confirmed: boolean) => Promise<void>;
  setIdleLock: (minutes: number, confirmed: boolean) => Promise<void>;
  setAuthRequired: (required: boolean, currentPassword: string | null, confirmed: boolean) => Promise<void>;
  clearError: () => void;
}

export function extractCommandError(err: unknown): {
  message: string;
  retryAfterSecs?: number;
} {
  if (typeof err === "object" && err !== null) {
    const obj = err as Partial<CommandError>;
    if (typeof obj.message === "string") {
      return {
        message: obj.hint ? `${obj.message} (${obj.hint})` : obj.message,
        retryAfterSecs: typeof obj.retryAfterSecs === "number" ? obj.retryAfterSecs : undefined,
      };
    }
  }
  return { message: err instanceof Error ? err.message : String(err) };
}

export const useAuthStore = create<AuthStoreState>((set, get) => ({
  status: isTauriRuntime() ? "locked" : "unlocked",
  required: true,
  idleLockMinutes: 10,
  retryAfterSecs: 0,
  loading: isTauriRuntime(),
  busy: false,
  error: null,
  onLockCleanup: undefined,

  registerLockCleanup: (fn) => set({ onLockCleanup: fn }),

  applyStatus: (next) => {
    const prev = get().status;
    set({
      status: next.status,
      required: next.required,
      idleLockMinutes: next.idleLockMinutes,
      retryAfterSecs: next.retryAfterSecs ?? 0,
      loading: false,
    });
    if (next.status === "locked" && prev !== "locked") {
      get().onLockCleanup?.();
    }
  },

  bootstrapAuth: async () => {
    if (!isTauriRuntime()) {
      set({ status: "unlocked", loading: false });
      return () => {};
    }

    try {
      const status = await sentinelApi.getAuthStatus();
      get().applyStatus(status);
    } catch (err) {
      const parsed = extractCommandError(err);
      set({ loading: false, error: parsed.message });
    }

    const unlisten = await sentinelApi.onTelemetryEvent<AuthStatus>("telemetry://auth", (s) => {
      get().applyStatus(s);
    });

    const timer = window.setInterval(() => {
      const current = get().retryAfterSecs;
      if (current > 0) {
        set({ retryAfterSecs: current - 1 });
      }
    }, 1000);

    return () => {
      unlisten();
      window.clearInterval(timer);
    };
  },

  setInitialPassword: async (password) => {
    set({ busy: true, error: null });
    try {
      if (!isTauriRuntime()) {
        set({ status: "unlocked", busy: false });
        return;
      }
      const next = await sentinelApi.setInitialPassword(password);
      get().applyStatus(next);
      set({ busy: false });
    } catch (err) {
      const parsed = extractCommandError(err);
      set({
        busy: false,
        error: parsed.message,
        retryAfterSecs: parsed.retryAfterSecs ?? get().retryAfterSecs,
      });
      throw err;
    }
  },

  login: async (password) => {
    set({ busy: true, error: null });
    try {
      if (!isTauriRuntime()) {
        set({ status: "unlocked", busy: false });
        return;
      }
      const next = await sentinelApi.login(password);
      get().applyStatus(next);
      set({ busy: false, error: null });
    } catch (err) {
      const parsed = extractCommandError(err);
      set({
        busy: false,
        error: parsed.message,
        retryAfterSecs: parsed.retryAfterSecs ?? get().retryAfterSecs,
      });
      throw err;
    }
  },

  lock: async () => {
    if (!isTauriRuntime()) {
      set({ status: "locked", error: null });
      get().onLockCleanup?.();
      return;
    }
    const next = await sentinelApi.lockApp();
    get().applyStatus(next);
  },

  changePassword: async (currentPassword, newPassword, confirmed) => {
    set({ busy: true, error: null });
    try {
      if (isTauriRuntime()) {
        await sentinelApi.changePassword(currentPassword, newPassword, confirmed);
      }
      set({ busy: false });
    } catch (err) {
      const parsed = extractCommandError(err);
      set({ busy: false, error: parsed.message });
      throw err;
    }
  },

  setIdleLock: async (minutes, confirmed) => {
    if (!isTauriRuntime()) {
      set({ idleLockMinutes: minutes });
      return;
    }
    const next = await sentinelApi.setIdleLock(minutes, confirmed);
    get().applyStatus(next);
  },

  setAuthRequired: async (required, currentPassword, confirmed) => {
    if (!isTauriRuntime()) {
      set({ required });
      return;
    }
    const next = await sentinelApi.setAuthRequired(required, currentPassword, confirmed);
    get().applyStatus(next);
  },

  clearError: () => set({ error: null }),
}));

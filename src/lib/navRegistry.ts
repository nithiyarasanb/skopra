import {
  Activity,
  Bell,
  Box,
  Cpu,
  Layers,
  LayoutDashboard,
  Network,
  ScrollText,
  Settings,
  ShieldCheck,
} from "lucide-react";
import type { FeatureId, FeatureStateDto, NavSection } from "@/types/telemetry";

export interface NavItemDef {
  id: NavSection;
  label: string;
  title: string;
  feature?: FeatureId;
  icon: typeof Activity;
}

export const NAV_ITEMS: NavItemDef[] = [
  { id: "overview", label: "Overview", title: "Overview", icon: Activity },
  { id: "system", label: "System", title: "System Telemetry", icon: Cpu },
  { id: "network", label: "Networking", title: "Networking", icon: Network },
  {
    id: "services",
    label: "Services",
    title: "Services",
    feature: "serviceMonitoring",
    icon: Layers,
  },
  {
    id: "security",
    label: "Security",
    title: "Security & Antivirus",
    feature: "securityScanner",
    icon: ShieldCheck,
  },
  { id: "docker", label: "Docker", title: "Docker", feature: "dockerLogs", icon: Box },
  {
    id: "dashboards",
    label: "Dashboards",
    title: "Dashboards",
    feature: "dashboards",
    icon: LayoutDashboard,
  },
  { id: "logs", label: "Journal Logs", title: "Journal Logs", feature: "journalViewer", icon: ScrollText },
  { id: "alerts", label: "Alerts", title: "Alerts", icon: Bell },
  { id: "settings", label: "Settings", title: "Settings", icon: Settings },
];

const SHORTCUT_KEYS = ["1", "2", "3", "4", "5", "6", "7", "8", "9", "0", "-", "="];

export function getVisibleNavItems(features: FeatureStateDto[]): Array<NavItemDef & { shortcut: string }> {
  const enabledSet = new Set(features.filter((f) => f.enabled).map((f) => f.id));
  return NAV_ITEMS.filter((item) => !item.feature || enabledSet.has(item.feature)).map(
    (item, idx) => ({
      ...item,
      shortcut: SHORTCUT_KEYS[idx] ?? "",
    })
  );
}

export function findNavItem(id: NavSection): NavItemDef {
  return NAV_ITEMS.find((item) => item.id === id) ?? NAV_ITEMS[0];
}

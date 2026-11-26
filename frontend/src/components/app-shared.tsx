import {
  Activity,
  BarChart3,
  Brain,
  LayoutGrid,
  ShieldAlert,
  TerminalSquare,
} from "lucide-react";
import type { ReactNode } from "react";

export type NavItem = {
  title: string;
  path: string;
  description: string;
  icon: ReactNode;
  subItems?: NavItem[];
};

export type SidebarNavGroup = {
  label?: string;
  items: NavItem[];
};

export const primaryNavItems: NavItem[] = [
  {
    title: "Overview",
    path: "/overview",
    description: "SOC telemetry, threat metrics, and system health",
    icon: <LayoutGrid className="size-4" />,
  },
  {
    title: "Live Monitoring",
    path: "/monitoring",
    description: "Active attacker sessions, command feed, and live shell",
    icon: <Activity className="size-4" />,
  },
  {
    title: "Attack Analytics",
    path: "/analytics",
    description: "Classification metrics, MITRE ATT&CK, and progression",
    icon: <BarChart3 className="size-4" />,
  },
  {
    title: "Session Explorer",
    path: "/sessions",
    description: "Forensic command timelines, shell replay, and curation",
    icon: <TerminalSquare className="size-4" />,
  },
  {
    title: "Threat Intelligence",
    path: "/intelligence",
    description: "CTI reports, MITRE evidence, and IOC explorer",
    icon: <ShieldAlert className="size-4" />,
  },
  {
    title: "Long-Term Memory",
    path: "/memory",
    description: "ChromaDB curated knowledge base and RAG retrieval",
    icon: <Brain className="size-4" />,
  },
];

// Matches Efferd Dashboard 3 hierarchy: standalone Overview at top, then grouped sections
export const navGroups: SidebarNavGroup[] = [
  {
    items: primaryNavItems.slice(0, 1),
  },
  {
    label: "Operations",
    items: primaryNavItems.slice(1, 3),
  },
  {
    label: "Investigation",
    items: primaryNavItems.slice(3, 5),
  },
  {
    label: "Knowledge",
    items: primaryNavItems.slice(5),
  },
];

export const navLinks: NavItem[] = primaryNavItems;

export function resolveActiveNavItem(pathname: string): NavItem {
  if (pathname === "/" || pathname === "") {
    return primaryNavItems[0];
  }
  const exact = primaryNavItems.find((item) => item.path === pathname);
  if (exact) return exact;
  const prefix = primaryNavItems.find(
    (item) => item.path !== "/" && pathname.startsWith(`${item.path}/`)
  );
  return prefix ?? primaryNavItems[0];
}

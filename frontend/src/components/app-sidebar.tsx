"use client";

import Link from "next/link";
import {
  Activity,
  Cpu,
  KeyRound,
  Plus,
  Search,
  Server,
  Settings,
  Shield,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarGroup,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
} from "@/components/ui/sidebar";
import { NavGroup } from "@/components/nav-group";
import { navGroups } from "@/components/app-shared";
import { useSoc } from "@/components/layout/soc-provider";
import { cn } from "@/lib/utils";

export function AppSidebar({ pathname }: { pathname?: string }) {
  const { health, connectionState, authStatus, setSettingsOpen } = useSoc();

  const backendDot =
    connectionState === "offline"
      ? "bg-red-500"
      : connectionState === "checking"
      ? "bg-neutral-400 animate-pulse"
      : "bg-emerald-500";

  const backendLabel =
    connectionState === "offline"
      ? "Offline"
      : connectionState === "checking"
      ? "Checking"
      : "Online";

  const llmDot = !health
    ? "bg-neutral-500"
    : health.llm_connected
    ? "bg-emerald-500"
    : "bg-amber-500";

  const llmLabel = !health
    ? "Unavailable"
    : health.llm_connected
    ? "Connected"
    : "Fallback";

  return (
    <Sidebar collapsible="icon" variant="inset">
      <SidebarHeader className="h-12 justify-center px-2 pt-1">
        <SidebarMenu>
          <SidebarMenuItem>
            <SidebarMenuButton
              tooltip="HONEYPOT AI — Cyber Deception Platform"
              render={<Link href="/overview" />}
              className="gap-2.5 rounded-md px-2 hover:bg-white/[0.05]"
            >
              <Shield className="size-4.5 shrink-0 text-foreground" />
              <div className="flex min-w-0 flex-1 items-baseline gap-1.5">
                <span className="truncate text-[14px] font-semibold tracking-tight text-foreground">
                  HONEYPOT AI
                </span>
              </div>
            </SidebarMenuButton>
          </SidebarMenuItem>
        </SidebarMenu>
      </SidebarHeader>

      <SidebarContent className="gap-1">
        {/* Quick action row matching Efferd Dashboard 3 */}
        <SidebarGroup className="py-1.5">
          <SidebarMenu>
            <SidebarMenuItem className="flex items-center gap-2">
              <SidebarMenuButton
                className="h-8 min-w-8 rounded-md bg-[#e5e5e5] px-2.5 text-[13px] font-medium text-[#171717] transition-colors hover:bg-white hover:text-[#171717] active:bg-white active:text-[#171717]"
                tooltip="New Shell Session"
                render={<Link href="/monitoring" />}
              >
                <Plus className="size-4" />
                <span>New Shell Session</span>
              </SidebarMenuButton>
              <Button
                aria-label="Search sessions"
                className="size-8 shrink-0 rounded-md border border-white/[0.08] bg-white/[0.03] text-neutral-300 hover:bg-white/[0.08] hover:text-foreground group-data-[collapsible=icon]:hidden"
                size="icon"
                variant="ghost"
                render={<Link href="/sessions" />}
              >
                <Search className="size-3.5" />
                <span className="sr-only">Search sessions</span>
              </Button>
            </SidebarMenuItem>
          </SidebarMenu>
        </SidebarGroup>

        {navGroups.map((group, index) => (
          <NavGroup
            key={`sidebar-group-${index}`}
            {...group}
            pathname={pathname}
          />
        ))}
      </SidebarContent>

      <SidebarFooter className="gap-2 p-2">
        {/* Inset dark status card matching Efferd Dashboard 3 bottom card */}
        <div className="space-y-2 rounded-lg border border-white/[0.07] bg-background/85 p-3 text-xs group-data-[collapsible=icon]:hidden">
          <div className="flex items-center justify-between">
            <span className="text-[10px] font-medium uppercase tracking-wider text-muted-foreground">
              Deception Runtime
            </span>
            <span className="font-mono text-[10px] text-muted-foreground">
              {health ? `${health.active_sessions} active` : "—"}
            </span>
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between gap-2">
              <span className="flex items-center gap-1.5 text-muted-foreground">
                <Server className="size-3.5" />
                <span>Backend API</span>
              </span>
              <span className="flex items-center gap-1.5 font-medium text-foreground">
                <span className={cn("size-1.5 rounded-full", backendDot)} />
                <span>{backendLabel}</span>
              </span>
            </div>

            <div className="flex items-center justify-between gap-2">
              <span className="flex items-center gap-1.5 text-muted-foreground">
                <Cpu className="size-3.5" />
                <span>LM Studio</span>
              </span>
              <span className="flex items-center gap-1.5 font-medium text-foreground">
                <span className={cn("size-1.5 rounded-full", llmDot)} />
                <span>{llmLabel}</span>
              </span>
            </div>

            {authStatus !== null && (
              <div className="flex items-center justify-between gap-2">
                <span className="flex items-center gap-1.5 text-muted-foreground">
                  <KeyRound className="size-3.5" />
                  <span>Admin Auth</span>
                </span>
                <span className="font-mono text-[10px] text-muted-foreground">
                  {authStatus.adminKeyConfigured ? "X-API-Key" : "Local Dev"}
                </span>
              </div>
            )}
          </div>
        </div>

        <SidebarMenu>
          <SidebarMenuItem>
            <SidebarMenuButton
              tooltip="Settings & LLM Model"
              onClick={() => setSettingsOpen(true)}
              size="sm"
              className="text-muted-foreground hover:bg-white/[0.05] hover:text-foreground"
            >
              <Settings className="size-4" />
              <span>Settings & LLM</span>
            </SidebarMenuButton>
          </SidebarMenuItem>
          <SidebarMenuItem>
            <SidebarMenuButton
              tooltip="System Status"
              render={<Link href="/overview" />}
              size="sm"
              className="text-muted-foreground hover:bg-white/[0.05] hover:text-foreground"
            >
              <Activity className="size-4" />
              <span>System status</span>
            </SidebarMenuButton>
          </SidebarMenuItem>
        </SidebarMenu>
      </SidebarFooter>
    </Sidebar>
  );
}

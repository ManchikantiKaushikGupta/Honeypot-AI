"use client";

import { usePathname } from "next/navigation";
import { SidebarInset, SidebarProvider } from "@/components/ui/sidebar";
import { AppHeader } from "@/components/app-header";
import { AppSidebar } from "@/components/app-sidebar";
import { SettingsDialog } from "@/components/layout/settings-dialog";
import { PageTransition } from "@/components/ui/transitions";

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname() || "/overview";

  return (
    <div className="min-h-svh overflow-x-clip bg-sidebar">
      <SidebarProvider className="relative min-h-svh">
        <AppSidebar pathname={pathname} />
        <SidebarInset className="min-w-0 bg-background md:peer-data-[variant=inset]:ml-0 dark:md:peer-data-[variant=inset]:shadow-[inset_0_1px_0_0_rgba(255,255,255,0.04),0_0_0_1px_rgba(255,255,255,0.04)]">
          <AppHeader pathname={pathname} />
          <div className="mx-auto flex w-full max-w-[1600px] flex-1 flex-col gap-4 p-4 md:p-6">
            <PageTransition routeKey={pathname} className="flex flex-1 flex-col gap-4">
              {children}
            </PageTransition>
          </div>
        </SidebarInset>
        <SettingsDialog />
      </SidebarProvider>
    </div>
  );
}

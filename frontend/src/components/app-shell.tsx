"use client";

import dynamic from "next/dynamic";
import { usePathname } from "next/navigation";
import { SidebarInset, SidebarProvider } from "@/components/ui/sidebar";
import { AppHeader } from "@/components/app-header";
import { AppSidebar } from "@/components/app-sidebar";
import { useSoc } from "@/components/layout/soc-provider";
import { PageTransition } from "@/components/ui/transitions";

const SettingsDialog = dynamic(
  () =>
    import("@/components/layout/settings-dialog").then((m) => m.SettingsDialog),
  { ssr: false }
);

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname() || "/";
  const { settingsOpen } = useSoc();

  if (pathname === "/") {
    return <>{children}</>;
  }

  return (
    <div className="overflow-hidden bg-sidebar">
      <SidebarProvider className="relative h-svh">
        <AppSidebar pathname={pathname} />
        <SidebarInset className="min-h-0 min-w-0 overflow-hidden md:peer-data-[variant=inset]:ml-0">
          <AppHeader pathname={pathname} />
          <div className="flex flex-1 flex-col gap-4 overflow-y-auto p-4 md:p-6">
            <div className="mx-auto flex w-full max-w-[1600px] flex-1 flex-col gap-4">
              <PageTransition routeKey={pathname} className="flex flex-1 flex-col gap-4">
                {children}
              </PageTransition>
            </div>
          </div>
        </SidebarInset>
        {settingsOpen ? <SettingsDialog /> : null}
      </SidebarProvider>
    </div>
  );
}

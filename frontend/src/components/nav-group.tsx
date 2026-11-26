"use client";

import Link from "next/link";
import {
  SidebarGroup,
  SidebarGroupLabel,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
} from "@/components/ui/sidebar";
import type { SidebarNavGroup } from "@/components/app-shared";

export function NavGroup({
  label,
  items,
  pathname,
}: SidebarNavGroup & { pathname?: string }) {
  const normalizedPath = pathname === "/" ? "/overview" : pathname;

  return (
    <SidebarGroup className="py-1.5">
      {label && (
        <SidebarGroupLabel className="h-6 text-[11px] font-normal text-muted-foreground/75">
          {label}
        </SidebarGroupLabel>
      )}
      <SidebarMenu>
        {items.map((item) => {
          const active =
            normalizedPath === item.path ||
            Boolean(normalizedPath?.startsWith(`${item.path}/`));
          return (
            <SidebarMenuItem key={item.path}>
              <SidebarMenuButton
                isActive={active}
                tooltip={item.title}
                render={<Link href={item.path} />}
                className={
                  active
                    ? "h-8 rounded-md bg-white/[0.09] text-[13px] font-medium text-foreground hover:bg-white/[0.11]"
                    : "h-8 rounded-md text-[13px] font-normal text-foreground/90 hover:bg-white/[0.05] hover:text-foreground"
                }
              >
                {item.icon}
                <span>{item.title}</span>
              </SidebarMenuButton>
            </SidebarMenuItem>
          );
        })}
      </SidebarMenu>
    </SidebarGroup>
  );
}

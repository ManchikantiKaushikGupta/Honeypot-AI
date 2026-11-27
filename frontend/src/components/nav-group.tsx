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
    <SidebarGroup>
      {label && <SidebarGroupLabel>{label}</SidebarGroupLabel>}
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

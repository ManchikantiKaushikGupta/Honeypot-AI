"use client";

import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import {
  Activity,
  BarChart3,
  Brain,
  ChevronDown,
  Cpu,
  Database,
  LayoutGrid,
  Menu,
  Shield,
  ShieldAlert,
  Terminal,
  TerminalSquare,
  X,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { IconSwap } from "@/components/ui/transitions";
import { cn } from "@/lib/utils";

interface NavDropdownItem {
  title: string;
  description: string;
  href: string;
  icon: typeof LayoutGrid;
}

const PLATFORM_ITEMS: NavDropdownItem[] = [
  {
    title: "SOC Overview",
    description: "Real-time telemetry, threat KPIs, and runtime status",
    href: "/overview",
    icon: LayoutGrid,
  },
  {
    title: "Live Monitoring",
    description: "Interactive simulated Ubuntu shell and live feed",
    href: "/monitoring",
    icon: Activity,
  },
  {
    title: "Attack Analytics",
    description: "MITRE ATT&CK distribution and classifier metrics",
    href: "/analytics",
    icon: BarChart3,
  },
  {
    title: "Session Explorer",
    description: "Forensic command timelines and session replay",
    href: "/sessions",
    icon: TerminalSquare,
  },
  {
    title: "Threat Intelligence",
    description: "Automated CTI reports, kill-chains, and IOCs",
    href: "/intelligence",
    icon: ShieldAlert,
  },
  {
    title: "Long-Term Memory",
    description: "ChromaDB curated knowledge base and RAG retrieval",
    href: "/memory",
    icon: Brain,
  },
];

const ARCHITECTURE_ITEMS: NavDropdownItem[] = [
  {
    title: "Deterministic VFS Shell",
    description: "Isolated Linux state simulation with zero host execution",
    href: "/monitoring",
    icon: Terminal,
  },
  {
    title: "Local LLM & Prompt Guard",
    description: "LM Studio adaptive responses with injection detection",
    href: "/overview",
    icon: Cpu,
  },
  {
    title: "MITRE ATT&CK Classifier",
    description: "11-category hybrid rule and ML intent classification",
    href: "/analytics",
    icon: Shield,
  },
  {
    title: "SQLite + ChromaDB Memory",
    description: "Authoritative session persistence and semantic RAG",
    href: "/memory",
    icon: Database,
  },
];

type OpenMenu = "platform" | "architecture" | null;

function HoneypotBrandMark({ className }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="currentColor"
      aria-hidden="true"
      className={cn("size-6 shrink-0", className)}
    >
      <rect x="2" y="3" width="4" height="4" rx="0.6" />
      <rect x="8" y="3" width="4" height="4" rx="0.6" />
      <rect x="14" y="3" width="4" height="4" rx="0.6" />
      <rect x="5" y="9" width="4" height="4" rx="0.6" />
      <rect x="11" y="9" width="4" height="4" rx="0.6" />
      <rect x="17" y="9" width="4" height="4" rx="0.6" />
      <rect x="2" y="15" width="4" height="4" rx="0.6" />
      <rect x="8" y="15" width="4" height="4" rx="0.6" />
      <rect x="14" y="15" width="4" height="4" rx="0.6" />
    </svg>
  );
}

export function LandingHeader() {
  const [scrolled, setScrolled] = useState(false);
  const [openMenu, setOpenMenu] = useState<OpenMenu>(null);
  const [mobileOpen, setMobileOpen] = useState(false);
  const navRef = useRef<HTMLDivElement>(null);
  const closeTimeoutRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    const onScroll = () => setScrolled(window.scrollY > 12);
    onScroll();
    window.addEventListener("scroll", onScroll, { passive: true });
    return () => window.removeEventListener("scroll", onScroll);
  }, []);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setOpenMenu(null);
        setMobileOpen(false);
      }
    };
    const onPointerDown = (e: MouseEvent) => {
      if (navRef.current && !navRef.current.contains(e.target as Node)) {
        setOpenMenu(null);
      }
    };
    document.addEventListener("keydown", onKeyDown);
    document.addEventListener("mousedown", onPointerDown);
    return () => {
      document.removeEventListener("keydown", onKeyDown);
      document.removeEventListener("mousedown", onPointerDown);
    };
  }, []);

  useEffect(() => {
    document.body.style.overflow = mobileOpen ? "hidden" : "";
    return () => {
      document.body.style.overflow = "";
    };
  }, [mobileOpen]);

  const handleMouseEnter = (menu: OpenMenu) => {
    if (closeTimeoutRef.current) {
      clearTimeout(closeTimeoutRef.current);
      closeTimeoutRef.current = null;
    }
    setOpenMenu(menu);
  };

  const handleMouseLeave = () => {
    closeTimeoutRef.current = setTimeout(() => {
      setOpenMenu(null);
    }, 140);
  };

  return (
    <header
      className={cn(
        "sticky top-0 z-50 w-full border-b transition-colors duration-200",
        scrolled
          ? "border-border/80 bg-background/85 backdrop-blur-xl"
          : "border-transparent bg-background/60 backdrop-blur-md"
      )}
    >
      <div
        ref={navRef}
        className="mx-auto flex h-16 w-full max-w-7xl items-center justify-between px-6 md:px-10"
      >
        {/* Left: Brand + Primary Nav */}
        <div className="flex items-center gap-9">
          <Link
            href="/"
            className="flex items-center gap-2.5 text-foreground transition-opacity hover:opacity-90"
            onClick={() => setOpenMenu(null)}
          >
            <HoneypotBrandMark />
            <span className="font-heading text-base font-semibold tracking-tight">
              Honeypot AI
            </span>
          </Link>

          <nav
            aria-label="Primary navigation"
            className="hidden items-center gap-1.5 md:flex"
          >
            {/* Platform Dropdown */}
            <div
              className="relative"
              onMouseEnter={() => handleMouseEnter("platform")}
              onMouseLeave={handleMouseLeave}
            >
              <button
                type="button"
                aria-expanded={openMenu === "platform"}
                aria-haspopup="true"
                onClick={() =>
                  setOpenMenu((prev) =>
                    prev === "platform" ? null : "platform"
                  )
                }
                className={cn(
                  "inline-flex h-9 items-center gap-1 rounded-lg px-3 text-sm font-normal transition-colors",
                  openMenu === "platform"
                    ? "bg-muted/60 text-foreground"
                    : "text-muted-foreground hover:text-foreground"
                )}
              >
                <span>Platform</span>
                <ChevronDown
                  className={cn(
                    "size-3.5 opacity-70 transition-transform duration-200",
                    openMenu === "platform" && "rotate-180"
                  )}
                />
              </button>

              <div
                data-open={openMenu === "platform"}
                className={cn(
                  "landing-nav-dropdown absolute top-full left-0 mt-2 w-[560px] rounded-xl border border-border bg-popover/95 p-2.5 shadow-2xl backdrop-blur-xl",
                  openMenu === "platform"
                    ? "pointer-events-auto"
                    : "pointer-events-none"
                )}
              >
                <div className="grid grid-cols-2 gap-1.5">
                  {PLATFORM_ITEMS.map((item) => {
                    const Icon = item.icon;
                    return (
                      <Link
                        key={item.title}
                        href={item.href}
                        onClick={() => setOpenMenu(null)}
                        className="group flex items-start gap-3 rounded-lg p-2.5 transition-colors hover:bg-muted/60"
                      >
                        <div className="flex size-9 shrink-0 items-center justify-center rounded-lg border border-border bg-card text-muted-foreground transition-colors group-hover:border-foreground/20 group-hover:text-foreground">
                          <Icon className="size-4" />
                        </div>
                        <div className="min-w-0">
                          <div className="text-[13px] font-medium text-foreground">
                            {item.title}
                          </div>
                          <p className="mt-0.5 line-clamp-2 text-xs leading-snug text-muted-foreground">
                            {item.description}
                          </p>
                        </div>
                      </Link>
                    );
                  })}
                </div>
              </div>
            </div>

            {/* Architecture Dropdown */}
            <div
              className="relative"
              onMouseEnter={() => handleMouseEnter("architecture")}
              onMouseLeave={handleMouseLeave}
            >
              <button
                type="button"
                aria-expanded={openMenu === "architecture"}
                aria-haspopup="true"
                onClick={() =>
                  setOpenMenu((prev) =>
                    prev === "architecture" ? null : "architecture"
                  )
                }
                className={cn(
                  "inline-flex h-9 items-center gap-1 rounded-lg px-3 text-sm font-normal transition-colors",
                  openMenu === "architecture"
                    ? "bg-muted/60 text-foreground"
                    : "text-muted-foreground hover:text-foreground"
                )}
              >
                <span>Architecture</span>
                <ChevronDown
                  className={cn(
                    "size-3.5 opacity-70 transition-transform duration-200",
                    openMenu === "architecture" && "rotate-180"
                  )}
                />
              </button>

              <div
                data-open={openMenu === "architecture"}
                className={cn(
                  "landing-nav-dropdown absolute top-full left-0 mt-2 w-[380px] rounded-xl border border-border bg-popover/95 p-2.5 shadow-2xl backdrop-blur-xl",
                  openMenu === "architecture"
                    ? "pointer-events-auto"
                    : "pointer-events-none"
                )}
              >
                <div className="flex flex-col gap-1">
                  {ARCHITECTURE_ITEMS.map((item) => {
                    const Icon = item.icon;
                    return (
                      <Link
                        key={item.title}
                        href={item.href}
                        onClick={() => setOpenMenu(null)}
                        className="group flex items-start gap-3 rounded-lg p-2.5 transition-colors hover:bg-muted/60"
                      >
                        <div className="flex size-9 shrink-0 items-center justify-center rounded-lg border border-border bg-card text-muted-foreground transition-colors group-hover:border-foreground/20 group-hover:text-foreground">
                          <Icon className="size-4" />
                        </div>
                        <div className="min-w-0">
                          <div className="text-[13px] font-medium text-foreground">
                            {item.title}
                          </div>
                          <p className="mt-0.5 text-xs leading-snug text-muted-foreground">
                            {item.description}
                          </p>
                        </div>
                      </Link>
                    );
                  })}
                </div>
              </div>
            </div>

            <Link
              href="/monitoring"
              className="inline-flex h-9 items-center rounded-lg px-3 text-sm font-normal text-muted-foreground transition-colors hover:text-foreground"
            >
              Terminal
            </Link>
            <Link
              href="/intelligence"
              className="inline-flex h-9 items-center rounded-lg px-3 text-sm font-normal text-muted-foreground transition-colors hover:text-foreground"
            >
              Intelligence
            </Link>
            <Link
              href="/analytics"
              className="inline-flex h-9 items-center rounded-lg px-3 text-sm font-normal text-muted-foreground transition-colors hover:text-foreground"
            >
              Analytics
            </Link>
          </nav>
        </div>

        {/* Right: Actions */}
        <div className="hidden items-center gap-2.5 md:flex">
          <Button
            size="default"
            variant="outline"
            className="h-9 rounded-lg px-4 text-sm font-medium"
            render={<Link href="/monitoring" />}
          >
            Live Shell
          </Button>
          <Button
            size="default"
            className="h-9 rounded-lg px-4 text-sm font-medium"
            render={<Link href="/overview" />}
          >
            Open Dashboard
          </Button>
        </div>

        {/* Mobile menu trigger */}
        <Button
          aria-label={mobileOpen ? "Close menu" : "Open menu"}
          aria-expanded={mobileOpen}
          className="md:hidden"
          size="icon"
          variant="outline"
          onClick={() => setMobileOpen((prev) => !prev)}
        >
          <IconSwap
            state={mobileOpen ? "b" : "a"}
            iconA={<Menu className="size-4" />}
            iconB={<X className="size-4" />}
          />
        </Button>
      </div>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div className="border-t border-border bg-background/95 px-6 pt-4 pb-6 backdrop-blur-xl md:hidden">
          <div className="flex flex-col gap-5">
            <div className="flex flex-col gap-1">
              <p className="px-2 pb-1 text-xs font-medium uppercase tracking-wider text-muted-foreground">
                Platform
              </p>
              {PLATFORM_ITEMS.map((item) => {
                const Icon = item.icon;
                return (
                  <Link
                    key={item.title}
                    href={item.href}
                    onClick={() => setMobileOpen(false)}
                    className="flex items-center gap-3 rounded-lg px-2 py-2.5 text-sm text-foreground/90 transition-colors hover:bg-muted/60"
                  >
                    <Icon className="size-4 text-muted-foreground" />
                    <span>{item.title}</span>
                  </Link>
                );
              })}
            </div>

            <div className="flex flex-col gap-2.5 border-t border-border pt-4">
              <Button
                variant="outline"
                size="lg"
                className="w-full justify-center"
                render={<Link href="/monitoring" />}
                onClick={() => setMobileOpen(false)}
              >
                Live Shell
              </Button>
              <Button
                size="lg"
                className="w-full justify-center"
                render={<Link href="/overview" />}
                onClick={() => setMobileOpen(false)}
              >
                Open Dashboard
              </Button>
            </div>
          </div>
        </div>
      )}
    </header>
  );
}

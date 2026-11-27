"use client";

import Link from "next/link";
import { ArrowUpRight, ChevronRight, Sparkles, Terminal } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Dashboard3DPreview } from "@/components/landing/dashboard-3d-preview";

export function HeroSection() {
  return (
    <section className="relative w-full overflow-x-clip">
      {/* Centered Hero 5 Viewport — full opening screen with architectural grid */}
      <div className="relative flex min-h-[calc(100svh-4rem)] w-full flex-col items-center justify-center px-6 py-20 md:px-10">
        {/* Subtle monochrome gridlines fading softly into obsidian edges (Hero 5 backdrop) */}
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 -z-10"
          style={{
            backgroundImage:
              "linear-gradient(to right, color-mix(in oklch, var(--foreground) 5.5%, transparent) 1px, transparent 1px), linear-gradient(to bottom, color-mix(in oklch, var(--foreground) 4.5%, transparent) 1px, transparent 1px)",
            backgroundSize: "68px 68px",
            maskImage:
              "radial-gradient(ellipse 72% 64% at 50% 48%, black 20%, transparent 82%)",
            WebkitMaskImage:
              "radial-gradient(ellipse 72% 64% at 50% 48%, black 20%, transparent 82%)",
          }}
        />

        {/* Soft ambient top-center glow */}
        <div
          aria-hidden="true"
          className="pointer-events-none absolute -top-24 left-1/2 -z-10 h-[520px] w-[1080px] -translate-x-1/2"
          style={{
            background:
              "radial-gradient(ellipse 60% 52% at 50% 25%, color-mix(in oklch, var(--foreground) 5.5%, transparent), transparent 72%)",
          }}
        />

        {/* Centered editorial hero stack — slowly & subtly reveals on load */}
        <div className="relative z-20 mx-auto flex max-w-4xl flex-col items-center text-center">
          {/* Rounded-full pill badge matching Hero 5 */}
          <Link
            href="/intelligence"
            className="landing-hero-slow landing-hero-slow-1 group mb-8 inline-flex items-center rounded-full border border-border/90 bg-card/75 text-xs font-medium text-foreground/90 shadow-xs backdrop-blur-sm transition-colors hover:border-foreground/25 hover:bg-card sm:text-[13px]"
          >
            <span className="flex items-center gap-2 py-1.5 pr-3 pl-3.5 tracking-tight">
              <Sparkles className="size-3.5 text-muted-foreground transition-colors group-hover:text-foreground" />
              <span>Self-Evolving Honeypot AI</span>
            </span>
            <span className="flex items-center justify-center border-l border-border/80 py-1.5 pr-3 pl-2.5 text-muted-foreground transition-colors group-hover:text-foreground">
              <ArrowUpRight className="size-3.5 transition-transform duration-200 ease-out group-hover:translate-x-0.5 group-hover:-translate-y-0.5" />
            </span>
          </Link>

          {/* Centered Display Headline */}
          <h1 className="landing-hero-slow landing-hero-slow-2 font-heading text-5xl leading-[1.06] font-medium tracking-[-0.035em] text-foreground sm:text-6xl md:text-[4.5rem] lg:text-[5rem]">
            Deceive and Analyze
            <br />
            Every Intrusion Live
          </h1>

          {/* Centered Supporting Subtitle */}
          <p className="landing-hero-slow landing-hero-slow-3 mt-6 max-w-[540px] text-base leading-relaxed text-muted-foreground sm:text-lg sm:leading-[1.65]">
            Simulating realistic Linux shells to classify attacker intent,
            <br className="hidden sm:inline" /> map MITRE ATT&amp;CK, and
            extract live threat intelligence
          </p>

          {/* Centered Pill CTA Buttons matching Hero 5 (dark outline pill + solid white pill) */}
          <div className="landing-hero-slow landing-hero-slow-4 mt-9 flex flex-wrap items-center justify-center gap-3.5">
            <Button
              size="lg"
              variant="outline"
              className="h-11 rounded-full border-border/90 bg-card/70 px-5 text-sm font-medium text-foreground hover:bg-muted"
              render={<Link href="/monitoring" />}
            >
              <Terminal data-icon="inline-start" />
              Live Shell
            </Button>
            <Button
              size="lg"
              className="group h-11 rounded-full px-5 text-sm font-medium"
              render={<Link href="/overview" />}
            >
              Open Dashboard
              <ChevronRight
                data-icon="inline-end"
                className="transition-transform duration-200 ease-out group-hover:translate-x-0.5"
              />
            </Button>
          </div>
        </div>
      </div>

      {/* Reversible 2-Stage Scroll-Driven Dynamic 3D Dashboard */}
      <Dashboard3DPreview />
    </section>
  );
}

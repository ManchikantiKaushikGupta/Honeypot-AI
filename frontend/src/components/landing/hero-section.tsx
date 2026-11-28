"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { ArrowUpRight, ChevronRight, Sparkles, Terminal } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Dashboard3DPreview } from "@/components/landing/dashboard-3d-preview";
import { DrumskinGrid } from "@/components/landing/drumskin-grid";

const HEADLINE_LINE_1 = ["Deceive", "and", "Analyze"];
const HEADLINE_LINE_2 = ["Every", "Intrusion", "Live"];

export function HeroSection() {
  const [heroVisible, setHeroVisible] = useState(false);

  useEffect(() => {
    const prefersReducedMotion = window.matchMedia(
      "(prefers-reduced-motion: reduce)"
    ).matches;

    if (prefersReducedMotion) {
      setHeroVisible(true);
      return;
    }

    // Trigger initial Hero 5 slow entrance on mount if starting near the top
    const vh = Math.max(window.innerHeight, 600);
    let rafId: number | null = null;
    if (window.scrollY < vh * 0.45) {
      rafId = requestAnimationFrame(() => {
        rafId = requestAnimationFrame(() => {
          setHeroVisible(true);
        });
      });
    }

    // Reversible with clean hysteresis: hides softly once scrolled past hero,
    // then replays the full slow blur-to-sharp entrance when scrolling back up.
    const onScroll = () => {
      const currentVh = Math.max(window.innerHeight, 600);
      const y = window.scrollY;
      setHeroVisible((prev) => {
        if (prev && y > currentVh * 0.5) return false;
        if (!prev && y < currentVh * 0.28) return true;
        return prev;
      });
    };

    window.addEventListener("scroll", onScroll, { passive: true });
    return () => {
      if (rafId !== null) cancelAnimationFrame(rafId);
      window.removeEventListener("scroll", onScroll);
    };
  }, []);

  return (
    <section className="relative w-full overflow-x-clip">
      {/* Centered Hero Viewport with interactive WebGL Drumskin grid & framing rails */}
      <DrumskinGrid
        calm
        strength={75}
        speed={40}
        opening={70}
        intro
        breathing
        scroll
        className="flex min-h-[calc(100svh-4rem)] w-full flex-col items-center justify-center"
      >
        {/* Exact Hero 5 framing vertical guide rails (left & right container boundaries) */}
        <div
          aria-hidden="true"
          data-hero-rails=""
          className="pointer-events-none absolute inset-0 mx-auto hidden h-full w-full max-w-6xl md:block"
        >
          <div className="mask-[linear-gradient(to_bottom,transparent,black,transparent)] absolute inset-y-0 left-0 z-10 h-full w-px bg-foreground/20" />
          <div className="mask-[linear-gradient(to_bottom,transparent,black,transparent)] absolute inset-y-0 right-0 z-10 h-full w-px bg-foreground/20" />
        </div>

        {/* Centered editorial hero stack — reversible slow blur-to-sharp choreography */}
        <div
          data-visible={heroVisible}
          className="landing-h5-group relative z-20 mx-auto flex max-w-4xl flex-col items-center justify-center gap-5 px-6 py-24 text-center md:px-10"
        >
          {/* Announcement pill: exact Hero 5 blur-in-lg (16px -> 0px) + outline ring */}
          <Link
            href="/intelligence"
            className="landing-h5-pill group flex w-fit items-center gap-2 rounded-full border border-border bg-card px-3.5 py-1.5 text-xs font-medium text-foreground shadow-xs outline outline-border/60 outline-offset-2 active:scale-98 sm:text-[13px]"
          >
            <Sparkles className="size-3.5 text-muted-foreground transition-colors group-hover:text-foreground" />
            <span className="tracking-tight">Self-Evolving Honeypot AI</span>
            <span className="block h-4 border-l border-border" />
            <ArrowUpRight className="size-3.5 text-muted-foreground transition-transform duration-150 group-hover:translate-x-px group-hover:-translate-y-px group-hover:text-foreground" />
          </Link>

          {/* Headline: exact Hero 5 per-word blur(12px -> 0px) + translateY(20px -> 0) sweep */}
          <h1
            aria-label="Deceive and Analyze Every Intrusion Live"
            className="font-heading text-balance text-center text-5xl leading-[1.06] font-normal tracking-[-0.03em] text-foreground sm:text-6xl md:text-[4.5rem] lg:text-[4.75rem]"
          >
            <span className="sr-only">
              Deceive and Analyze Every Intrusion Live
            </span>
            <span aria-hidden="true" className="block">
              {HEADLINE_LINE_1.map((word, idx) => (
                <span key={word} className="inline-block whitespace-pre">
                  <span
                    className="landing-h5-word inline-block"
                    style={
                      {
                        "--h5-delay": `${120 + idx * 115}ms`,
                      } as React.CSSProperties
                    }
                  >
                    {word}
                  </span>
                  {idx < HEADLINE_LINE_1.length - 1 ? " " : ""}
                </span>
              ))}
            </span>
            <span aria-hidden="true" className="block">
              {HEADLINE_LINE_2.map((word, idx) => (
                <span key={word} className="inline-block whitespace-pre">
                  <span
                    className="landing-h5-word inline-block"
                    style={
                      {
                        "--h5-delay": `${120 + (HEADLINE_LINE_1.length + idx) * 115}ms`,
                      } as React.CSSProperties
                    }
                  >
                    {word}
                  </span>
                  {idx < HEADLINE_LINE_2.length - 1 ? " " : ""}
                </span>
              ))}
            </span>
          </h1>

          {/* Subtitle: exact Hero 5 blur(12px -> 0px) + translateY(20px -> 0) reveal */}
          <p className="mx-auto max-w-xl text-center text-base leading-relaxed tracking-wide text-foreground/80 sm:text-xl sm:leading-8">
            <span className="landing-h5-subtitle block">
              Simulating realistic Linux shells to classify attacker intent,
              <br className="hidden sm:inline" /> map MITRE ATT&amp;CK, and
              extract live threat intelligence
            </span>
          </p>

          {/* CTA Pill Buttons: exact Hero 5 blur-in-lg (16px -> 0px) at delay 1000ms */}
          <div className="landing-h5-cta flex flex-row flex-wrap items-center justify-center gap-3.5 pt-2">
            <Button
              size="lg"
              variant="outline"
              className="h-10 rounded-full border-border bg-card px-5 text-sm font-medium text-foreground hover:bg-muted"
              render={<Link href="/monitoring" />}
            >
              <Terminal data-icon="inline-start" />
              Live Shell
            </Button>
            <Button
              size="lg"
              className="group h-10 rounded-full px-5 text-sm font-medium"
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
      </DrumskinGrid>

      {/* Reversible 2-Stage Scroll-Driven Dynamic 3D Dashboard (Hero 7 1500ms blur+3D entrance) */}
      <Dashboard3DPreview />
    </section>
  );
}

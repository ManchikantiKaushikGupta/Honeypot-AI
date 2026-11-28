"use client";

import { useEffect, useMemo, useRef, type CSSProperties } from "react";
import { cn } from "@/lib/utils";

export interface ScrollTextRevealProps {
  /** Editorial copy to reveal word-by-word (or letter-by-letter) on scroll. */
  text: string;
  /** Comma-separated keywords or phrases highlighted via color-mix as they reveal. */
  highlight?: string;
  /** Reveal granularity: per word (default) or per character. */
  split?: "words" | "letters";
  /** Maximum font size in px (scales down smoothly via clamp). */
  fontSize?: number;
  /** Unread opacity percentage (0–90). Default 15 matches reference. */
  dimOpacity?: number;
  /** Highlight accent color mixed in as each marked word reveals. */
  highlightColor?: string;
  /** Initial blur radius in px for unread words. Default 4 matches reference. */
  blur?: number;
  /** Number of words transitioning simultaneously across the rolling aperture. Default 3. */
  softness?: number;
  /** Horizontal text alignment. Default "left". */
  align?: "left" | "center" | "right";
  /** Maximum paragraph width in px. Default 880. */
  maxWidth?: number;
  /** Total outer scroll track height in viewport heights (min 1.2). Default 2.5 (250vh). */
  length?: number;
  /** Honor prefers-reduced-motion by pinning full visibility immediately. Default true. */
  respectReducedMotion?: boolean;
  /** Optional static eyebrow label displayed above the paragraph inside the sticky stage. */
  eyebrow?: string;
  className?: string;
}

interface RevealUnit {
  text: string;
  mark: boolean;
  space: boolean;
}

const clamp01 = (v: number) => Math.min(1, Math.max(0, v));

function findScrollParent(el: HTMLElement | null): HTMLElement | null {
  let node = el?.parentElement ?? null;
  while (node && node !== document.body && node !== document.documentElement) {
    const oy = getComputedStyle(node).overflowY;
    if (oy === "auto" || oy === "scroll") return node;
    node = node.parentElement;
  }
  return null;
}

function normalizeToken(word: string): string {
  return word.toLowerCase().replace(/[^\p{L}\p{N}'&-]/gu, "");
}

export function ScrollTextReveal({
  text,
  highlight = "",
  split = "words",
  fontSize = 52,
  dimOpacity = 15,
  highlightColor = "#3B6BFF",
  blur = 4,
  softness = 3,
  align = "left",
  maxWidth = 880,
  length = 2.5,
  respectReducedMotion = true,
  eyebrow,
  className,
}: ScrollTextRevealProps) {
  const outerRef = useRef<HTMLElement>(null);
  const stageRef = useRef<HTMLDivElement>(null);

  const { units, unitCount } = useMemo(() => {
    const words = (text || "").split(/\s+/).filter(Boolean);
    const highlightTerms = (highlight || "")
      .split(",")
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);

    const isHighlighted = (word: string) => {
      const normalized = normalizeToken(word);
      if (!normalized) return false;
      return highlightTerms.some((phrase) =>
        phrase.split(/\s+/).includes(normalized)
      );
    };

    const built: RevealUnit[] = [];
    words.forEach((word, idx) => {
      const mark = isHighlighted(word);
      if (split === "letters") {
        Array.from(word).forEach((ch) =>
          built.push({ text: ch, mark, space: false })
        );
      } else {
        built.push({ text: word, mark, space: false });
      }
      if (idx < words.length - 1) {
        built.push({ text: " ", mark: false, space: true });
      }
    });

    const count = built.filter((u) => !u.space).length;
    return { units: built, unitCount: count };
  }, [text, highlight, split]);

  useEffect(() => {
    const outer = outerRef.current;
    const stage = stageRef.current;
    if (!outer || !stage) return;

    const setProgress = (value: number) => {
      stage.style.setProperty("--q", String(value));
    };

    if (
      respectReducedMotion &&
      window.matchMedia?.("(prefers-reduced-motion: reduce)").matches
    ) {
      setProgress(1);
      return;
    }

    const scrollParent = findScrollParent(outer);
    let rafId = 0;

    const update = () => {
      rafId = 0;
      const top =
        outer.getBoundingClientRect().top -
        (scrollParent ? scrollParent.getBoundingClientRect().top : 0);
      const viewportH = scrollParent
        ? scrollParent.clientHeight
        : window.innerHeight;
      const scrollRange = Math.max(1, outer.offsetHeight - viewportH);
      // Reach full reveal at 85% of sticky scroll travel, leaving 15% reading dwell
      setProgress(clamp01(-top / scrollRange / 0.85));
    };

    const schedule = () => {
      if (!rafId) {
        rafId = requestAnimationFrame(update);
      }
    };

    update();

    const scrollTarget: HTMLElement | Window = scrollParent ?? window;
    scrollTarget.addEventListener("scroll", schedule, { passive: true });
    window.addEventListener("resize", schedule, { passive: true });

    return () => {
      scrollTarget.removeEventListener("scroll", schedule);
      window.removeEventListener("resize", schedule);
      if (rafId) cancelAnimationFrame(rafId);
    };
  }, [respectReducedMotion]);

  const effectiveSoftness = Math.max(1, softness);
  const effectiveDim = clamp01(dimOpacity / 100);
  const justifyContent =
    align === "center"
      ? "center"
      : align === "right"
        ? "flex-end"
        : "flex-start";

  const stageStyle = {
    "--q": 0,
    "--trv-m": unitCount,
    "--trv-h": effectiveSoftness,
    "--trv-dim": effectiveDim,
    "--trv-blur": `${blur}px`,
    "--trv-highlight": highlightColor,
    justifyContent,
    padding: "64px clamp(20px, 5vw, 64px)",
  } as CSSProperties;

  let unitIndex = -1;

  return (
    <section
      ref={outerRef}
      data-scroll-reveal-root=""
      aria-label="About Honeypot AI"
      className={cn("relative w-full bg-background", className)}
      style={{ height: `${Math.max(1.2, length) * 100}vh` }}
    >
      <div
        ref={stageRef}
        data-scroll-reveal-stage=""
        className="sticky top-0 mx-auto box-border flex h-screen w-full max-w-[1000px] items-center"
        style={stageStyle}
      >
        <div
          className="w-full"
          style={{
            maxWidth,
            textAlign: align,
          }}
        >
          {eyebrow && (
            <p className="mb-6 font-mono text-[13px] font-medium uppercase tracking-[0.16em] text-muted-foreground">
              {eyebrow}
            </p>
          )}
          <p
            data-scroll-reveal-text=""
            className="m-0 font-heading font-normal text-foreground"
            style={{
              fontSize: `clamp(${Math.round(fontSize * 0.5)}px, ${(fontSize / 14).toFixed(2)}vw, ${fontSize}px)`,
              lineHeight: 1.12,
              letterSpacing: "-0.03em",
              textWrap: "pretty",
            }}
          >
            <span className="sr-only">{text}</span>
            <span aria-hidden="true">
              {units.map((unit, idx) => {
                if (unit.space) {
                  return <span key={idx}> </span>;
                }
                unitIndex += 1;
                return (
                  <span
                    key={idx}
                    className="trv__u"
                    data-mark={unit.mark ? "" : undefined}
                    style={
                      {
                        "--i": unitIndex,
                        display: "inline-block",
                        whiteSpace: "pre",
                      } as CSSProperties
                    }
                  >
                    {unit.text}
                  </span>
                );
              })}
            </span>
          </p>
        </div>
      </div>
    </section>
  );
}

const HONEYPOT_PROJECT_COPY =
  "Honeypot AI decoys attackers inside a deterministic Linux shell isolated from your host, using local LLMs and ChromaDB memory to map MITRE ATT&CK tactics and extract live threat intelligence.";

const HONEYPOT_HIGHLIGHTS =
  "deterministic, ChromaDB, MITRE, ATT&CK, threat, intelligence";

export function ScrollTextRevealSection() {
  return (
    <ScrollTextReveal
      eyebrow="Self-Evolving Cyber Deception"
      text={HONEYPOT_PROJECT_COPY}
      highlight={HONEYPOT_HIGHLIGHTS}
      split="words"
      fontSize={52}
      dimOpacity={15}
      highlightColor="#3B6BFF"
      blur={4}
      softness={3}
      align="left"
      maxWidth={880}
      length={2.5}
      respectReducedMotion
    />
  );
}

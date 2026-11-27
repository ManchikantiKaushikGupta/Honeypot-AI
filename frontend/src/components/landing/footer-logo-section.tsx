"use client";

import { useEffect, useRef, useState } from "react";
import { LogoCloud } from "@/components/landing/logo-cloud";

const FOOTER_LINE_1 = ["Powered", "by", "open", "intelligence."];
const FOOTER_LINE_2 = ["Built", "on", "a", "proven", "security", "stack."];

export function FooterLogoSection() {
  const sectionRef = useRef<HTMLElement>(null);
  const [visible, setVisible] = useState(false);

  useEffect(() => {
    const prefersReducedMotion = window.matchMedia(
      "(prefers-reduced-motion: reduce)"
    ).matches;

    if (prefersReducedMotion) {
      setVisible(true);
      return;
    }

    const el = sectionRef.current;
    if (!el) return;

    const observer = new IntersectionObserver(
      (entries) => {
        const entry = entries[0];
        if (!entry) return;
        // Reversible reveal: triggers Hero 5 word-by-word blur-to-sharp entrance when scrolled
        // into view, and reverses cleanly when scrolled back up out of view.
        if (entry.isIntersecting && entry.intersectionRatio >= 0.18) {
          setVisible(true);
        } else if (!entry.isIntersecting) {
          setVisible(false);
        }
      },
      { threshold: [0, 0.18, 0.4] }
    );

    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  return (
    <section
      ref={sectionRef}
      data-visible={visible}
      className="landing-h5-group relative z-30 mx-auto w-full max-w-6xl bg-background px-6 pt-10 pb-20 md:px-10"
    >
      <h2
        aria-label="Powered by open intelligence. Built on a proven security stack."
        className="font-heading mb-7 text-center text-2xl font-medium tracking-tight text-foreground sm:text-3xl md:text-4xl"
      >
        <span className="sr-only">
          Powered by open intelligence. Built on a proven security stack.
        </span>
        <span aria-hidden="true" className="block text-muted-foreground">
          {FOOTER_LINE_1.map((word, idx) => (
            <span key={word} className="inline-block whitespace-pre">
              <span
                className="landing-h5-word inline-block"
                style={
                  {
                    "--h5-delay": `${80 + idx * 100}ms`,
                  } as React.CSSProperties
                }
              >
                {word}
              </span>
              {idx < FOOTER_LINE_1.length - 1 ? " " : ""}
            </span>
          ))}
        </span>
        <span aria-hidden="true" className="block font-semibold">
          {FOOTER_LINE_2.map((word, idx) => (
            <span key={word} className="inline-block whitespace-pre">
              <span
                className="landing-h5-word inline-block"
                style={
                  {
                    "--h5-delay": `${80 + (FOOTER_LINE_1.length + idx) * 100}ms`,
                  } as React.CSSProperties
                }
              >
                {word}
              </span>
              {idx < FOOTER_LINE_2.length - 1 ? " " : ""}
            </span>
          ))}
        </span>
      </h2>

      {/* Logo carousel shares the exact Hero 5 blur-in-lg (16px -> 0px) slow reveal */}
      <div className="landing-h5-footer-carousel">
        <LogoCloud />
      </div>
    </section>
  );
}

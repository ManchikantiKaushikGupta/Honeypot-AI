"use client";

import React, { useEffect, useLayoutEffect, useRef, useState } from "react";
import { cn } from "@/lib/utils";

/* ── 1. Subtle Number Change (36-number-subtle-change) ─────────────────── */
export function SubtleNumber({
  value,
  className,
}: {
  value: number | string;
  className?: string;
}) {
  const formatted =
    typeof value === "number" ? value.toLocaleString("en-US") : String(value);

  const prevRef = useRef<string>(formatted);
  const rootRef = useRef<HTMLSpanElement>(null);
  const [renderState, setRenderState] = useState<{
    prev: string;
    curr: string;
    dir: 1 | -1;
    tick: number;
  }>({ prev: formatted, curr: formatted, dir: 1, tick: 0 });

  useEffect(() => {
    const prevStr = prevRef.current;
    if (prevStr === formatted) return;

    const prevNum = Number(prevStr.replace(/,/g, ""));
    const nextNum = Number(formatted.replace(/,/g, ""));
    const dir: 1 | -1 =
      !Number.isNaN(prevNum) && !Number.isNaN(nextNum) && nextNum < prevNum
        ? -1
        : 1;

    prevRef.current = formatted;
    setRenderState((s) => ({
      prev: prevStr,
      curr: formatted,
      dir,
      tick: s.tick + 1,
    }));
  }, [formatted]);

  useLayoutEffect(() => {
    const el = rootRef.current;
    if (!el || renderState.tick === 0) return;
    el.classList.remove("is-animating");
    void el.offsetHeight;
    el.classList.add("is-animating");
  }, [renderState]);

  const { prev, curr, dir, tick } = renderState;
  const sameLength = prev.length === curr.length;

  return (
    <span
      ref={rootRef}
      aria-label={curr}
      className={cn("t-subtle-number", className)}
      style={{ "--subtle-dir": dir } as React.CSSProperties}
    >
      {tick === 0
        ? curr
        : [...curr].map((ch, idx) => {
            if (sameLength && prev[idx] === ch) {
              return <React.Fragment key={idx}>{ch}</React.Fragment>;
            }
            return (
              <span key={`${idx}-${tick}`} className="t-subtle-slot">
                {sameLength && (
                  <span className="t-subtle-old" aria-hidden="true">
                    {prev[idx]}
                  </span>
                )}
                <span className="t-subtle-new">{ch}</span>
              </span>
            );
          })}
    </span>
  );
}

/* ── 2. Icon Swap (09-icon-swap) ───────────────────────────────────────── */
export function IconSwap({
  state,
  iconA,
  iconB,
  className,
}: {
  state: "a" | "b";
  iconA: React.ReactNode;
  iconB: React.ReactNode;
  className?: string;
}) {
  return (
    <span className={cn("t-icon-swap", className)} data-state={state}>
      <span className="t-icon" data-icon="a">
        {iconA}
      </span>
      <span className="t-icon" data-icon="b">
        {iconB}
      </span>
    </span>
  );
}

/* ── 3. Shimmer Text (15-shimmer-text) ─────────────────────────────────── */
export function ShimmerText({
  text,
  className,
}: {
  text: string;
  className?: string;
}) {
  return (
    <span className={cn("t-shimmer", className)} data-text={text}>
      {text}
    </span>
  );
}

/* ── 4. Sliding Tabs (16-tabs-sliding) ─────────────────────────────────── */
export interface SlidingTabItem<T extends string> {
  id: T;
  label: string;
  icon?: React.ReactNode;
}

export function SlidingTabs<T extends string>({
  tabs,
  value,
  onChange,
  className,
}: {
  tabs: ReadonlyArray<SlidingTabItem<T>>;
  value: T;
  onChange: (value: T) => void;
  className?: string;
}) {
  const barRef = useRef<HTMLDivElement>(null);
  const pillRef = useRef<HTMLSpanElement>(null);
  const tabRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const hasMounted = useRef(false);

  const movePill = (targetId: T, animate: boolean) => {
    const pill = pillRef.current;
    const tab = tabRefs.current[targetId];
    if (!pill || !tab) return;

    if (!animate) {
      const prev = pill.style.transition;
      pill.style.transition = "none";
      pill.style.transform = `translateX(${tab.offsetLeft}px)`;
      pill.style.width = `${tab.offsetWidth}px`;
      void pill.offsetWidth;
      pill.style.transition = prev;
    } else {
      pill.style.transform = `translateX(${tab.offsetLeft}px)`;
      pill.style.width = `${tab.offsetWidth}px`;
    }
  };

  useLayoutEffect(() => {
    const raf = requestAnimationFrame(() => {
      movePill(value, hasMounted.current);
      hasMounted.current = true;
    });
    return () => cancelAnimationFrame(raf);
  }, [value, tabs]);

  useEffect(() => {
    const onResize = () => movePill(value, false);
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, [value]);

  return (
    <div ref={barRef} className={cn("t-tabs", className)} role="tablist">
      <span ref={pillRef} className="t-tabs-pill" aria-hidden="true" />
      {tabs.map((tab) => {
        const selected = tab.id === value;
        return (
          <button
            key={tab.id}
            ref={(el) => {
              tabRefs.current[tab.id] = el;
            }}
            type="button"
            role="tab"
            aria-selected={selected}
            onClick={() => onChange(tab.id)}
            className="t-tab inline-flex items-center gap-1.5 text-xs font-medium"
          >
            {tab.icon}
            <span>{tab.label}</span>
          </button>
        );
      })}
    </div>
  );
}

/* ── 5. Accordion Expand (21-accordion) ────────────────────────────────── */
export function TransitionAccordion({
  open,
  onToggle,
  trigger,
  children,
  className,
  panelClassName,
}: {
  open: boolean;
  onToggle: () => void;
  trigger: React.ReactNode;
  children: React.ReactNode;
  className?: string;
  panelClassName?: string;
}) {
  return (
    <div className={cn("t-acc", className)} data-open={String(open)}>
      <button
        type="button"
        onClick={onToggle}
        aria-expanded={open}
        className="t-acc-head inline-flex items-center gap-1 text-[10px] text-neutral-400 transition-colors hover:text-neutral-200"
      >
        {trigger}
        <span className="t-acc-chevron" aria-hidden="true">
          <svg
            viewBox="0 0 16 16"
            className="size-3"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.6"
            strokeLinecap="round"
            strokeLinejoin="round"
          >
            <path d="M4 6.5L8 10.5L12 6.5" />
          </svg>
        </span>
      </button>
      <div className="t-acc-panel">
        <div className={cn("t-acc-panel-inner", panelClassName)}>
          {children}
        </div>
      </div>
    </div>
  );
}

/* ── 6. Learn More Chevron (24-learn-more-hover) ───────────────────────── */
export function LearnMoreChevron({ className }: { className?: string }) {
  return (
    <span className={cn("t-learn-chevron", className)} aria-hidden="true">
      <svg
        viewBox="0 0 16 16"
        className="size-3.5"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.6"
        strokeLinecap="round"
        strokeLinejoin="round"
      >
        <path className="t-learn-arm t-learn-arm-top" d="M6 4L10 8" />
        <path className="t-learn-arm t-learn-arm-bot" d="M10 8L6 12" />
      </svg>
    </span>
  );
}

/* ── 7. Success Check (10-success-check) ───────────────────────────────── */
export function SuccessCheck({
  triggerKey,
  className,
}: {
  triggerKey?: string | number;
  className?: string;
}) {
  const ref = useRef<HTMLSpanElement>(null);

  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const path = el.querySelector("svg path") as SVGPathElement | null;
    if (path && typeof path.getTotalLength === "function") {
      const len = Math.ceil(path.getTotalLength()) + 1;
      path.style.strokeDasharray = String(len);
      path.style.strokeDashoffset = String(len);
    }
    el.setAttribute("data-state", "out");
    void el.offsetWidth;
    el.setAttribute("data-state", "in");
  }, [triggerKey]);

  return (
    <span
      ref={ref}
      className={cn("t-success-check", className)}
      data-state="out"
      aria-hidden="true"
    >
      <svg
        viewBox="0 0 16 16"
        className="size-4"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.8"
        strokeLinecap="round"
        strokeLinejoin="round"
      >
        <path d="M3.5 8.5L6.5 11.5L12.5 5" />
      </svg>
    </span>
  );
}

/* ── 8. Page Entrance Transition (08-page-side-by-side) ────────────────── */
export function PageTransition({
  routeKey,
  children,
  className,
}: {
  routeKey: string;
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <div key={routeKey} className={cn("t-page-enter", className)}>
      {children}
    </div>
  );
}

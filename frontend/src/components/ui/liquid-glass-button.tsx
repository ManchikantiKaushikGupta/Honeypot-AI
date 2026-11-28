"use client";

import { useCallback, useEffect, useId, useRef, useState } from "react";

export type LiquidGlassMaterial = "clear" | "frosted" | "tinted" | "solid";
export type LiquidGlassSurface = "auto" | "light" | "dark";

export interface LiquidGlassConfig {
  material?: LiquidGlassMaterial;
  surface?: LiquidGlassSurface;
  tint?: string;
  blur?: number;
  shoulder?: number;
  refraction?: number;
  lightFollow?: number;
  interactive?: boolean;
  disabled?: boolean;
}

interface OpticalMaps {
  displacement: string;
  highlight: string;
  width: number;
  height: number;
}

interface SpringState {
  value: number;
  velocity: number;
  target: number;
  stiffness: number;
  damping: number;
  mass: number;
}

const MAX_CACHE_ENTRIES = 64;
const opticalMapCache = new Map<string, OpticalMaps>();

function clamp(v: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, v));
}

function normalizeRadii(
  width: number,
  height: number,
  radii: number | number[]
): [number, number, number, number] {
  const arr = (typeof radii === "number" ? [radii, radii, radii, radii] : radii).map(
    (v) => (Number.isFinite(v) ? Math.max(0, v) : 0)
  );
  if (arr.every((v) => v === arr[0])) {
    const r = Math.min(arr[0], width / 2, height / 2);
    return [r, r, r, r];
  }
  const [tl, tr, br, bl] = arr;
  const scale = Math.min(
    1,
    width / Math.max(1e-6, tl + tr),
    width / Math.max(1e-6, bl + br),
    height / Math.max(1e-6, tl + bl),
    height / Math.max(1e-6, tr + br)
  );
  return [tl * scale, tr * scale, br * scale, bl * scale];
}

function createAsymmetricSdf(
  width: number,
  height: number,
  radii: [number, number, number, number]
) {
  const [tl, tr, br, bl] = radii;
  const segments: [number, number, number, number][] = [
    [tl, 0, width - tr, 0],
    [width, tr, width, height - br],
    [bl, height, width - br, height],
    [0, tl, 0, height - bl],
  ];
  const corners = [
    { x: tl, y: tl, r: tl, sx: -1, sy: -1 },
    { x: width - tr, y: tr, r: tr, sx: 1, sy: -1 },
    { x: width - br, y: height - br, r: br, sx: 1, sy: 1 },
    { x: bl, y: height - bl, r: bl, sx: -1, sy: 1 },
  ].filter((c) => c.r > 0);

  const out = { distance: 0, nx: 0, ny: 0 };

  return (px: number, py: number) => {
    if (px < 0 || px > width || py < 0 || py > height) return null;
    for (const c of corners) {
      const dx = px - c.x;
      const dy = py - c.y;
      if (dx * c.sx >= 0 && dy * c.sy >= 0 && dx * dx + dy * dy > c.r * c.r) {
        return null;
      }
    }

    let bestD2 = Infinity;
    let sumX = 0;
    let sumY = 0;

    const consider = (qx: number, qy: number) => {
      const dx = qx - px;
      const dy = qy - py;
      const d2 = dx * dx + dy * dy;
      const eps = 1e-10 * Math.max(1, d2, Number.isFinite(bestD2) ? bestD2 : 0);
      if (d2 < bestD2 - eps) {
        bestD2 = d2;
        sumX = dx;
        sumY = dy;
      } else if (Math.abs(d2 - bestD2) <= eps) {
        sumX += dx;
        sumY += dy;
      }
    };

    for (const [x1, y1, x2, y2] of segments) {
      const ex = x2 - x1;
      const ey = y2 - y1;
      const len2 = ex * ex + ey * ey;
      const t =
        len2 > 0
          ? clamp(((px - x1) * ex + (py - y1) * ey) / len2, 0, 1)
          : 0;
      consider(x1 + t * ex, y1 + t * ey);
    }

    for (const c of corners) {
      const dx = px - c.x;
      const dy = py - c.y;
      if (dx * c.sx < 0 || dy * c.sy < 0) continue;
      const d = Math.hypot(dx, dy);
      const ux = d > 1e-12 ? dx / d : c.sx * Math.SQRT1_2;
      const uy = d > 1e-12 ? dy / d : c.sy * Math.SQRT1_2;
      consider(c.x + ux * c.r, c.y + uy * c.r);
    }

    out.distance = Math.sqrt(bestD2);
    const nLen = Math.hypot(sumX, sumY);
    out.nx = nLen > 1e-12 ? sumX / nLen : 0;
    out.ny = nLen > 1e-12 ? sumY / nLen : 0;
    return out;
  };
}

function generateOpticalMaps(
  width: number,
  height: number,
  radii: number[],
  shoulder: number
): OpticalMaps | null {
  if (typeof document === "undefined") return null;

  const w = Number.isFinite(width) && width > 0 ? width : 1;
  const h = Number.isFinite(height) && height > 0 ? height : 1;
  const halfW = w / 2;
  const halfH = h / 2;
  const normRadii = normalizeRadii(w, h, radii);
  const uniform = normRadii.every((v) => v === normRadii[0]);
  const r0 = normRadii[0];
  const asymSdf = uniform ? null : createAsymmetricSdf(w, h, normRadii);
  const sh = Number.isFinite(shoulder) && shoulder > 0 ? shoulder : 6;
  const bevel = Math.min(sh, halfW, halfH);

  const scale = Math.min(1.5, 768 / w, 768 / h, Math.sqrt(98304 / w / h));
  const cw = Math.max(1, Math.floor(w * scale));
  const ch = Math.max(1, Math.floor(h * scale));
  const stepX = w / cw;
  const stepY = h / ch;
  const maxStep = Math.max(stepX, stepY);

  try {
    const canvas = document.createElement("canvas");
    canvas.width = cw;
    canvas.height = ch;
    const ctx = canvas.getContext("2d");
    if (!ctx) return null;

    const dispImg = ctx.createImageData(cw, ch);
    const highImg = ctx.createImageData(cw, ch);
    const disp = dispImg.data;
    const high = highImg.data;

    for (let row = 0; row < ch; row++) {
      const py = (row + 0.5) * stepY - halfH;
      for (let col = 0; col < cw; col++) {
        const idx = (row * cw + col) * 4;
        disp[idx] = 128;
        disp[idx + 1] = 128;
        disp[idx + 2] = 128;
        disp[idx + 3] = 255;

        const px = (col + 0.5) * stepX - halfW;
        let dist: number;
        let nx: number;
        let ny: number;

        if (uniform) {
          const qx = Math.abs(px) - (halfW - r0);
          const qy = Math.abs(py) - (halfH - r0);
          const cx = Math.max(qx, 0);
          const cy = Math.max(qy, 0);
          const outD = Math.hypot(cx, cy);
          dist = -(outD + Math.min(Math.max(qx, qy), 0) - r0);
          if (dist <= 0 || dist >= bevel) continue;

          const sx = px < 0 ? -1 : 1;
          const sy = py < 0 ? -1 : 1;
          if (outD > 1e-6) {
            nx = (cx / outD) * sx;
            ny = (cy / outD) * sy;
          } else if (qx > qy) {
            nx = sx;
            ny = 0;
          } else if (qy > qx) {
            nx = 0;
            ny = sy;
          } else {
            nx = sx * Math.SQRT1_2;
            ny = sy * Math.SQRT1_2;
          }
        } else {
          const hit = asymSdf!(px + halfW, py + halfH);
          if (!hit || hit.distance <= 0 || hit.distance >= bevel) continue;
          dist = hit.distance;
          nx = hit.nx;
          ny = hit.ny;
        }

        const u = dist / bevel;
        const refract = (0.58 * Math.sin(Math.PI * u) ** 2 * bevel) / sh;
        disp[idx] = Math.round(127.5 - 127.5 * nx * refract);
        disp[idx + 1] = Math.round(127.5 - 127.5 * ny * refract);

        const ndl = nx * -0.5547 + ny * -0.83205;
        const spec = Math.max(0, ndl) ** 1.7;
        const shad = Math.max(0, -ndl) ** 1.6;
        const wSpec = Math.exp(-(((u - 0.16) / 0.19) ** 2));
        const wShad = Math.exp(-(((u - 0.34) / 0.34) ** 2));
        const aa = clamp(dist / maxStep + 0.5, 0, 1);
        const falloff = (1 - u) ** 1.2;
        const lit = (0.72 * spec * wSpec - 0.14 * shad * wShad) * falloff;
        const rgb = lit >= 0 ? 255 : 0;

        high[idx] = rgb;
        high[idx + 1] = rgb;
        high[idx + 2] = rgb;
        high[idx + 3] = Math.round(255 * Math.abs(lit) * aa);
      }
    }

    ctx.putImageData(dispImg, 0, 0);
    const displacement = canvas.toDataURL("image/png");
    ctx.putImageData(highImg, 0, 0);
    const highlight = canvas.toDataURL("image/png");
    canvas.width = 1;
    canvas.height = 1;

    return displacement && highlight
      ? { displacement, highlight, width: w, height: h }
      : null;
  } catch {
    return null;
  }
}

function getCachedOpticalMaps(
  width: number,
  height: number,
  radii: number[],
  shoulder: number
): OpticalMaps | null {
  const key = `${width}-${height}-${radii.map((r) => Math.round(r * 10) / 10).join("-")}-${shoulder}`;
  const cached = opticalMapCache.get(key);
  if (cached) return cached;
  const generated = generateOpticalMaps(width, height, radii, shoulder);
  if (generated) {
    if (opticalMapCache.size >= MAX_CACHE_ENTRIES) {
      const oldest = opticalMapCache.keys().next().value;
      if (oldest) opticalMapCache.delete(oldest);
    }
    opticalMapCache.set(key, generated);
  }
  return generated;
}

function stepSpringRK4(s: SpringState, dt: number): boolean {
  const subStep = 1 / 240;
  let remaining = dt;
  const k = s.stiffness;
  const c = s.damping;
  const invM = 1 / s.mass;
  const target = s.target;

  while (remaining > 1e-6) {
    const h = Math.min(subStep, remaining);
    const x0 = s.value;
    const v0 = s.velocity;

    const a1 = (-k * (x0 - target) - c * v0) * invM;
    const x1 = x0 + 0.5 * h * v0;
    const v1 = v0 + 0.5 * h * a1;

    const a2 = (-k * (x1 - target) - c * v1) * invM;
    const x2 = x0 + 0.5 * h * v1;
    const v2 = v0 + 0.5 * h * a2;

    const a3 = (-k * (x2 - target) - c * v2) * invM;
    const x3 = x0 + h * v2;
    const v3 = v0 + h * a3;

    const a4 = (-k * (x3 - target) - c * v3) * invM;

    s.value = x0 + (h / 6) * (v0 + 2 * v1 + 2 * v2 + v3);
    s.velocity = v0 + (h / 6) * (a1 + 2 * a2 + 2 * a3 + a4);
    remaining -= h;
  }

  if (Math.abs(s.value - target) < 0.0005 && Math.abs(s.velocity) < 0.0005) {
    s.value = target;
    s.velocity = 0;
    return false;
  }
  return true;
}

function detectChromiumDesktop(): boolean {
  if (typeof navigator === "undefined") return false;
  const ua = navigator.userAgent;
  return (
    /(?:Chrome|Chromium|Edg)\//.test(ua) &&
    !/iPhone|iPad|iPod/.test(ua) &&
    !(navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1)
  );
}

export function useLiquidGlass(config: LiquidGlassConfig) {
  const {
    material = "clear",
    surface = "auto",
    blur = 2.5,
    shoulder: explicitShoulder,
    refraction = 65,
    lightFollow = 75,
    interactive = true,
    disabled = false,
  } = config;

  const rawId = useId();
  const filterId = `optical-${rawId.replace(/[^a-zA-Z0-9]/g, "")}`;

  const rootRef = useRef<HTMLElement | null>(null);
  const faceRef = useRef<HTMLSpanElement | null>(null);
  const bodyRef = useRef<HTMLSpanElement | null>(null);
  const surfaceRef = useRef<HTMLSpanElement | null>(null);
  const tintRef = useRef<HTMLSpanElement | null>(null);
  const shoulderRef = useRef<HTMLSpanElement | null>(null);
  const reflectionRef = useRef<HTMLSpanElement | null>(null);
  const causticRef = useRef<HTMLSpanElement | null>(null);
  const pointerLightRef = useRef<HTMLSpanElement | null>(null);
  const rimRef = useRef<HTMLSpanElement | null>(null);
  const edgeLightRef = useRef<HTMLSpanElement | null>(null);
  const counterLightRef = useRef<HTMLSpanElement | null>(null);

  const [maps, setMaps] = useState<OpticalMaps | null>(null);
  const [isChromium, setIsChromium] = useState(false);
  const [resolvedDark, setResolvedDark] = useState(true);
  const [reducedMotion, setReducedMotion] = useState(false);
  const [computedShoulder, setComputedShoulder] = useState(
    explicitShoulder ?? 10
  );

  const hoveredRef = useRef(false);
  const pressedRef = useRef(false);
  const rafRef = useRef(0);
  const lastTimeRef = useRef(0);

  const springsRef = useRef<{
    u: SpringState;
    w: SpringState;
    g: SpringState;
    q: SpringState;
  }>({
    u: { value: 0, velocity: 0, target: 0, stiffness: 250, damping: 29, mass: 0.45 },
    w: { value: 0, velocity: 0, target: 0, stiffness: 250, damping: 29, mass: 0.45 },
    g: { value: 0, velocity: 0, target: 0, stiffness: 125, damping: 25, mass: 0.65 },
    q: { value: 0, velocity: 0, target: 0, stiffness: 420, damping: 32, mass: 0.6 },
  });

  const canInteract = interactive && !disabled && !reducedMotion;
  const clampedBlur = clamp(blur, 0, 20);
  const restBlur = material === "frosted" ? clampedBlur + 9 : clampedBlur;
  const hoverBlur = material === "frosted" ? clampedBlur + 9 : clampedBlur * 0.12;
  const refractionNorm = clamp(refraction, 0, 100) / 100;
  const lightFollowNorm = clamp(lightFollow, 0, 100) / 100;
  const useSvgRefraction =
    Boolean(maps) && isChromium && refractionNorm > 0 && material !== "solid";

  const applyFrameRef = useRef<() => void>(() => { });

  applyFrameRef.current = () => {
    const { u, w, g, q } = springsRef.current;
    const U = u.value;
    const W = w.value;
    const G = g.value;
    const K = clamp(G, 0, 1);
    const Q = q.value;

    const face = faceRef.current;
    if (face) {
      if (canInteract) {
        const rotX = -W * G * 0.45 + Q * 2.4;
        const rotY = U * G * 0.75;
        const ty = -0.65 * G + 1.8 * Q;
        const sx = 1 + Q * (0.991 - 1);
        const sy = 1 + Q * (0.974 - 1);
        face.style.transform = `translate3d(0, ${ty.toFixed(3)}px, 0) rotateX(${rotX.toFixed(3)}deg) rotateY(${rotY.toFixed(3)}deg) scale(${sx.toFixed(4)}, ${sy.toFixed(4)})`;
      } else {
        face.style.transform = "";
      }
    }

    const body = bodyRef.current;
    if (body) {
      const lift = K * (1 - Q);
      const y1 = 4 + lift * 1.5 - Q * 2;
      const b1 = 5 + lift * 1.5 - Q * 2;
      const y2 = 12 + lift * 2 - Q * 8;
      const b2 = 20 + lift * 3 - Q * 11;
      body.style.boxShadow = `0 1px 1px #00000028, 0 ${y1.toFixed(2)}px ${b1.toFixed(2)}px -3px #00000038, 0 ${y2.toFixed(2)}px ${b2.toFixed(2)}px -10px #00000035`;
    }

    const shoulderEl = shoulderRef.current;
    if (shoulderEl) {
      const lift = K * (1 - Q * 0.4);
      const topY = 9 - lift * 2.5;
      const topBlur = 12 - lift * 2;
      const botY = -9 + lift * 2;
      if (material === "solid" && resolvedDark) {
        shoulderEl.style.boxShadow = `inset 0 ${topY.toFixed(2)}px ${topBlur.toFixed(2)}px -8px rgba(0,0,0,0.22), inset 0 ${botY.toFixed(2)}px 9px -7px #ffffff, inset 5px 0 8px -7px rgba(0,0,0,0.18), inset -5px 0 8px -7px rgba(0,0,0,0.14)`;
      } else if (resolvedDark) {
        shoulderEl.style.boxShadow = `inset 0 ${topY.toFixed(2)}px ${topBlur.toFixed(2)}px -8px rgba(0,0,0,0.55), inset 0 ${botY.toFixed(2)}px 9px -7px rgba(255,255,255,0.14), inset 5px 0 8px -7px rgba(0,0,0,0.45), inset -5px 0 8px -7px rgba(0,0,0,0.35)`;
      } else {
        shoulderEl.style.boxShadow = `inset 0 ${topY.toFixed(2)}px ${topBlur.toFixed(2)}px -8px #00000070, inset 0 ${botY.toFixed(2)}px 9px -7px #ffffffed, inset 5px 0 8px -7px #0000006b, inset -5px 0 8px -7px #0000004d`;
      }
    }

    const surfaceEl = surfaceRef.current;
    if (surfaceEl && material !== "solid") {
      const curBlur = restBlur + (hoverBlur - restBlur) * K;
      const filterBase = `blur(${curBlur.toFixed(3)}px) saturate(1.08)`;
      const fullFilter = useSvgRefraction
        ? `url(#${filterId}) ${filterBase}`
        : filterBase;
      surfaceEl.style.backdropFilter = fullFilter;
      (surfaceEl.style as CSSStyleDeclaration & { webkitBackdropFilter?: string }).webkitBackdropFilter =
        isChromium ? fullFilter : filterBase;
    }

    const tintEl = tintRef.current;
    if (tintEl && material !== "solid") {
      const alpha =
        material === "clear"
          ? resolvedDark
            ? 0.016 - 0.01 * K
            : 0.045 - 0.025 * K
          : material === "frosted"
            ? resolvedDark
              ? 0.14
              : 0.3
            : 0.24;
      tintEl.style.opacity = alpha.toFixed(4);
    }

    const isDarkGlass = resolvedDark && material !== "solid";

    const refl = reflectionRef.current;
    if (refl) {
      const rx = -30 + G * 36 + U * G * 9;
      const ry = W * G * 5;
      const baseOp = 0.16 + 0.18 * K + 0.08 * Math.sin(Math.PI * K);
      const op = isDarkGlass ? baseOp * 0.42 : baseOp;
      refl.style.transform = `translate3d(${rx.toFixed(3)}%, ${ry.toFixed(3)}px, 0)`;
      refl.style.opacity = op.toFixed(4);
    }

    const caustic = causticRef.current;
    if (caustic) {
      const cx = G * 75 + U * G * 55;
      const baseOp = 0.1 + 0.62 * G;
      const op = isDarkGlass ? baseOp * 0.38 : baseOp;
      caustic.style.transform = `translate3d(${cx.toFixed(3)}%, 0, 0)`;
      caustic.style.opacity = op.toFixed(4);
    }

    const px = 50 + U * 44;
    const py = 50 + W * 38;
    const cpx = 100 - px;
    const cpy = 100 - py;
    const lightOp = K * lightFollowNorm * (1 - Q * 0.18);

    const pLight = pointerLightRef.current;
    if (pLight) {
      pLight.style.opacity = lightOp.toFixed(4);
      if (lightOp > 0.001) {
        pLight.style.background =
          material === "solid" && resolvedDark
            ? `radial-gradient(ellipse 76px 44px at ${px.toFixed(2)}% ${py.toFixed(2)}%, rgba(255,255,255,0.85) 0%, rgba(255,255,255,0.32) 36%, rgba(255,255,255,0) 78%)`
            : isDarkGlass
              ? `radial-gradient(ellipse 76px 44px at ${px.toFixed(2)}% ${py.toFixed(2)}%, rgba(255,255,255,0.09) 0%, rgba(255,255,255,0.035) 36%, rgba(255,255,255,0) 78%)`
              : `radial-gradient(ellipse 76px 44px at ${px.toFixed(2)}% ${py.toFixed(2)}%, #ffffff2b 0%, #ffffff12 36%, #ffffff00 78%)`;
      }
    }

    const rim = rimRef.current;
    if (rim) {
      const angle = 180 + U * G * 12 - G * 24;
      rim.style.background = isDarkGlass
        ? `conic-gradient(from ${angle.toFixed(2)}deg at 50% 50%, rgba(255,255,255,0.28) 0deg, rgba(255,255,255,0.12) 36deg, rgba(255,255,255,0.02) 68deg, rgba(0,0,0,0.22) 112deg, rgba(255,255,255,0.05) 155deg, rgba(255,255,255,0.32) 190deg, rgba(255,255,255,0.18) 217deg, rgba(255,255,255,0.02) 256deg, rgba(0,0,0,0.14) 300deg, rgba(255,255,255,0.04) 335deg, rgba(255,255,255,0.28) 360deg)`
        : `conic-gradient(from ${angle.toFixed(2)}deg at 50% 50%, #ffffffdf 0deg, #ffffff60 36deg, #ffffff05 68deg, #00000021 112deg, #ffffff18 155deg, #ffffff 190deg, #ffffffb3 217deg, #ffffff06 256deg, #0000000f 300deg, #ffffff15 335deg, #ffffffdf 360deg)`;
    }

    const eLight = edgeLightRef.current;
    if (eLight) {
      eLight.style.opacity = (isDarkGlass ? lightOp * 0.55 : lightOp).toFixed(4);
      if (lightOp > 0.001) {
        eLight.style.background = `radial-gradient(ellipse 90px 48px at ${px.toFixed(2)}% ${py.toFixed(2)}%, #ffffffff 0%, #ffffffb8 32%, #ffffff00 82%)`;
      }
    }

    const cLight = counterLightRef.current;
    if (cLight) {
      cLight.style.opacity = (isDarkGlass ? lightOp * 0.45 : lightOp).toFixed(4);
      if (lightOp > 0.001) {
        cLight.style.background = `radial-gradient(ellipse 70px 36px at ${cpx.toFixed(2)}% ${cpy.toFixed(2)}%, #ffffffa6 0%, #ffffff35 35%, #ffffff00 82%)`;
      }
    }
  };

  const startLoop = useCallback(() => {
    if (rafRef.current) return;
    lastTimeRef.current = 0;

    const tick = (now: number) => {
      rafRef.current = 0;
      const dt =
        lastTimeRef.current === 0
          ? 1 / 60
          : Math.min(0.05, Math.max(0.001, (now - lastTimeRef.current) / 1000));
      lastTimeRef.current = now;

      const s = springsRef.current;
      const a1 = stepSpringRK4(s.u, dt);
      const a2 = stepSpringRK4(s.w, dt);
      const a3 = stepSpringRK4(s.g, dt);
      const a4 = stepSpringRK4(s.q, dt);

      applyFrameRef.current();

      if (a1 || a2 || a3 || a4) {
        rafRef.current = requestAnimationFrame(tick);
      }
    };

    rafRef.current = requestAnimationFrame(tick);
  }, []);

  // Track reduced motion, Chromium desktop, and dark/light document theme
  useEffect(() => {
    setIsChromium(detectChromiumDesktop());

    const mq = window.matchMedia("(prefers-reduced-motion: reduce)");
    const onMq = () => setReducedMotion(mq.matches);
    onMq();
    mq.addEventListener("change", onMq);

    const updateTheme = () => {
      if (surface === "dark") setResolvedDark(true);
      else if (surface === "light") setResolvedDark(false);
      else setResolvedDark(document.documentElement.classList.contains("dark"));
    };
    updateTheme();

    let mo: MutationObserver | null = null;
    if (surface === "auto") {
      mo = new MutationObserver(updateTheme);
      mo.observe(document.documentElement, {
        attributes: true,
        attributeFilter: ["class"],
      });
    }

    return () => {
      mq.removeEventListener("change", onMq);
      mo?.disconnect();
    };
  }, [surface]);

  // Measure geometry and generate SDF displacement + bevel normal maps
  useEffect(() => {
    const el = rootRef.current;
    if (!el) return;

    let timer: ReturnType<typeof setTimeout> | undefined;
    let lastKey = "";

    const measureAndBuild = () => {
      const w = Math.round(el.offsetWidth);
      const h = Math.round(el.offsetHeight);
      if (!w || !h) return;

      const cs = window.getComputedStyle(el);
      const rawRadii = [
        cs.borderTopLeftRadius,
        cs.borderTopRightRadius,
        cs.borderBottomRightRadius,
        cs.borderBottomLeftRadius,
      ];
      if (rawRadii.some((v) => v.includes("%") || v.trim().includes(" "))) {
        setMaps(null);
        return;
      }

      const radii = rawRadii.map((v) => Math.max(0, Number.parseFloat(v) || 0));
      const sh =
        explicitShoulder !== undefined
          ? clamp(explicitShoulder, 3, 12)
          : clamp(Math.round(Math.min(w, h) * 0.16), 3, 10);

      setComputedShoulder(sh);

      const key = `${w}-${h}-${radii.join("-")}-${sh}`;
      if (key !== lastKey) {
        lastKey = key;
        setMaps(getCachedOpticalMaps(w, h, radii, sh));
      }
    };

    measureAndBuild();
    const ro =
      typeof ResizeObserver !== "undefined"
        ? new ResizeObserver(() => {
          clearTimeout(timer);
          timer = setTimeout(measureAndBuild, 90);
        })
        : null;
    ro?.observe(el);

    return () => {
      ro?.disconnect();
      clearTimeout(timer);
    };
  }, [explicitShoulder]);

  // Apply rest state whenever visual config or maps change
  useEffect(() => {
    if (!canInteract) {
      hoveredRef.current = false;
      pressedRef.current = false;
      const s = springsRef.current;
      s.u.value = s.u.target = s.u.velocity = 0;
      s.w.value = s.w.target = s.w.velocity = 0;
      s.g.value = s.g.target = s.g.velocity = 0;
      s.q.value = s.q.target = s.q.velocity = 0;
    }
    applyFrameRef.current();
  }, [canInteract, maps, material, resolvedDark, useSvgRefraction, filterId]);

  useEffect(() => {
    return () => {
      if (rafRef.current) {
        cancelAnimationFrame(rafRef.current);
        rafRef.current = 0;
      }
    };
  }, []);

  const updatePointer = useCallback(
    (e: React.PointerEvent<HTMLElement>) => {
      if (!canInteract || e.pointerType !== "mouse") return;
      hoveredRef.current = true;
      const rect = e.currentTarget.getBoundingClientRect();
      if (rect.width > 0 && rect.height > 0) {
        springsRef.current.u.target = clamp(
          ((e.clientX - rect.left) / rect.width) * 2 - 1,
          -1,
          1
        );
        springsRef.current.w.target = clamp(
          ((e.clientY - rect.top) / rect.height) * 2 - 1,
          -1,
          1
        );
      }
      springsRef.current.g.target = 1;
      startLoop();
    },
    [canInteract, startLoop]
  );

  const handleLeave = useCallback(() => {
    hoveredRef.current = false;
    pressedRef.current = false;
    springsRef.current.g.target = 0;
    springsRef.current.q.target = 0;
    startLoop();
  }, [startLoop]);

  const handleDown = useCallback(
    (e: React.PointerEvent<HTMLElement>) => {
      if (e.button !== 0 || !canInteract) return;
      if (e.pointerType === "mouse") {
        updatePointer(e);
      }
      pressedRef.current = true;
      springsRef.current.q.target = 1;
      startLoop();
    },
    [canInteract, updatePointer, startLoop]
  );

  const handleUp = useCallback(() => {
    if (!pressedRef.current) return;
    pressedRef.current = false;
    springsRef.current.q.target = 0;
    startLoop();
  }, [startLoop]);

  const handleKeyDown = useCallback(
    (e: React.KeyboardEvent<HTMLElement>) => {
      if (!canInteract) return;
      if (e.key === "Enter" || e.key === " ") {
        pressedRef.current = true;
        springsRef.current.q.target = 1;
        startLoop();
      }
    },
    [canInteract, startLoop]
  );

  const handleKeyUp = useCallback(() => {
    if (!pressedRef.current) return;
    pressedRef.current = false;
    springsRef.current.q.target = 0;
    startLoop();
  }, [startLoop]);

  return {
    filterId,
    maps,
    useSvgRefraction,
    displacementScale: 2 * computedShoulder * refractionNorm,
    resolvedDark,
    refs: {
      rootRef,
      faceRef,
      bodyRef,
      surfaceRef,
      tintRef,
      shoulderRef,
      reflectionRef,
      causticRef,
      pointerLightRef,
      rimRef,
      edgeLightRef,
      counterLightRef,
    },
    handlers: {
      onPointerEnter: updatePointer,
      onPointerMove: updatePointer,
      onPointerLeave: handleLeave,
      onPointerCancel: handleLeave,
      onPointerDown: handleDown,
      onPointerUp: handleUp,
      onKeyDown: handleKeyDown,
      onKeyUp: handleKeyUp,
      onBlur: handleUp,
    },
  };
}

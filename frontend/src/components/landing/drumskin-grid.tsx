"use client";

import { useEffect, useRef } from "react";
import { cn } from "@/lib/utils";

export interface DrumskinPalette {
  rest: [number, number, number];
  lit: [number, number, number];
  hot: [number, number, number];
  aRest?: number;
  aLit?: number;
  dark: boolean;
  additive: boolean;
}

export interface DrumskinGridProps {
  children?: React.ReactNode;
  className?: string;
  /** "auto" tracks the document's .dark class; "dark" / "light" pins the theme */
  theme?: "auto" | "dark" | "light";
  /** Quieter center ellipse behind headline copy */
  calm?: boolean;
  /** Wave impulse strength (0–100) */
  strength?: number;
  /** Wave propagation speed (0–100) */
  speed?: number;
  /** Circular opening radius under pointer in px (0–160) */
  opening?: number;
  /** Play a center wave impulse 500ms after entering view */
  intro?: boolean;
  /** Ambient dual-frequency diagonal breathing swell */
  breathing?: boolean;
  /** Damped harmonic scroll lag */
  scroll?: boolean;
  /** Base grid cell size in px (default 20; scales up on ultrawide screens) */
  gridSize?: number;
  /** Optional custom palette override */
  palette?: DrumskinPalette;
}

const DEFAULT_PALETTES: Record<"dark" | "light", DrumskinPalette> = {
  dark: {
    rest: [163, 163, 163],
    lit: [245, 245, 245],
    hot: [255, 255, 255],
    aRest: 1,
    aLit: 1,
    dark: true,
    additive: true,
  },
  light: {
    rest: [92, 92, 92],
    lit: [24, 24, 27],
    hot: [10, 10, 10],
    aRest: 1,
    aLit: 1,
    dark: false,
    additive: false,
  },
};

const PARAMS = {
  dot: 0.72,
  dotLight: 0.3,
  dotGrow: 1.2,
  dotRim: 0.6,
  restDot: 0.1,
  lightDot: 0.42,
  waveDot: 0.7,
  rimDot: 0.4,
  restLine: 0.026,
  lightLine: 0.11,
  waveLine: 0.15,
  lightR: 150,
  halo: 0.3,
  light: 1.1,
  tilt: 0.9,
  shift: 0.8,
  waveShift: 0.55,
  waveCap: 0.3,
  strikeSigma: 30,
  strikeTime: 0.1,
  speed: 760,
  damp: 1.8,
  quiet: 0.55,
} as const;

const FIXED_DT = 1 / 120;
const CLICK_IMPULSE = 2100;
const TAP_IMPULSE = 2300;
const INTRO_BOOST = 2;
const MAX_GL_DIM = 8192;
const MAX_GL_PIXELS = 16777216;
const INTERACTIVE_SELECTOR =
  "a, button, input, select, textarea, label, [role=button], [data-no-strike]";

const GL_ATTRS: WebGLContextAttributes = {
  antialias: true,
  premultipliedAlpha: true,
  alpha: true,
  failIfMajorPerformanceCaveat: true,
};

const DOT_VERT = `attribute vec2 aPos; attribute float aSize; attribute vec4 aCol;
uniform vec2 uRes; uniform float uDpr;
varying vec4 vCol;
void main() {
  vec2 c = aPos / uRes * 2.0 - 1.0;
  gl_Position = vec4(c.x, -c.y, 0.0, 1.0);
  gl_PointSize = (aSize * 2.0 + 1.5) * uDpr;
  vCol = aCol;
}`;

const DOT_FRAG = `precision mediump float;
varying vec4 vCol;
void main() {
  vec2 p = gl_PointCoord * 2.0 - 1.0;
  float a = vCol.a * (1.0 - smoothstep(0.62, 1.0, length(p)));
  gl_FragColor = vec4(vCol.rgb * a, a);
}`;

const LINE_VERT = `attribute vec2 aPos; attribute vec4 aCol; uniform vec2 uRes; varying vec4 vCol;
void main() { vec2 c = aPos / uRes * 2.0 - 1.0; gl_Position = vec4(c.x, -c.y, 0.0, 1.0); vCol = aCol; }`;

const LINE_FRAG = `precision mediump float; varying vec4 vCol;
void main() { gl_FragColor = vec4(vCol.rgb * vCol.a, vCol.a); }`;

interface GLPrograms {
  dot: WebGLProgram;
  line: WebGLProgram;
  bufDot: WebGLBuffer;
  bufLine: WebGLBuffer;
  dPos: number;
  dSize: number;
  dCol: number;
  dRes: WebGLUniformLocation | null;
  dDpr: WebGLUniformLocation | null;
  lPos: number;
  lCol: number;
  lRes: WebGLUniformLocation | null;
}

interface Strike {
  x: number;
  y: number;
  j: number;
  age: number;
}

interface EngineOptions {
  calm: boolean;
  strength: number;
  speed: number;
  opening: number;
  intro: boolean;
  breathing: boolean;
  scroll: boolean;
  gridSize: number;
  palette: DrumskinPalette;
}

function clamp(v: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, v));
}

function smoothstep(edge0: number, edge1: number, x: number): number {
  if (edge1 <= edge0) return x >= edge1 ? 1 : 0;
  const t = clamp((x - edge0) / (edge1 - edge0), 0, 1);
  return t * t * (3 - 2 * t);
}

function gridPitch(width: number, baseSize = 20): number {
  const scale = width >= 3841 ? 1.6 : width >= 2561 ? 1.3 : 1;
  return Math.round(clamp(baseSize, 12, 80) * scale);
}

function areaScale(width: number, height: number): number {
  return clamp(Math.sqrt(width * height) / 1100, 0.55, 1);
}

function lightRadius(width: number, height: number, opening: number): number {
  return Math.max(
    PARAMS.lightR * (0.75 + 0.25 * areaScale(width, height)),
    1.4 * opening
  );
}

function createPrograms(gl: WebGLRenderingContext): GLPrograms | null {
  const shaders: WebGLShader[] = [];
  const link = (vsSrc: string, fsSrc: string): WebGLProgram | null => {
    const program = gl.createProgram();
    if (!program) return null;
    for (const [type, src] of [
      [gl.VERTEX_SHADER, vsSrc],
      [gl.FRAGMENT_SHADER, fsSrc],
    ] as const) {
      const shader = gl.createShader(type);
      if (!shader) return null;
      shaders.push(shader);
      gl.shaderSource(shader, src);
      gl.compileShader(shader);
      if (!gl.getShaderParameter(shader, gl.COMPILE_STATUS)) return null;
      gl.attachShader(program, shader);
    }
    gl.linkProgram(program);
    return gl.getProgramParameter(program, gl.LINK_STATUS) ? program : null;
  };

  const dot = link(DOT_VERT, DOT_FRAG);
  const line = dot ? link(LINE_VERT, LINE_FRAG) : null;
  for (const s of shaders) gl.deleteShader(s);

  const bufDot = gl.createBuffer();
  const bufLine = gl.createBuffer();
  if (!dot || !line || !bufDot || !bufLine) return null;

  return {
    dot,
    line,
    bufDot,
    bufLine,
    dPos: gl.getAttribLocation(dot, "aPos"),
    dSize: gl.getAttribLocation(dot, "aSize"),
    dCol: gl.getAttribLocation(dot, "aCol"),
    dRes: gl.getUniformLocation(dot, "uRes"),
    dDpr: gl.getUniformLocation(dot, "uDpr"),
    lPos: gl.getAttribLocation(line, "aPos"),
    lCol: gl.getAttribLocation(line, "aCol"),
    lRes: gl.getUniformLocation(line, "uRes"),
  };
}

function loseContext(gl: WebGLRenderingContext): void {
  const ext = gl.getExtension("WEBGL_lose_context");
  if (ext) ext.loseContext();
}

function resolveTheme(
  themeProp: "auto" | "dark" | "light",
  doc: Document
): "dark" | "light" {
  if (themeProp === "dark" || themeProp === "light") return themeProp;
  return doc.documentElement.classList.contains("dark") ? "dark" : "light";
}

class DrumskinEngine {
  private root: HTMLElement;
  private host: HTMLElement;
  private still: HTMLElement | null;
  private win: Window;
  private opts: EngineOptions;

  private canvas: HTMLCanvasElement | null = null;
  private gl: WebGLRenderingContext | null = null;
  private pg: GLPrograms | null = null;
  private shown = false;
  private dead = false;

  private W = 0;
  private H = 0;
  private k = 1;
  private pr = 1;
  private prGl = 1;

  private s = 20;
  private cols = 0;
  private rows = 0;
  private n = 0;
  private ox = 0;
  private oy = 0;

  private rx = new Float32Array(0);
  private ry = new Float32Array(0);
  private zS = new Float32Array(0);
  private vS = new Float32Array(0);
  private aS = new Float32Array(0);
  private fS = new Float32Array(0);
  private edge = new Float32Array(0);
  private fade = new Float32Array(0);
  private quietM = new Float32Array(0);
  private sx = new Float32Array(0);
  private sy = new Float32Array(0);
  private hg = new Float32Array(0);
  private sh = new Float32Array(0);
  private en = new Float32Array(0);
  private lt = new Float32Array(0);
  private vis = new Float32Array(0);
  private rim = new Float32Array(0);
  private dotData = new Float32Array(0);
  private lineData = new Float32Array(0);

  private t = 0;
  private t0 = -1;
  private acc = 0;
  private last = 0;
  private raf = 0;
  private fieldZero = true;
  private strikes: Strike[] = [];
  private ptr = { x: 0, y: 0, sx: 0, sy: 0, in: false, amt: 0 };
  private pulse = { x: 0, y: 0, age: 99 };
  private touch: {
    cx: number;
    cy: number;
    x: number;
    y: number;
    t: number;
  } | null = null;

  private introDone = false;
  private introAt = -1;
  private prevTop: number | null = null;
  private prevAt = 0;
  private scrollVel = 0;
  private L = 0;
  private Lv = 0;

  private visible = false;
  private reduced = false;
  private threshold = 0.35;
  private scrollBound = false;

  private ro: ResizeObserver;
  private io: IntersectionObserver | null = null;
  private mqMotion: MediaQueryList;
  private mqRes: MediaQueryList | null = null;

  constructor(
    root: HTMLElement,
    host: HTMLElement,
    still: HTMLElement | null,
    opts: EngineOptions
  ) {
    this.root = root;
    this.host = host;
    this.still = still;
    this.win = root.ownerDocument.defaultView || window;
    this.opts = opts;
    this.mqMotion = this.win.matchMedia("(prefers-reduced-motion: reduce)");
    this.ro = new ResizeObserver(this.onResize);
  }

  start(): void {
    if (this.dead) return;
    this.reduced = this.mqMotion.matches;
    if (this.reduced) this.introDone = true;

    this.mqMotion.addEventListener("change", this.onMotion);
    this.watchResolution();
    this.measure();
    this.build();
    this.ro.observe(this.root);
    this.observe();

    this.root.addEventListener("pointermove", this.onMove, { passive: true });
    this.root.addEventListener("pointerdown", this.onDown, { passive: true });
    this.root.addEventListener("pointerup", this.onUp, { passive: true });
    this.root.addEventListener("pointerleave", this.onLeave, { passive: true });
    this.root.addEventListener("pointercancel", this.onCancel, {
      passive: true,
    });
  }

  updateOptions(next: EngineOptions): void {
    if (this.dead) return;
    const prev = this.opts;
    this.opts = next;
    if (next.gridSize !== prev.gridSize) {
      this.build();
    } else if (next.calm !== prev.calm) {
      this.computeWeights();
    }
    if (next.scroll !== prev.scroll) {
      this.prevTop = null;
      this.syncScroll();
    }
    if (!next.intro && this.introAt >= 0) this.introAt = -1;
    this.wake();
    if (this.gl && this.shown && !this.raf) this.draw();
  }

  destroy(): void {
    if (this.dead) return;
    this.release();
    this.dead = true;
    this.ro.disconnect();
    this.io?.disconnect();
    this.mqMotion.removeEventListener("change", this.onMotion);
    this.mqRes?.removeEventListener("change", this.onResolution);
    this.syncScroll(false);
    this.root.removeEventListener("pointermove", this.onMove);
    this.root.removeEventListener("pointerdown", this.onDown);
    this.root.removeEventListener("pointerup", this.onUp);
    this.root.removeEventListener("pointerleave", this.onLeave);
    this.root.removeEventListener("pointercancel", this.onCancel);
  }

  private watchResolution(): void {
    this.mqRes?.removeEventListener("change", this.onResolution);
    this.mqRes = this.win.matchMedia(
      `(resolution: ${this.win.devicePixelRatio || 1}dppx)`
    );
    this.mqRes.addEventListener("change", this.onResolution);
  }

  private measure(width?: number, height?: number): void {
    const rect = this.root.getBoundingClientRect();
    const ow = this.root.offsetWidth;
    this.W = Math.max(1, width ?? ow);
    this.H = Math.max(1, height ?? this.root.offsetHeight);
    this.k = ow > 0 && rect.width > 0 ? rect.width / ow : 1;
    this.pr = clamp(
      Math.min(2, this.win.devicePixelRatio || 1) * this.k,
      0.5,
      2
    );
  }

  private build(): void {
    const W = this.W;
    const H = this.H;
    const s = gridPitch(W, this.opts.gridSize);
    const halfCols = Math.ceil(W / (2 * s)) + 1;
    const halfRows = Math.ceil(H / (2 * s)) + 1;
    const cols = 2 * halfCols + 1;
    const rows = 2 * halfRows + 1;
    const n = cols * rows;

    this.s = s;
    this.cols = cols;
    this.rows = rows;
    this.n = n;
    this.ox = W / 2 - halfCols * s;
    this.oy = H / 2 - halfRows * s;

    const alloc = () => new Float32Array(n);
    this.rx = alloc();
    this.ry = alloc();
    this.zS = alloc();
    this.vS = alloc();
    this.aS = alloc();
    this.fS = alloc();
    this.edge = alloc();
    this.fade = alloc();
    this.quietM = alloc();
    this.sx = alloc();
    this.sy = alloc();
    this.hg = alloc();
    this.sh = alloc();
    this.en = alloc();
    this.lt = alloc();
    this.vis = alloc();
    this.rim = alloc();
    this.dotData = new Float32Array(n * 7);
    this.lineData = new Float32Array(n * 2 * 2 * 6);
    this.strikes.length = 0;
    this.fieldZero = true;

    const edgeFade = (dist: number) =>
      0.55 + 0.45 * Math.min(1, Math.max(0, dist) / 80);

    for (let r = 0; r < rows; r++) {
      for (let c = 0; c < cols; c++) {
        const idx = r * cols + c;
        const x = this.ox + c * s;
        const y = this.oy + r * s;
        this.rx[idx] = x;
        this.ry[idx] = y;
        this.edge[idx] = Math.min(
          1,
          Math.min(c, r, cols - 1 - c, rows - 1 - r) / 2.5
        );
        this.fade[idx] =
          edgeFade(x) * edgeFade(W - x) * edgeFade(y) * edgeFade(H - y);
      }
    }

    this.computeWeights();
    this.prevTop = null;
  }

  private computeWeights(): void {
    const W = this.W;
    const H = this.H;
    const rxRatio = W < 700 ? 0.5 : 0.34;
    for (let i = 0; i < this.n; i++) {
      let q = 1;
      if (this.opts.calm) {
        const dx = (this.rx[i] - W / 2) / (W * rxRatio);
        const dy = (this.ry[i] - H / 2) / (H * 0.26);
        q = 1 - PARAMS.quiet * Math.exp(-(dx * dx + dy * dy) * 1.6);
      }
      this.quietM[i] = q * this.fade[i];
    }
  }

  private sizeCanvas(): void {
    const canvas = this.canvas;
    if (!canvas) return;
    this.prGl = Math.max(
      0.1,
      Math.min(
        this.pr,
        MAX_GL_DIM / this.W,
        MAX_GL_DIM / this.H,
        Math.sqrt(MAX_GL_PIXELS / (this.W * this.H))
      )
    );
    const cw = Math.max(1, Math.round(this.W * this.prGl));
    const ch = Math.max(1, Math.round(this.H * this.prGl));
    if (canvas.width !== cw) canvas.width = cw;
    if (canvas.height !== ch) canvas.height = ch;
  }

  private observe(): void {
    const vh = this.win.innerHeight || this.H;
    const nextThreshold = clamp(Math.min(0.35, (0.5 * vh) / this.H), 0.01, 0.35);
    if (this.io && Math.abs(nextThreshold - this.threshold) <= 0.01) return;
    this.threshold = nextThreshold;
    this.io?.disconnect();
    this.io = new IntersectionObserver(this.onIntersect, {
      threshold: [0, nextThreshold],
    });
    this.io.observe(this.root);
  }

  private introPoint(): { x: number; y: number } {
    const vh = this.win.innerHeight || this.H;
    if (this.H * this.k <= vh) return { x: this.W / 2, y: this.H / 2 };
    const rect = this.root.getBoundingClientRect();
    const top = Math.max(rect.top, 0);
    const bot = Math.min(rect.bottom, vh);
    return {
      x: this.W / 2,
      y: bot > top ? ((top + bot) / 2 - rect.top) / this.k : this.H / 2,
    };
  }

  private syncScroll(force?: boolean): void {
    const active =
      force !== undefined
        ? force
        : !this.dead &&
          this.visible &&
          Boolean(this.pg) &&
          this.opts.scroll &&
          !this.reduced;
    if (active && !this.scrollBound) {
      this.win.addEventListener("scroll", this.onScroll, {
        passive: true,
        capture: true,
      });
      this.scrollBound = true;
    } else if (!active && this.scrollBound) {
      this.win.removeEventListener("scroll", this.onScroll, { capture: true });
      this.scrollBound = false;
    }
  }

  private startGl(): void {
    if (this.dead || this.reduced || this.gl || !this.visible) return;
    if (!this.root.offsetWidth || !this.root.offsetHeight) return;

    const canvas = this.root.ownerDocument.createElement("canvas");
    canvas.setAttribute("aria-hidden", "true");
    canvas.className = "ds-canvas";

    const gl =
      canvas.getContext("webgl", GL_ATTRS) ||
      canvas.getContext("webgl", { ...GL_ATTRS, failIfMajorPerformanceCaveat: false });
    if (!gl || gl.isContextLost()) return;

    const pg = createPrograms(gl);
    if (!pg) {
      loseContext(gl);
      return;
    }

    this.canvas = canvas;
    this.gl = gl;
    this.pg = pg;
    this.shown = false;

    canvas.addEventListener("webglcontextlost", this.onLost);
    canvas.addEventListener("webglcontextrestored", this.onRestored);
    this.host.appendChild(canvas);
    this.sizeCanvas();
    this.t0 = -1;
    this.prevTop = null;
    this.syncScroll();
    this.wake();
  }

  private release(): void {
    if (this.raf) {
      cancelAnimationFrame(this.raf);
      this.raf = 0;
    }
    const gl = this.gl;
    const canvas = this.canvas;
    const pg = this.pg;
    this.gl = null;
    this.canvas = null;
    this.pg = null;
    this.shown = false;

    if (canvas) {
      canvas.removeEventListener("webglcontextlost", this.onLost);
      canvas.removeEventListener("webglcontextrestored", this.onRestored);
    }
    if (gl && pg && !gl.isContextLost()) {
      gl.deleteBuffer(pg.bufDot);
      gl.deleteBuffer(pg.bufLine);
      gl.deleteProgram(pg.dot);
      gl.deleteProgram(pg.line);
    }
    if (gl) loseContext(gl);
    if (canvas) canvas.remove();
    if (this.still) this.still.style.opacity = "";
    this.syncScroll(false);
  }

  private localCoords(e: PointerEvent): { x: number; y: number } {
    const rect = this.root.getBoundingClientRect();
    const ow = this.root.offsetWidth;
    if (ow > 0 && rect.width > 0) this.k = rect.width / ow;
    return {
      x: (e.clientX - rect.left) / this.k,
      y: (e.clientY - rect.top) / this.k,
    };
  }

  private hit(
    x: number,
    y: number,
    impulse: number,
    withPulse: boolean,
    scale = 1
  ): void {
    if (this.reduced) return;
    const amp = clamp(this.opts.strength * scale, 0, 1);
    if (amp > 0) {
      this.strikes.push({
        x,
        y,
        j: impulse * amp * areaScale(this.W, this.H),
        age: 0,
      });
      this.fieldZero = false;
    }
    if (withPulse) {
      this.pulse.x = x;
      this.pulse.y = y;
      this.pulse.age = 0;
    }
  }

  private wake(): void {
    if (
      !this.dead &&
      !this.raf &&
      this.visible &&
      this.gl &&
      this.pg &&
      !this.reduced
    ) {
      this.last = 0;
      this.raf = requestAnimationFrame(this.frame);
    }
  }

  private advance(dt: number, now: number): void {
    const opts = this.opts;
    this.t += dt;
    this.pulse.age += dt;

    const ptr = this.ptr;
    const posK = 1 - Math.exp(-dt / 0.07);
    ptr.sx += (ptr.x - ptr.sx) * posK;
    ptr.sy += (ptr.y - ptr.sy) * posK;
    ptr.amt +=
      ((ptr.in ? 1 : 0) - ptr.amt) * (1 - Math.exp(-dt / (ptr.in ? 0.18 : 0.45)));

    if (this.introAt >= 0 && this.t >= this.introAt) {
      this.introAt = -1;
      const pt = this.introPoint();
      this.hit(pt.x, pt.y, CLICK_IMPULSE, false, INTRO_BOOST);
    }

    if (opts.scroll) {
      const top = this.root.getBoundingClientRect().top / this.k;
      if (this.prevTop !== null && now > this.prevAt && now - this.prevAt < 100) {
        const vel = (top - this.prevTop) / ((now - this.prevAt) / 1000);
        this.scrollVel += (vel - this.scrollVel) * (1 - Math.exp(-dt / 0.06));
      }
      this.prevTop = top;
      this.prevAt = now;
    } else {
      this.prevTop = null;
      this.scrollVel = 0;
    }

    const targetL = opts.scroll ? clamp(-this.scrollVel * 0.014, -26, 26) : 0;
    const omega = Math.PI * 2 * 1.7;
    this.Lv += (omega * omega * (targetL - this.L) - 0.32 * omega * this.Lv) * dt;
    this.L += this.Lv * dt;

    this.acc += dt;
    let steps = 0;
    while (this.acc >= FIXED_DT && steps < 6) {
      if (!this.fieldZero) this.stepWave(FIXED_DT);
      this.acc -= FIXED_DT;
      steps++;
    }
    if (steps === 6) this.acc = 0;
  }

  private isAwake(): boolean {
    if (this.reduced || !this.visible) return false;
    if (
      this.opts.breathing ||
      this.introAt >= 0 ||
      !this.fieldZero ||
      this.strikes.length > 0 ||
      this.ptr.in ||
      this.ptr.amt >= 0.002 ||
      this.pulse.age < 4
    ) {
      return true;
    }
    return (
      Math.abs(this.L) >= 0.05 ||
      Math.abs(this.Lv) >= 0.05 ||
      Math.abs(this.scrollVel) >= 0.05
    );
  }

  private waveSpeed(): number {
    return PARAMS.speed * (0.3 + 0.7 * clamp(this.opts.speed, 0, 1));
  }

  private stepWave(dt: number): void {
    const { cols, rows, s, zS, vS, aS, fS } = this;
    const c = this.waveSpeed();
    const c2 = (c / s) ** 2;
    fS.fill(0);

    const strikeTime = PARAMS.strikeTime;
    const envelope = (t: number) =>
      t / strikeTime - Math.sin((2 * Math.PI * t) / strikeTime) / (2 * Math.PI);

    for (let i = this.strikes.length - 1; i >= 0; i--) {
      const strike = this.strikes[i];
      const prevAge = strike.age;
      const frac = envelope(Math.min(strikeTime, strike.age + dt)) - envelope(prevAge);
      strike.age += dt;

      if (frac > 0) {
        const sigmaPx = Math.max(PARAMS.strikeSigma, s * 1.4);
        const sigmaCells = sigmaPx / s;
        const radius = Math.ceil(sigmaCells * 3.2);
        const cx = (strike.x - this.ox) / s;
        const cy = (strike.y - this.oy) / s;
        const icx = Math.round(cx);
        const icy = Math.round(cy);

        for (
          let r = Math.max(1, icy - radius);
          r <= Math.min(rows - 2, icy + radius);
          r++
        ) {
          for (
            let col = Math.max(1, icx - radius);
            col <= Math.min(cols - 2, icx + radius);
            col++
          ) {
            const dx = col - cx;
            const dy = r - cy;
            fS[r * cols + col] -=
              (strike.j *
                frac *
                Math.exp(-(dx * dx + dy * dy) / (2 * sigmaCells * sigmaCells))) /
              dt;
          }
        }
      }

      if (strike.age >= strikeTime) this.strikes.splice(i, 1);
    }

    const scale = areaScale(this.W, this.H);
    const damp =
      PARAMS.damp * (1 + 0.8 * (1 - scale)) * (c / PARAMS.speed) ** 0.6;

    for (let r = 1; r < rows - 1; r++) {
      const rowOff = r * cols;
      for (let col = 1; col < cols - 1; col++) {
        const idx = rowOff + col;
        const lapZ =
          (4 * (zS[idx - 1] + zS[idx + 1] + zS[idx - cols] + zS[idx + cols]) +
            zS[idx - cols - 1] +
            zS[idx - cols + 1] +
            zS[idx + cols - 1] +
            zS[idx + cols + 1] -
            20 * zS[idx]) /
          6;
        const lapV =
          (4 * (vS[idx - 1] + vS[idx + 1] + vS[idx - cols] + vS[idx + cols]) +
            vS[idx - cols - 1] +
            vS[idx - cols + 1] +
            vS[idx + cols - 1] +
            vS[idx + cols + 1] -
            20 * vS[idx]) /
          6;
        aS[idx] = c2 * lapZ - 1.5 * zS[idx] - damp * vS[idx] + 0.9 * lapV + fS[idx];
      }
    }

    let maxVel = 0;
    for (let r = 1; r < rows - 1; r++) {
      const rowOff = r * cols;
      for (let col = 1; col < cols - 1; col++) {
        const idx = rowOff + col;
        vS[idx] += aS[idx] * dt;
        zS[idx] += vS[idx] * dt;
        const av = Math.abs(vS[idx]);
        if (av > maxVel) maxVel = av;
      }
    }

    if (this.strikes.length === 0 && maxVel < 0.5) {
      zS.fill(0);
      vS.fill(0);
      this.fieldZero = true;
    }
  }

  private breath(x: number, y: number): number {
    const wavelength = Math.max(this.W, this.H) * 1.3;
    const p1 =
      ((x * 0.8 + y * 0.6) / wavelength) * Math.PI * 2 -
      ((Math.PI * 2) / 9) * this.t;
    const p2 =
      ((x * -0.5 + y * 0.86) / (wavelength * 0.7)) * Math.PI * 2 -
      ((Math.PI * 2) / 13) * this.t;
    return 3 * Math.sin(p1) + 1.5 * Math.sin(p2);
  }

  private pulseAmount(): number {
    const age = this.pulse.age;
    if (age > 4) return 0;
    if (age < 0.12) return age / 0.12;
    return Math.exp(-(age - 0.12) / 0.75);
  }

  private layout(): void {
    const {
      n,
      cols,
      rows,
      s,
      rx,
      ry,
      hg,
      sh,
      sx,
      sy,
      vis,
      rim,
      vS,
      edge,
    } = this;
    const opts = this.opts;
    const scrollL = opts.scroll ? this.L : 0;
    const maxWaveShift = PARAMS.waveCap * s;
    const waveShiftGain = PARAMS.waveShift * 0.05;
    const gridW = (cols - 1) * s;
    const gridH = (rows - 1) * s;

    const dome = (idx: number) =>
      Math.sin((Math.PI * (rx[idx] - this.ox)) / gridW) *
      Math.sin((Math.PI * (ry[idx] - this.oy)) / gridH);

    if (this.t0 < 0) this.t0 = this.t;
    const breathMix = opts.breathing
      ? smoothstep(0, 1, (this.t - this.t0) / 1.5)
      : 0;

    const amt = this.ptr.amt;
    const S = Math.max(0, opts.opening) / 1.15;
    const openR = S * amt * amt * (3 - 2 * amt);
    const bendInner = 2.2 * S;
    const bendOuter = 4.5 * S;
    const px = this.ptr.sx;
    const py = this.ptr.sy;

    for (let i = 0; i < n; i++) {
      hg[i] =
        (breathMix > 0 ? breathMix * this.breath(rx[i], ry[i]) : 0) +
        (scrollL === 0 ? 0 : scrollL * 0.7 * dome(i));
    }

    for (let r = 0; r < rows; r++) {
      for (let c = 0; c < cols; c++) {
        const idx = r * cols + c;
        const left = c > 0 ? idx - 1 : idx;
        const right = c < cols - 1 ? idx + 1 : idx;
        const up = r > 0 ? idx - cols : idx;
        const down = r < rows - 1 ? idx + cols : idx;
        const spanX = right - left || 1;
        const spanY = (down - up) / cols || 1;

        const gx = (hg[right] - hg[left]) / spanX / s;
        const gy = (hg[down] - hg[up]) / spanY / s;

        let dx = -gx * s * PARAMS.shift;
        let dy =
          -gy * s * PARAMS.shift +
          (scrollL === 0 ? 0 : scrollL * dome(idx)) -
          PARAMS.tilt * hg[idx];

        sh[idx] = -(gx * -0.55 + gy * -0.65) * 9 * PARAMS.light;

        let wx = (-(vS[right] - vS[left]) / spanX) * waveShiftGain;
        let wy = (-(vS[down] - vS[up]) / spanY) * waveShiftGain;
        const wMag = Math.hypot(wx, wy);
        if (wMag > 0.001) {
          const capped = (maxWaveShift * Math.tanh(wMag / maxWaveShift)) / wMag;
          wx *= capped;
          wy *= capped;
        }

        dx = (dx + wx) * edge[idx];
        dy = (dy + wy) * edge[idx];

        let fx = rx[idx] + dx;
        let fy = ry[idx] + dy;
        let v = 1;
        let rimVal = 0;

        if (openR > 0.5) {
          const ox = fx - px;
          const oy = fy - py;
          const dist = Math.hypot(ox, oy);
          if (dist < bendOuter) {
            const push =
              (Math.sqrt(dist * dist + openR * openR) - dist) *
              (1 - smoothstep(bendInner, bendOuter, dist));
            if (dist > 0.001) {
              fx += (ox / dist) * push;
              fy += (oy / dist) * push;
            }
            v = smoothstep(0.35 * openR, 0.9 * openR, dist);
            rimVal = smoothstep(0.25, 0.45, push / openR) * v;
          }
        }

        sx[idx] = fx;
        sy[idx] = fy;
        vis[idx] = v;
        rim[idx] = rimVal;
      }
    }
  }

  private draw(): void {
    const gl = this.gl;
    const pg = this.pg;
    const canvas = this.canvas;
    if (!gl || !pg || !canvas || !this.n || gl.isContextLost()) return;

    this.layout();

    const {
      n,
      cols,
      rows,
      rx,
      ry,
      en,
      lt,
      vis,
      rim,
      quietM,
      sh,
      sx,
      sy,
      vS,
      dotData,
      lineData,
    } = this;
    const pal = this.opts.palette;
    const dbW = gl.drawingBufferWidth || canvas.width;
    const dbH = gl.drawingBufferHeight || canvas.height;

    gl.viewport(0, 0, dbW, dbH);
    gl.clearColor(0, 0, 0, 0);
    gl.clear(gl.COLOR_BUFFER_BIT);
    gl.enable(gl.BLEND);

    const lr = lightRadius(this.W, this.H, this.opts.opening);
    const invCore = -1 / (2 * lr * lr);
    const invHalo = -1 / (2 * (2.4 * lr) ** 2);
    const ptrAmt = this.ptr.amt;
    const pulseAmt = this.pulseAmount();
    const halo = PARAMS.halo;

    for (let i = 0; i < n; i++) {
      en[i] = Math.min(1.6, Math.abs(vS[i]) * 0.016);
      let glow = 0;
      if (ptrAmt > 0.002) {
        const dx = rx[i] - this.ptr.sx;
        const dy = ry[i] - this.ptr.sy;
        const d2 = dx * dx + dy * dy;
        glow +=
          ptrAmt * ((1 - halo) * Math.exp(d2 * invCore) + halo * Math.exp(d2 * invHalo));
      }
      if (pulseAmt > 0.002) {
        const dx = rx[i] - this.pulse.x;
        const dy = ry[i] - this.pulse.y;
        const d2 = dx * dx + dy * dy;
        glow = Math.max(
          glow,
          pulseAmt *
            ((1 - halo) * Math.exp(d2 * invCore) + halo * Math.exp(d2 * invHalo))
        );
      }
      lt[i] = glow;
    }

    const cRest = pal.rest;
    const cLit = pal.lit;
    const cHot = pal.hot;
    const aRest = pal.aRest ?? 1;
    const aLit = pal.aLit ?? 1;

    let dotCount = 0;
    for (let i = 0; i < n; i++) {
      if (vis[i] < 0.004) continue;
      const energy = Math.min(1, en[i]) * (0.35 + 0.65 * quietM[i]);
      const light = Math.min(1, lt[i]);
      const rGlow = rim[i] * quietM[i];
      const shade = clamp(sh[i], -1, 1);

      const size =
        PARAMS.dot *
        (1 + PARAMS.dotLight * light) *
        (1 + PARAMS.dotGrow * energy) *
        (1 + PARAMS.dotRim * rGlow) *
        (1 + 0.14 * shade);

      const baseAlpha =
        PARAMS.restDot +
        PARAMS.lightDot * light +
        PARAMS.waveDot * energy +
        PARAMS.rimDot * rGlow;

      const mixLit = Math.min(1, Math.max(light, energy * 0.85, rGlow));
      const mixHot = energy * 0.45;
      const alphaChannel = aRest + (aLit - aRest) * mixLit;
      const shadedAlpha = baseAlpha * (pal.dark ? 1 + 0.4 * shade : 1 - 0.4 * shade);
      const finalAlpha =
        clamp(shadedAlpha * quietM[i] * vis[i], 0, 1) *
        (alphaChannel + (aLit - alphaChannel) * mixHot);

      const base = dotCount * 7;
      dotData[base] = sx[i];
      dotData[base + 1] = sy[i];
      dotData[base + 2] = size;
      for (let ch = 0; ch < 3; ch++) {
        const mid = cRest[ch] + (cLit[ch] - cRest[ch]) * mixLit;
        dotData[base + 3 + ch] = (mid + (cHot[ch] - mid) * mixHot) / 255;
      }
      dotData[base + 6] = finalAlpha;
      dotCount++;
    }

    let lineFloats = 0;
    const pushSegment = (a: number, b: number) => {
      const v = Math.min(vis[a], vis[b]);
      if (v < 0.004) return;
      const q = (quietM[a] + quietM[b]) * 0.5;
      const light = Math.min(1, (lt[a] + lt[b]) * 0.5);
      const energy = Math.min(1, (en[a] + en[b]) * 0.5);
      const mixLit = Math.min(1, Math.max(light, energy * 0.85));
      let alpha =
        (PARAMS.restLine + PARAMS.lightLine * light + PARAMS.waveLine * energy) *
        q *
        v *
        (aRest + (aLit - aRest) * mixLit);
      if (alpha < 0.004) return;
      alpha = Math.min(1, alpha);

      const rCol = (cRest[0] + (cLit[0] - cRest[0]) * mixLit) / 255;
      const gCol = (cRest[1] + (cLit[1] - cRest[1]) * mixLit) / 255;
      const bCol = (cRest[2] + (cLit[2] - cRest[2]) * mixLit) / 255;

      lineData[lineFloats++] = sx[a];
      lineData[lineFloats++] = sy[a];
      lineData[lineFloats++] = rCol;
      lineData[lineFloats++] = gCol;
      lineData[lineFloats++] = bCol;
      lineData[lineFloats++] = alpha;

      lineData[lineFloats++] = sx[b];
      lineData[lineFloats++] = sy[b];
      lineData[lineFloats++] = rCol;
      lineData[lineFloats++] = gCol;
      lineData[lineFloats++] = bCol;
      lineData[lineFloats++] = alpha;
    };

    for (let r = 0; r < rows; r++) {
      for (let c = 0; c < cols; c++) {
        const idx = r * cols + c;
        if (c < cols - 1) pushSegment(idx, idx + 1);
        if (r < rows - 1) pushSegment(idx, idx + cols);
      }
    }

    if (lineFloats > 0) {
      gl.useProgram(pg.line);
      gl.blendFunc(gl.ONE, pal.additive ? gl.ONE : gl.ONE_MINUS_SRC_ALPHA);
      gl.bindBuffer(gl.ARRAY_BUFFER, pg.bufLine);
      gl.bufferData(
        gl.ARRAY_BUFFER,
        lineData.subarray(0, lineFloats),
        gl.DYNAMIC_DRAW
      );
      gl.uniform2f(pg.lRes, this.W, this.H);
      gl.enableVertexAttribArray(pg.lPos);
      gl.vertexAttribPointer(pg.lPos, 2, gl.FLOAT, false, 24, 0);
      gl.enableVertexAttribArray(pg.lCol);
      gl.vertexAttribPointer(pg.lCol, 4, gl.FLOAT, false, 24, 8);
      gl.drawArrays(gl.LINES, 0, lineFloats / 6);
      gl.disableVertexAttribArray(pg.lPos);
      gl.disableVertexAttribArray(pg.lCol);
    }

    if (dotCount > 0) {
      gl.useProgram(pg.dot);
      gl.bindBuffer(gl.ARRAY_BUFFER, pg.bufDot);
      gl.bufferData(
        gl.ARRAY_BUFFER,
        dotData.subarray(0, dotCount * 7),
        gl.DYNAMIC_DRAW
      );
      gl.uniform2f(pg.dRes, this.W, this.H);
      gl.uniform1f(pg.dDpr, (this.prGl * dbW) / Math.max(1, canvas.width));
      gl.enableVertexAttribArray(pg.dPos);
      gl.vertexAttribPointer(pg.dPos, 2, gl.FLOAT, false, 28, 0);
      gl.enableVertexAttribArray(pg.dSize);
      gl.vertexAttribPointer(pg.dSize, 1, gl.FLOAT, false, 28, 8);
      gl.enableVertexAttribArray(pg.dCol);
      gl.vertexAttribPointer(pg.dCol, 4, gl.FLOAT, false, 28, 12);
      gl.blendFunc(gl.ONE, gl.ONE_MINUS_SRC_ALPHA);
      gl.drawArrays(gl.POINTS, 0, dotCount);
      gl.disableVertexAttribArray(pg.dPos);
      gl.disableVertexAttribArray(pg.dSize);
      gl.disableVertexAttribArray(pg.dCol);
    }

    if (!this.shown) {
      this.shown = true;
      canvas.style.opacity = "1";
      if (this.still) this.still.style.opacity = "0";
    }
  }

  private onMotion = () => {
    if (this.dead) return;
    this.reduced = this.mqMotion.matches;
    if (this.reduced) {
      this.introDone = true;
      this.introAt = -1;
      this.strikes.length = 0;
      this.pulse.age = 99;
      this.ptr.amt = 0;
      this.ptr.in = false;
      this.L = 0;
      this.Lv = 0;
      this.scrollVel = 0;
      this.release();
    } else if (this.visible) {
      this.startGl();
    }
  };

  private onResolution = () => {
    if (this.dead) return;
    this.watchResolution();
    this.measure();
    this.sizeCanvas();
    if (this.gl && this.shown) this.draw();
  };

  private onResize = () => {
    if (this.dead) return;
    const prevW = this.W;
    const prevH = this.H;
    this.measure();
    const same =
      Math.abs(this.W - prevW) < 0.01 && Math.abs(this.H - prevH) < 0.01;
    if (!same || !this.n) this.build();
    this.sizeCanvas();
    if (!this.introDone) this.observe();
    if (this.visible && !this.gl) this.startGl();
    if (this.gl && this.shown) this.draw();
  };

  private onIntersect = (entries: IntersectionObserverEntry[]) => {
    if (this.dead) return;
    const entry = entries[entries.length - 1];
    if (!entry) return;
    const wasVisible = this.visible;
    this.visible = entry.isIntersecting;

    if (this.visible && !wasVisible) {
      this.prevTop = null;
      this.scrollVel = 0;
      this.L = 0;
      this.Lv = 0;
      this.startGl();
    } else if (!this.visible && wasVisible) {
      if (this.raf) {
        cancelAnimationFrame(this.raf);
        this.raf = 0;
      }
    }

    if (
      this.visible &&
      !this.introDone &&
      this.opts.intro &&
      entry.intersectionRatio >= this.threshold - 0.001
    ) {
      this.introDone = true;
      this.introAt = this.t + 0.5;
    } else if (!this.introDone && !this.opts.intro) {
      this.introDone = true;
    }

    this.syncScroll();
    this.wake();
  };

  private onScroll = () => {
    this.wake();
  };

  private onLost = (e: Event) => {
    e.preventDefault();
    if (this.raf) {
      cancelAnimationFrame(this.raf);
      this.raf = 0;
    }
    this.pg = null;
    this.shown = false;
    if (this.still) this.still.style.opacity = "";
    if (this.canvas) this.canvas.style.opacity = "0";
    this.syncScroll(false);
  };

  private onRestored = () => {
    if (this.dead || !this.gl) return;
    const pg = createPrograms(this.gl);
    if (!pg) {
      this.release();
      return;
    }
    this.pg = pg;
    this.build();
    this.t0 = -1;
    this.syncScroll();
    this.wake();
  };

  private onMove = (e: PointerEvent) => {
    if (this.dead) return;
    if (e.pointerType === "touch") {
      if (
        this.touch &&
        Math.hypot(e.clientX - this.touch.cx, e.clientY - this.touch.cy) > 10
      ) {
        this.touch = null;
      }
      return;
    }
    const pt = this.localCoords(e);
    if (!this.ptr.in) {
      this.ptr.sx = pt.x;
      this.ptr.sy = pt.y;
    }
    this.ptr.x = pt.x;
    this.ptr.y = pt.y;
    this.ptr.in = true;
    this.wake();
  };

  private onDown = (e: PointerEvent) => {
    if (this.dead || e.button !== 0) return;
    const target = e.target as HTMLElement | null;
    if (target && typeof target.closest === "function" && target.closest(INTERACTIVE_SELECTOR)) {
      return;
    }
    const pt = this.localCoords(e);
    if (e.pointerType === "touch") {
      this.touch = {
        cx: e.clientX,
        cy: e.clientY,
        x: pt.x,
        y: pt.y,
        t: performance.now(),
      };
    } else {
      this.hit(pt.x, pt.y, CLICK_IMPULSE, false);
      this.wake();
    }
  };

  private onUp = (e: PointerEvent) => {
    if (this.dead || e.pointerType !== "touch") return;
    const t = this.touch;
    this.touch = null;
    if (
      t &&
      performance.now() - t.t < 600 &&
      Math.hypot(e.clientX - t.cx, e.clientY - t.cy) <= 10
    ) {
      this.hit(t.x, t.y, TAP_IMPULSE, true);
      this.wake();
    }
  };

  private onLeave = (e: PointerEvent) => {
    if (e.pointerType !== "touch") {
      this.ptr.in = false;
      this.wake();
    }
  };

  private onCancel = () => {
    this.touch = null;
  };

  private frame = (now: number) => {
    this.raf = 0;
    if (this.dead || !this.gl || !this.pg || !this.visible || this.reduced) {
      return;
    }
    const dt = this.last === 0 ? 1 / 60 : Math.min(0.1, (now - this.last) / 1000);
    this.last = now;
    this.advance(dt, now);
    this.draw();
    if (this.isAwake()) {
      this.raf = requestAnimationFrame(this.frame);
    }
  };
}

export function DrumskinGrid({
  children,
  className,
  theme = "auto",
  calm = true,
  strength = 75,
  speed = 40,
  opening = 70,
  intro = true,
  breathing = true,
  scroll = true,
  gridSize = 20,
  palette,
}: DrumskinGridProps) {
  const rootRef = useRef<HTMLDivElement>(null);
  const hostRef = useRef<HTMLDivElement>(null);
  const stillRef = useRef<HTMLDivElement>(null);
  const engineRef = useRef<DrumskinEngine | null>(null);

  const normalizedStrength = clamp(strength, 0, 100) / 100;
  const normalizedSpeed = clamp(speed, 0, 100) / 100;
  const normalizedOpening = clamp(opening, 0, 160);
  const normalizedGridSize = clamp(gridSize, 12, 80);

  useEffect(() => {
    const root = rootRef.current;
    const host = hostRef.current;
    if (!root || !host) return;

    const getPalette = () =>
      palette ?? DEFAULT_PALETTES[resolveTheme(theme, root.ownerDocument)];

    const engine = new DrumskinEngine(root, host, stillRef.current, {
      calm,
      strength: normalizedStrength,
      speed: normalizedSpeed,
      opening: normalizedOpening,
      intro,
      breathing,
      scroll,
      gridSize: normalizedGridSize,
      palette: getPalette(),
    });
    engineRef.current = engine;
    engine.start();

    let mo: MutationObserver | null = null;
    if (theme === "auto" && !palette) {
      mo = new MutationObserver(() => {
        engine.updateOptions({
          calm,
          strength: normalizedStrength,
          speed: normalizedSpeed,
          opening: normalizedOpening,
          intro,
          breathing,
          scroll,
          gridSize: normalizedGridSize,
          palette: getPalette(),
        });
      });
      mo.observe(root.ownerDocument.documentElement, {
        attributes: true,
        attributeFilter: ["class"],
      });
    }

    return () => {
      mo?.disconnect();
      engine.destroy();
      engineRef.current = null;
    };
    // Re-create only on mount/unmount or theme mode change; option changes update live below
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [theme]);

  useEffect(() => {
    const root = rootRef.current;
    const engine = engineRef.current;
    if (!root || !engine) return;
    engine.updateOptions({
      calm,
      strength: normalizedStrength,
      speed: normalizedSpeed,
      opening: normalizedOpening,
      intro,
      breathing,
      scroll,
      gridSize: normalizedGridSize,
      palette: palette ?? DEFAULT_PALETTES[resolveTheme(theme, root.ownerDocument)],
    });
  }, [
    calm,
    normalizedStrength,
    normalizedSpeed,
    normalizedOpening,
    intro,
    breathing,
    scroll,
    normalizedGridSize,
    palette,
    theme,
  ]);

  return (
    <div
      ref={rootRef}
      data-drumskin-root=""
      style={{ "--ds-base-s": `${normalizedGridSize}px` } as React.CSSProperties}
      className={cn("ds-root", className)}
    >
      {/* Static CSS dot+line grid fallback (instant first paint & prefers-reduced-motion) */}
      <div ref={stillRef} className="ds-still" aria-hidden="true">
        <div className="ds-edge">
          <div className={calm ? "ds-calm is-on" : "ds-calm"}>
            <div className="ds-lines" />
            <div className="ds-dots" />
          </div>
        </div>
      </div>

      {/* Interactive WebGL membrane layer */}
      <div ref={hostRef} className="ds-gl" aria-hidden="true" />

      {children}
    </div>
  );
}

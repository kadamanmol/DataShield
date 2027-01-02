/**
 * The orb and the strings of the Glass console: decoration drawn on a canvas behind real
 * elements. Nothing here carries information that the page doesn't also say in text.
 *
 * The engine measures the elements marked data-node inside the stage, so strings stay attached
 * when the page is resized. It stops when the tab or the stage is out of sight, and draws one
 * still picture when the person prefers reduced motion.
 */

type Rgb = [number, number, number];

export interface Box {
  x: number;
  y: number;
  w: number;
  h: number;
}

interface End {
  x: number;
  y: number;
  dx: number;
  dy: number;
}

export interface LinkOptions {
  amp?: number; // how far the string sways, in px
  alpha?: number;
  width?: number;
  dot?: number; // size of the light at the far end
  seed?: number;
  fade?: boolean; // starts invisible, inside the orb
  grow?: boolean; // drawn outwards when the selection changes
}

export interface Link extends Required<LinkOptions> {
  a: End;
  b: End;
  base: Float32Array;
  gradient?: CanvasGradient;
}

// ---------------------------------------------------------------- noise

function makeNoise(random: () => number) {
  const P = new Uint8Array(512);
  for (let i = 0; i < 256; i++) P[i] = i;
  for (let i = 255; i > 0; i--) {
    const j = Math.floor(random() * (i + 1));
    [P[i], P[j]] = [P[j], P[i]];
  }
  P.copyWithin(256, 0, 256);
  const gradient = (hash: number, x: number, y: number, z: number) => {
    const h = hash & 15;
    const u = h < 8 ? x : y;
    const v = h < 4 ? y : h === 12 || h === 14 ? x : z;
    return (h & 1 ? -u : u) + (h & 2 ? -v : v);
  };
  const ease = (t: number) => t * t * t * (t * (t * 6 - 15) + 10);
  const lerp = (t: number, a: number, b: number) => a + t * (b - a);
  return (x: number, y: number, z: number): number => {
    const fx = Math.floor(x);
    const fy = Math.floor(y);
    const fz = Math.floor(z);
    const X = fx & 255;
    const Y = fy & 255;
    const Z = fz & 255;
    x -= fx;
    y -= fy;
    z -= fz;
    const u = ease(x);
    const v = ease(y);
    const A = P[X] + Y;
    const AA = P[A] + Z;
    const AB = P[A + 1] + Z;
    const B = P[X + 1] + Y;
    const BA = P[B] + Z;
    const BB = P[B + 1] + Z;
    return lerp(
      ease(z),
      lerp(
        v,
        lerp(u, gradient(P[AA], x, y, z), gradient(P[BA], x - 1, y, z)),
        lerp(u, gradient(P[AB], x, y - 1, z), gradient(P[BB], x - 1, y - 1, z)),
      ),
      lerp(
        v,
        lerp(u, gradient(P[AA + 1], x, y, z - 1), gradient(P[BA + 1], x - 1, y, z - 1)),
        lerp(u, gradient(P[AB + 1], x, y - 1, z - 1), gradient(P[BB + 1], x - 1, y - 1, z - 1)),
      ),
    );
  };
}

/** The same orb every time: a small seeded generator instead of Math.random. */
function seeded(seed: number) {
  return () => {
    seed = (seed + 0x6d2b79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

// ---------------------------------------------------------------- colours and sprites

const rgb = (hex: string): Rgb => [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16)) as Rgb;
const mix = (a: Rgb, b: Rgb, t: number): Rgb => a.map((v, i) => Math.round(v + (b[i] - v) * t)) as Rgb;
const css = (c: Rgb, alpha: number) => `rgba(${c[0]},${c[1]},${c[2]},${alpha})`;
const WHITE: Rgb = [255, 255, 255];

function ramp(stops: string[], t: number): Rgb {
  const s = t * (stops.length - 1);
  const i = Math.min(stops.length - 2, Math.floor(s));
  return mix(rgb(stops[i]), rgb(stops[i + 1]), s - i);
}

function sprite(size: number, stops: [number, string][]): HTMLCanvasElement {
  const canvas = document.createElement("canvas");
  canvas.width = canvas.height = size;
  const c = canvas.getContext("2d");
  if (c) {
    const half = size / 2;
    const g = c.createRadialGradient(half, half, 0, half, half, half);
    for (const [at, colour] of stops) g.addColorStop(at, colour);
    c.fillStyle = g;
    c.fillRect(0, 0, size, size);
  }
  return canvas;
}

const dotSprite = (c: Rgb) =>
  sprite(24, [[0, css(mix(c, WHITE, 0.35), 1)], [0.3, css(c, 0.9)], [0.55, css(c, 0.28)], [1, css(c, 0)]]);
const glowSprite = (c: Rgb, a: number) =>
  sprite(128, [[0, css(c, a)], [0.25, css(c, a * 0.62)], [0.55, css(c, a * 0.2)], [1, css(c, 0)]]);
const sparkSprite = (c: Rgb) =>
  sprite(64, [
    [0, css(WHITE, 1)],
    [0.16, css(mix(c, WHITE, 0.5), 1)],
    [0.27, css(c, 0.75)],
    [0.45, css(c, 0.2)],
    [1, css(c, 0)],
  ]);

// ---------------------------------------------------------------- the orb: wavy shells of particles

interface ShellSpec {
  n: number; // particles
  r: number;
  amp: number;
  freq: number;
  speed: number;
  spin: number;
  tilt: number;
  size: number;
  alpha: number;
  thread: number;
  base: number;
  skin: number;
  skins: [string, string];
  a: string[];
  b: string[];
  rim: [string, string, number, number][];
}

const GLOWS: [string, number, number][] = [
  ["#8A2FA8", 0.5, 2],
  ["#FF5FC8", 0.45, 1.15],
];

const SHELLS: ShellSpec[] = [
  {
    n: 1200, r: 1, amp: 0.5, freq: 1.1, speed: 0.14, spin: 0.08, tilt: 0.3, size: 1.8, alpha: 0.75, thread: 0.14,
    base: 0.32, skin: 0.05, skins: ["#6A2B8F", "#A05BC8"],
    a: ["#7A3BC8", "#9A5BE0", "#C79BFF", "#F0DCFF"],
    b: ["#C83BB0", "#E05BC8", "#FF9BE0", "#FFDFF5"],
    rim: [["#A05BFF", "#FF5BC8", 14, 0.13], ["#D9B8FF", "#FFB0E8", 0.9, 0.4]],
  },
  {
    n: 1300, r: 0.86, amp: 0.5, freq: 1.25, speed: 0.17, spin: -0.11, tilt: -0.5, size: 1.75, alpha: 0.7, thread: 0.14,
    base: 0.3, skin: 0.07, skins: ["#9A2BA8", "#C05BD8"],
    a: ["#9A2BE0", "#B04BFF", "#C79BFF", "#F5E4FF"],
    b: ["#E02BB8", "#FF4BC8", "#FF8BDC", "#FFE6F8"],
    rim: [["#D04BE8", "#8A5BFF", 14, 0.15], ["#FFCFF5", "#CDB0FF", 1, 0.5]],
  },
  {
    n: 2200, r: 0.7, amp: 0.38, freq: 1.2, speed: 0.19, spin: 0.13, tilt: 0.1, size: 1.55, alpha: 0.95, thread: 0.08,
    base: 0.5, skin: 0.28, skins: ["#F03BB0", "#E04BC0"],
    a: ["#FF4BB8", "#FF63C8", "#FFA0DE", "#FFFFFF"],
    b: ["#F04BD8", "#FF6BE0", "#E0A0FF", "#FFF4FD"],
    rim: [["#FF5FC8", "#C04BE8", 34, 0.18], ["#FFA6E4", "#FF7BD4", 13, 0.45], ["#FFFFFF", "#FFC4EE", 1.5, 0.85]],
  },
];

const SHADES = 14;
const TINTS = 5;
const TAU = Math.PI * 2;
const OUTLINE = 90;
const SLICES = [-0.55, -0.28, 0, 0.28, 0.55];

interface Shell extends ShellSpec {
  points: Float32Array; // x, y, z, phase, size
  rings: number[];
  sprites: HTMLCanvasElement[];
  offset: number;
}

class Orb {
  private readonly noise: (x: number, y: number, z: number) => number;
  private readonly glows = GLOWS.map(([colour, a, k]) => ({ image: glowSprite(rgb(colour), a), k }));
  private readonly shells: Shell[];

  constructor() {
    const random = seeded(20270102);
    this.noise = makeNoise(random);
    this.shells = SHELLS.map((spec, index) => {
      const m = Math.max(6, Math.round(Math.sqrt((spec.n * Math.PI) / 4)));
      const points: number[] = [];
      const rings: number[] = [];
      for (let k = 0; k < m; k++) {
        const theta = ((k + 0.5) * Math.PI) / m;
        const count = Math.max(3, Math.round(2 * m * Math.sin(theta)));
        rings.push(count);
        for (let j = 0; j < count; j++) {
          const phi = (j / count) * TAU + k * 0.05;
          const big = random() > 0.97 ? 0.8 : 0;
          points.push(
            Math.sin(theta) * Math.cos(phi),
            Math.cos(theta),
            Math.sin(theta) * Math.sin(phi),
            random() * TAU,
            0.74 + random() * 0.36 + big,
          );
        }
      }
      const sprites: HTMLCanvasElement[] = [];
      for (let v = 0; v < TINTS; v++) {
        for (let k = 0; k < SHADES; k++) {
          const t = k / (SHADES - 1);
          sprites.push(dotSprite(mix(ramp(spec.a, t), ramp(spec.b, t), v / (TINTS - 1))));
        }
      }
      return { ...spec, points: new Float32Array(points), rings, sprites, offset: index * 17.3 + 3.1 };
    });
  }

  private radius(s: Shell, x: number, y: number, z: number, t: number): number {
    const o = s.offset;
    return (
      s.r *
      (1 +
        s.amp * this.noise(x * s.freq + o, y * s.freq + t * s.speed, z * s.freq - t * s.speed * 0.6) +
        0.022 * Math.sin(y * 7 + x * 4 - t * 1.5 + o))
    );
  }

  draw(c: CanvasRenderingContext2D, cx: number, cy: number, R: number, t: number): void {
    c.globalCompositeOperation = "lighter";
    c.globalAlpha = 1;
    const breathe = 1 + 0.03 * Math.sin(t * 0.7);
    for (const g of this.glows) {
      const q = R * g.k * breathe;
      c.drawImage(g.image, cx - q, cy - q, q * 2, q * 2);
    }
    for (const s of this.shells) this.drawShell(c, s, cx, cy, R, t);
    c.globalAlpha = 1;
  }

  private drawShell(c: CanvasRenderingContext2D, s: Shell, cx: number, cy: number, R: number, t: number): void {
    const spin = t * s.spin + s.offset;
    const tilt = s.tilt + 0.25 * Math.sin(t * 0.17 + s.offset);
    const ca = Math.cos(spin);
    const sa = Math.sin(spin);
    const cb = Math.cos(tilt);
    const sb = Math.sin(tilt);

    // A translucent skin and a bright rim, sampled from the same noise as the particles.
    const outline = new Float32Array(OUTLINE);
    for (let i = 0; i < OUTLINE; i++) {
      const angle = (i / OUTLINE) * TAU;
      const co = Math.cos(angle);
      const si = Math.sin(angle);
      let top = 0;
      for (const vz of SLICES) {
        const h = Math.sqrt(1 - vz * vz);
        const vx = co * h;
        const vy = si * h;
        const y1 = vy * cb + vz * sb;
        const z1 = -vy * sb + vz * cb;
        top = Math.max(top, this.radius(s, vx * ca - z1 * sa, y1, vx * sa + z1 * ca, t) * h);
      }
      outline[i] = top;
    }
    for (let n = 0; n < 3; n++) {
      let previous = outline[OUTLINE - 1];
      const first = outline[0];
      for (let i = 0; i < OUTLINE; i++) {
        const here = outline[i];
        outline[i] = (previous + 2 * here + (i < OUTLINE - 1 ? outline[i + 1] : first)) / 4;
        previous = here;
      }
    }
    c.beginPath();
    for (let i = 0; i < OUTLINE; i++) {
      const angle = (i / OUTLINE) * TAU;
      c.lineTo(cx + Math.cos(angle) * outline[i] * R, cy + Math.sin(angle) * outline[i] * R);
    }
    c.closePath();
    const [inner, outer] = s.skins.map(rgb);
    const skin = c.createRadialGradient(cx, cy, 0, cx, cy, R * s.r * 1.25);
    skin.addColorStop(0, css(inner, s.skin));
    skin.addColorStop(0.6, css(inner, s.skin * 0.8));
    skin.addColorStop(1, css(outer, s.skin * 1.25));
    c.globalAlpha = 1;
    c.fillStyle = skin;
    c.fill();
    c.lineJoin = "round";
    const turn = s.offset + t * 0.11;
    const rx = Math.cos(turn) * R * s.r;
    const ry = Math.sin(turn) * R * s.r;
    for (const [light, dark, width, alpha] of s.rim) {
      const g = c.createLinearGradient(cx - rx, cy - ry, cx + rx, cy + ry);
      const hi = rgb(light);
      g.addColorStop(0, css(hi, 1));
      g.addColorStop(0.3, css(hi, 0.85));
      g.addColorStop(0.55, css(rgb(dark), 0.35));
      g.addColorStop(0.8, css(hi, 0.8));
      g.addColorStop(1, css(hi, 1));
      c.strokeStyle = g;
      const passes = width > 4 ? 6 : 1;
      for (let i = passes; i > 0; i--) {
        c.lineWidth = (width * (i / passes) * R) / 120;
        c.globalAlpha = alpha / (passes > 1 ? 3 : 1);
        c.stroke();
      }
    }

    const p = s.points;
    const size = s.size * (0.55 + R / 260);
    c.strokeStyle = css(outer, 1);
    c.lineWidth = 0.6;
    let j = 0;
    for (const count of s.rings) {
      const ring = new Float32Array(count * 2);
      for (let i = 0; i < count; i++, j += 5) {
        const x = p[j];
        const y = p[j + 1];
        const z = p[j + 2];
        const phase = p[j + 3];
        const r = (this.radius(s, x, y, z, t) + 0.011 * Math.sin(t * 2.3 + phase)) * R;
        const x1 = x * ca + z * sa;
        const z1 = -x * sa + z * ca;
        const vy = y * cb - z1 * sb;
        const vz = y * sb + z1 * cb;
        const edge = 1 - Math.abs(vz);
        const shade = (edge * (SHADES - 1)) | 0;
        const tint = ((x1 * 0.75 - vy * 0.55 + 0.35 * Math.sin(t * 0.4 + s.offset) + 1) * 0.5 * (TINTS - 1) + 0.5) | 0;
        const q = size * p[j + 4] * (0.86 + 0.2 * vz);
        const near = 1 + vz * 0.07;
        c.globalAlpha = Math.min(
          1,
          s.alpha *
            (vz > 0 ? 1 : 0.5) *
            (s.base + (1 - s.base) * edge * edge) *
            (0.85 + 0.15 * Math.sin(t * 1.6 + phase * 2)),
        );
        const X = cx + x1 * r * near + Math.sin(t * 1.9 + phase * 3) * 0.5;
        const Y = cy + vy * r * near + Math.cos(t * 1.7 + phase) * 0.5;
        ring[i * 2] = X;
        ring[i * 2 + 1] = Y;
        c.drawImage(s.sprites[Math.min(TINTS - 1, Math.max(0, tint)) * SHADES + shade], X - q, Y - q, q * 2, q * 2);
      }
      c.globalAlpha = s.thread;
      c.beginPath();
      for (let i = 0; i < count; i++) c.lineTo(ring[i * 2], ring[i * 2 + 1]);
      c.closePath();
      c.stroke();
    }
  }
}

// ---------------------------------------------------------------- strings

const SEGMENTS = 34;
const STRING: Rgb[] = ["#B65CFF", "#D07BE0", "#FFD3F2"].map(rgb);

/** The middle of a box's left or right edge, facing outwards. */
export function side(box: Box, which: "l" | "r", gap = 0): End {
  const y = box.y + box.h / 2;
  return which === "l" ? { x: box.x - gap, y, dx: -1, dy: 0 } : { x: box.x + box.w + gap, y, dx: 1, dy: 0 };
}

/** A point inside the orb, towards the target. */
export function fromOrb(orb: Box, to: End, radius: number): End {
  const cx = orb.x + orb.w / 2;
  const cy = orb.y + orb.h / 2;
  const a = Math.atan2(to.y - cy, to.x - cx);
  return { x: cx + Math.cos(a) * radius * 0.5, y: cy + Math.sin(a) * radius * 0.5, dx: 1, dy: 0 };
}

/** One string between two points: a curve, sampled once, with the direction it sways in. */
export function link(a: End, b: End, options: LinkOptions = {}): Link {
  const length = Math.hypot(b.x - a.x, b.y - a.y) || 1;
  const reach = (e: End) => Math.abs((b.x - a.x) * e.dx + (b.y - a.y) * e.dy) * 0.5 + length * 0.08;
  const x1 = a.x + a.dx * reach(a);
  const y1 = a.y + a.dy * reach(a);
  const x2 = b.x + b.dx * reach(b);
  const y2 = b.y + b.dy * reach(b);
  const base = new Float32Array((SEGMENTS + 1) * 5);
  for (let i = 0; i <= SEGMENTS; i++) {
    const u = i / SEGMENTS;
    const v = 1 - u;
    const tx = 3 * v * v * (x1 - a.x) + 6 * v * u * (x2 - x1) + 3 * u * u * (b.x - x2);
    const ty = 3 * v * v * (y1 - a.y) + 6 * v * u * (y2 - y1) + 3 * u * u * (b.y - y2);
    const l = Math.hypot(tx, ty) || 1;
    base.set(
      [
        v * v * v * a.x + 3 * v * v * u * x1 + 3 * v * u * u * x2 + u * u * u * b.x,
        v * v * v * a.y + 3 * v * v * u * y1 + 3 * v * u * u * y2 + u * u * u * b.y,
        -ty / l,
        tx / l,
        i === 0 || i === SEGMENTS ? 0 : Math.sin(Math.PI * u), // pinned at both ends
      ],
      i * 5,
    );
  }
  return { amp: 4, alpha: 0.7, width: 1.1, dot: 7, seed: 0, fade: false, grow: false, ...options, a, b, base };
}

function pointAt(L: Link, u: number, t: number): [number, number] {
  const s = u * SEGMENTS;
  const i = Math.min(SEGMENTS - 1, Math.floor(s));
  const at = (k: number) => L.base[i * 5 + k] + (L.base[i * 5 + 5 + k] - L.base[i * 5 + k]) * (s - i);
  const sway = L.amp * Math.sin(u * 4 - t * 0.85 + L.seed * 2) * at(4);
  return [at(0) + at(2) * sway, at(1) + at(3) * sway];
}

// ---------------------------------------------------------------- the draw loop

const ORB_SCALE = 0.385; // of the orb element; the glow needs the rest
const STILL_TIME = 9;

export interface EngineOptions {
  stage: HTMLElement;
  canvas: HTMLCanvasElement;
  /** The strings for the measured elements. */
  connect: (nodes: Record<string, Box>, radius: number) => Link[];
}

export class OrbEngine {
  private readonly orb = new Orb();
  private readonly spark = sparkSprite(STRING[2]);
  private readonly context: CanvasRenderingContext2D | null;
  private nodes: Record<string, Box> = {};
  private links: Link[] = [];
  private signature = "";
  private version = "";
  private radius = 0;
  private width = 0;
  private height = 0;
  private scale = 1;
  private time = STILL_TIME;
  private last = 0;
  private frames = 0;
  private growth = 1;
  private frame = 0;
  private stopped = false;
  private inView = true;
  private still = false;
  private motion: MediaQueryList | null = null;
  private resize: ResizeObserver | null = null;
  private view: IntersectionObserver | null = null;

  constructor(private readonly options: EngineOptions) {
    this.context = options.canvas.getContext("2d");
  }

  start(): void {
    if (!this.context) return; // no canvas support: the page works without the picture
    this.motion = window.matchMedia?.("(prefers-reduced-motion: reduce)") ?? null;
    this.still = this.motion?.matches ?? false;
    this.motion?.addEventListener("change", this.onMotion);
    document.addEventListener("visibilitychange", this.onVisibility);
    if (typeof ResizeObserver !== "undefined") {
      this.resize = new ResizeObserver(() => this.wake());
      this.resize.observe(this.options.stage);
    }
    if (typeof IntersectionObserver !== "undefined") {
      this.view = new IntersectionObserver((entries) => {
        this.inView = entries[entries.length - 1].isIntersecting;
        this.onVisibility();
      });
      this.view.observe(this.options.stage);
    }
    this.wake();
  }

  stop(): void {
    this.stopped = true;
    cancelAnimationFrame(this.frame);
    this.motion?.removeEventListener("change", this.onMotion);
    document.removeEventListener("visibilitychange", this.onVisibility);
    this.resize?.disconnect();
    this.view?.disconnect();
  }

  /** The page changed. A new version re-draws the strings that grow. */
  update(version: string): void {
    if (version !== this.version) {
      this.version = version;
      if (!this.still) this.growth = 0;
    }
    this.signature = "";
    this.wake();
  }

  private readonly onMotion = () => {
    this.still = this.motion?.matches ?? false;
    this.growth = 1;
    this.wake();
  };

  private readonly onVisibility = () => {
    if (document.hidden || !this.inView) {
      cancelAnimationFrame(this.frame);
      this.frame = 0;
    } else {
      this.wake();
    }
  };

  private wake(): void {
    this.frames = 0;
    if (this.frame || this.stopped || !this.context || document.hidden || !this.inView) return;
    this.last = 0;
    this.frame = requestAnimationFrame(this.loop);
  }

  private readonly loop = (now: number) => {
    this.frame = 0;
    if (this.stopped) return;
    if (this.still) {
      this.growth = 1;
      this.measure();
      this.paint(STILL_TIME);
      return;
    }
    const dt = this.last ? Math.min(0.05, (now - this.last) / 1000) : 0;
    this.last = now;
    this.time += dt;
    // While a block changes size its strings follow every frame; at rest, a few times a second.
    if (this.growth < 1 || this.frames % 6 === 0) this.measure();
    this.growth = Math.min(1, this.growth + dt * 1.5);
    this.frames++;
    this.paint(this.time);
    this.frame = requestAnimationFrame(this.loop);
  };

  private measure(): void {
    const { stage, canvas, connect } = this.options;
    const w = stage.offsetWidth;
    const h = stage.offsetHeight;
    if (!w || !h || !this.context) return;
    const frame = stage.getBoundingClientRect();
    const scale = Math.min(2, window.devicePixelRatio || 1);
    const nodes: Record<string, Box> = {};
    let signature = `${w}x${h}@${scale}${this.version}`;
    for (const el of stage.querySelectorAll<HTMLElement>("[data-node]")) {
      const r = el.getBoundingClientRect();
      if (!r.width) continue;
      const box = { x: r.left - frame.left, y: r.top - frame.top, w: r.width, h: r.height };
      const id = el.dataset.node ?? "";
      nodes[id] = box;
      signature += `|${id}${[box.x, box.y, box.w, box.h].map((v) => Math.round(v * 2)).join(",")}`;
    }
    if (signature === this.signature) return;
    this.signature = signature;
    this.nodes = nodes;
    this.width = w;
    this.height = h;
    this.scale = scale;
    const W = Math.round(w * scale);
    const H = Math.round(h * scale);
    if (canvas.width !== W || canvas.height !== H) {
      canvas.width = W;
      canvas.height = H;
    }
    const orb = nodes.orb;
    this.links = [];
    if (!orb) return;
    this.radius = Math.min(orb.w, orb.h) * ORB_SCALE;
    this.links = connect(nodes, this.radius);
    for (const L of this.links) {
      const g = this.context.createLinearGradient(L.a.x, L.a.y, L.b.x, L.b.y);
      g.addColorStop(0, css(STRING[0], L.fade ? 0 : 0.9));
      if (L.fade) g.addColorStop(0.22, css(STRING[0], 0.95));
      g.addColorStop(0.55, css(STRING[1], 0.9));
      g.addColorStop(1, css(STRING[2], 1));
      L.gradient = g;
    }
  }

  private light(x: number, y: number, size: number, alpha: number): void {
    const c = this.context;
    if (!c) return;
    c.globalAlpha = Math.min(1, alpha);
    c.drawImage(this.spark, x - size, y - size, size * 2, size * 2);
  }

  private paint(t: number): void {
    const c = this.context;
    const orb = this.nodes.orb;
    if (!c) return;
    c.setTransform(this.scale, 0, 0, this.scale, 0, 0);
    c.globalCompositeOperation = "source-over";
    c.clearRect(0, 0, this.width, this.height);
    if (!orb) return;
    const grown = 1 - Math.pow(1 - this.growth, 3);
    const ends = this.links.map((L) => (L.grow ? grown : 1));
    c.globalCompositeOperation = "lighter";
    c.lineCap = c.lineJoin = "round";
    this.links.forEach((L, k) => {
      if (ends[k] < 0.02 || !L.gradient) return;
      c.strokeStyle = L.gradient;
      c.globalAlpha = L.alpha;
      c.lineWidth = L.width * 1.25;
      c.beginPath();
      const steps = Math.max(1, Math.ceil(SEGMENTS * ends[k]));
      for (let i = 0; i <= steps; i++) c.lineTo(...pointAt(L, Math.min(ends[k], i / SEGMENTS), t));
      c.stroke();
    });
    this.orb.draw(c, orb.x + orb.w / 2, orb.y + orb.h / 2, this.radius, t);
    c.globalCompositeOperation = "lighter";
    this.links.forEach((L, k) => {
      if (ends[k] < 0.02) return;
      this.light(...pointAt(L, ends[k], t), L.dot, L.alpha + 0.25);
      if (this.still) return;
      const u = (t * 0.16 + L.seed * 0.21) % 1; // a pulse that travels along the string
      if (u <= ends[k]) this.light(...pointAt(L, u, t), L.dot * 0.62, Math.sin(Math.PI * u) * (L.alpha + 0.2));
    });
    c.globalAlpha = 1;
    c.globalCompositeOperation = "source-over";
  }
}

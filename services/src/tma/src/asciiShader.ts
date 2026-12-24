/**
 * Aegis TON-PQ — Optical Liquid Glass WebGL1 ASCII background shader.
 *
 * Locked visual preset (no in-app lab / sliders / FPS counter):
 *   - pattern = 0 (FLOW)
 *   - palette = 1 (PRISM)
 *   - cellPreset = 1 (MED, [12.0, 16.0])
 *   - intensity = 0.82 (82%)
 *
 * Also generates the Chromium convex-lens refraction displacement map and
 * applies it to `#refractMapImg` (SVG `<feDisplacementMap scale="14">`).
 *
 * Strict CSP / zero inline styles: all drawing goes through WebGL1 uniforms or
 * Canvas2D, and class/attribute changes only. Node-safe at import time.
 */

export const ASCII_PATTERN_FLOW = 0;
export const ASCII_PATTERN_TOPO = 1;
export const ASCII_PATTERN_GRID = 2;

export const ASCII_PALETTE_ICE = 0;
export const ASCII_PALETTE_PRISM = 1;
export const ASCII_PALETTE_MONO = 2;

export const ASCII_CELL_FINE = 0;
export const ASCII_CELL_MED = 1;
export const ASCII_CELL_BOLD = 2;

export const ASCII_BG_INTENSITY = 0.82;

export const ASCII_CELL_PRESETS: readonly (readonly [number, number])[] = Object.freeze([
  Object.freeze([9.0, 13.0] as const),
  Object.freeze([12.0, 16.0] as const),
  Object.freeze([16.0, 22.0] as const),
]);

export interface AsciiShaderLockedConfig {
  readonly pattern: number;
  readonly palette: number;
  readonly cellPreset: number;
  readonly cellSize: readonly [number, number];
  readonly intensity: number;
}

export const ASCII_SHADER_LOCKED_CONFIG: AsciiShaderLockedConfig = Object.freeze({
  pattern: ASCII_PATTERN_FLOW,
  palette: ASCII_PALETTE_PRISM,
  cellPreset: ASCII_CELL_MED,
  cellSize: Object.freeze([12.0, 16.0] as const),
  intensity: ASCII_BG_INTENSITY,
});

/**
 * Standalone App locked preset (1-BIT Monochrome Grid):
 *   - pattern = 2 (GRID)
 *   - palette = 2 (MONO / 1-BIT)
 *   - cellPreset = 1 (MED, [12.0, 16.0])
 *   - intensity = 0.82 (82%)
 */
export const ASCII_APP_LOCKED_CONFIG: AsciiShaderLockedConfig = Object.freeze({
  pattern: ASCII_PATTERN_GRID,
  palette: ASCII_PALETTE_MONO,
  cellPreset: ASCII_CELL_MED,
  cellSize: Object.freeze([12.0, 16.0] as const),
  intensity: ASCII_BG_INTENSITY,
});

/** Convenience aliases for the locked preset. */
export const LOCKED_ASCII_CONFIG = ASCII_SHADER_LOCKED_CONFIG;
export const ASCII_PATTERN = ASCII_PATTERN_FLOW;
export const ASCII_PALETTE = ASCII_PALETTE_PRISM;
export const ASCII_CELL_PRESET = ASCII_CELL_MED;
export const ASCII_INTENSITY = ASCII_BG_INTENSITY;

export type AsciiShaderPreset = 'landing' | 'app';

export interface AsciiShaderOptions {
  canvasId?: string;
  mapImgId?: string;
  dispMapId?: string;
  /** `landing` (default) = FLOW/PRISM; `app` = GRID/MONO with no nav refraction. */
  preset?: AsciiShaderPreset;
}

export interface AsciiShaderHandle {
  destroy(): void;
}

const NOOP_HANDLE: AsciiShaderHandle = Object.freeze({ destroy: () => undefined });

function prefersReducedMotion(): boolean {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return false;
  try {
    return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  } catch {
    return false;
  }
}

/**
 * Builds a smooth convex rounded-pill normal/displacement map on an offscreen
 * canvas and wires it into the SVG refraction filter. Chromium-only; every
 * other engine falls back to the CSS backdrop-filter fallback class.
 */
export function installNavLensRefraction(
  mapImgId = 'refractMapImg',
  dispMapId = 'refractDispMap'
): boolean {
  if (typeof window === 'undefined' || typeof document === 'undefined' || typeof navigator === 'undefined') {
    return false;
  }
  try {
    const win = window as Window & { chrome?: unknown };
    const isChromium =
      typeof win.chrome !== 'undefined' && !/Firefox|EdgA/i.test(navigator.userAgent || '');
    const supportsUrlBackdrop =
      typeof CSS !== 'undefined' &&
      typeof CSS.supports === 'function' &&
      CSS.supports('backdrop-filter', 'url(#liquid-glass-refract)');
    if (!isChromium || !supportsUrlBackdrop) return false;

    const canvas = document.createElement('canvas');
    const w = 256;
    const h = 64;
    canvas.width = w;
    canvas.height = h;
    const ctx = canvas.getContext('2d');
    if (!ctx) return false;
    const img = ctx.createImageData(w, h);
    const d = img.data;
    let idx = 0;

    // Smooth convex rounded-pill normal map (R=dx, G=dy, 128=neutral).
    for (let y = 0; y < h; y++) {
      const ny = (y / (h - 1)) * 2 - 1;
      const ey = Math.pow(Math.abs(ny), 2.4) * Math.sign(ny);
      for (let x = 0; x < w; x++) {
        const nx = (x / (w - 1)) * 2 - 1;
        const edgeX = Math.max(0, Math.abs(nx) - 0.78) / 0.22;
        const ex = Math.pow(edgeX, 2.0) * Math.sign(nx);
        d[idx++] = Math.max(0, Math.min(255, Math.round(128 + ex * 96)));
        d[idx++] = Math.max(0, Math.min(255, Math.round(128 + ey * 96)));
        d[idx++] = 128;
        d[idx++] = 255;
      }
    }
    ctx.putImageData(img, 0, 0);

    const feImg = document.getElementById(mapImgId);
    if (feImg) {
      feImg.setAttribute('href', canvas.toDataURL('image/png'));
      document.documentElement.classList.add('has-svg-refract');
    }
    const disp = document.getElementById(dispMapId);
    if (disp) disp.setAttribute('scale', '14');
    return Boolean(feImg);
  } catch {
    return false;
  }
}

function buildGlyphAtlas(): HTMLCanvasElement {
  const glyphs = ' .,:;-~=+*#%@01!';
  const cw = 32;
  const ch = 44;
  const canvas = document.createElement('canvas');
  canvas.width = cw * glyphs.length;
  canvas.height = ch;
  const ctx = canvas.getContext('2d');
  if (ctx) {
    ctx.fillStyle = '#000';
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.fillStyle = '#fff';
    ctx.font = '700 28px "JetBrains Mono", ui-monospace, "SF Mono", Menlo, monospace';
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    for (let i = 0; i < glyphs.length; i++) {
      ctx.fillText(glyphs[i], i * cw + cw * 0.5, ch * 0.52);
    }
  }
  return canvas;
}

/** Cap Canvas2D fallback work on large viewports so software/mobile stays smooth. */
const FALLBACK_MAX_CELLS = 3200;

const VERTEX_SHADER = `attribute vec2 a_p; varying vec2 v_uv; void main(){ v_uv=a_p*0.5+0.5; gl_Position=vec4(a_p,0.0,1.0); }`;

const FRAGMENT_SHADER = `
  precision mediump float;
  varying vec2 v_uv;
  uniform vec2 u_res, u_cell, u_mouse;
  uniform float u_time, u_scroll, u_mvel, u_pat, u_pal, u_int;
  uniform sampler2D u_atlas;

  float hash(vec2 p){ return fract(sin(dot(p,vec2(127.1,311.7)))*43758.5453); }
  float noise(vec2 p){
    vec2 i=floor(p), f=fract(p), u=f*f*(3.0-2.0*f);
    return mix(mix(hash(i),hash(i+vec2(1.,0.)),u.x), mix(hash(i+vec2(0.,1.)),hash(i+vec2(1.,1.)),u.x), u.y);
  }
  float fbm(vec2 p){
    float v=0.0, a=0.5; mat2 r=mat2(0.8,0.6,-0.6,0.8);
    for(int i=0;i<4;i++){ v+=a*noise(p); p=r*p*2.02; a*=0.5; }
    return v;
  }
  void main(){
    vec2 frag = v_uv * u_res;
    vec2 cid = floor(frag / u_cell);
    vec2 cuv = fract(frag / u_cell);
    vec2 cc = (cid + 0.5) * u_cell / u_res;
    float asp = u_res.x / max(1.0, u_res.y);
    vec2 p = vec2((cc.x - 0.5) * asp, cc.y - 0.5);
    vec2 mp = vec2((u_mouse.x - 0.5) * asp, u_mouse.y - 0.5);
    p.y -= u_scroll * 0.00036;

    float md = length(p - mp);
    float mlens = exp(-md * 3.4);
    float mrip = sin(md * 22.0 - u_time * 4.5) * exp(-md * 4.2) * (0.14 + u_mvel * 0.25);

    float f = 0.0;
    if (u_pat < 0.5) {
      vec2 q = vec2(fbm(p*2.1 + vec2(u_time*0.14,-u_time*0.09)), fbm(p*2.1 + vec2(-u_time*0.11,u_time*0.16)+4.2));
      f = smoothstep(0.24, 0.90, fbm(p*2.6 + q*1.65 + vec2(u_time*0.08, 0.0)));
    } else if (u_pat < 1.5) {
      float h = fbm(p*2.4 + vec2(u_time*0.08,-u_time*0.06));
      float c = abs(fract(h*7.5)-0.5)*2.0;
      f = mix(h*0.55, 1.0 - smoothstep(0.0, 0.26, c), 0.72);
    } else {
      float w1 = sin(p.x*7.0 + u_time*0.9)*cos(p.y*6.0 - u_time*0.7);
      float w2 = sin((p.x-p.y)*9.5 + u_time*1.15);
      float g = max(smoothstep(0.88,1.0,abs(sin(p.x*16.0+w1*0.6))), smoothstep(0.88,1.0,abs(sin(p.y*16.0+w2*0.5))));
      f = clamp((w1*0.35 + w2*0.25 + 0.5)*0.68 + g*0.42, 0.0, 1.0);
    }

    f = clamp(f + mlens*0.34 + mrip, 0.0, 1.0);
    float gi = floor(clamp(f, 0.0, 0.999) * 16.0);
    float glyph = texture2D(u_atlas, vec2((gi + cuv.x)/16.0, 1.0 - cuv.y)).r;

    vec3 bg = vec3(0.020, 0.024, 0.032), lo, hi;
    if (u_pal < 0.5) { lo = vec3(0.26,0.32,0.42); hi = vec3(0.70,0.94,1.0); }
    else if (u_pal < 1.5) { lo = vec3(0.18, 0.21, 0.38); hi = mix(vec3(0.40, 0.84, 0.96), vec3(0.68, 0.56, 0.96), 0.5+0.5*sin(p.x*3.0+u_time*0.6)); }
    else { bg = vec3(0.02, 0.02, 0.024); lo = vec3(0.40, 0.40, 0.42); hi = vec3(0.96, 0.96, 0.94); }

    vec3 ink = mix(lo, hi, smoothstep(0.30, 0.92, f));
    float glyphGain = (u_pal >= 1.5) ? (0.16 + f * 0.74) : (0.11 + f * 0.54);
    float lensGain = (u_pal >= 1.5) ? 0.05 : 0.04;
    vec3 col = mix(bg, ink, glyph * glyphGain * u_int);
    col += hi * mlens * lensGain * u_int;
    gl_FragColor = vec4(col, 1.0);
  }
`;

/**
 * Initializes the full-viewport WebGL1 ASCII background shader (with a
 * Canvas2D fallback), mouse ripple, scroll parallax, visibility pausing and
 * reduced-motion handling. Also installs the nav refraction map.
 */
export function initAsciiShader(options: AsciiShaderOptions = {}): AsciiShaderHandle {
  if (typeof window === 'undefined' || typeof document === 'undefined') return NOOP_HANDLE;

  const isAppPreset = options.preset === 'app';
  if (!isAppPreset) {
    installNavLensRefraction(options.mapImgId ?? 'refractMapImg', options.dispMapId ?? 'refractDispMap');
  }

  const initialCanvas = document.getElementById(options.canvasId ?? 'asciiBg');
  if (!(initialCanvas instanceof HTMLCanvasElement)) return NOOP_HANDLE;
  let canvas: HTMLCanvasElement = initialCanvas;

  const cfg = isAppPreset ? ASCII_APP_LOCKED_CONFIG : ASCII_SHADER_LOCKED_CONFIG;
  const cell = ASCII_CELL_PRESETS[cfg.cellPreset] ?? [12.0, 16.0];
  const state = {
    mouseX: 0.5,
    mouseY: 0.5,
    tMouseX: 0.5,
    tMouseY: 0.5,
    mouseVel: 0,
    scrollY: 0,
  };

  let reduced = prefersReducedMotion();
  let gl: WebGLRenderingContext | null = null;
  let program: WebGLProgram | null = null;
  let vertexShader: WebGLShader | null = null;
  let fragmentShader: WebGLShader | null = null;
  let quadBuffer: WebGLBuffer | null = null;
  let atlasTex: WebGLTexture | null = null;
  let fb2d: CanvasRenderingContext2D | null = null;
  let contextLost = false;
  let glEventCanvas: HTMLCanvasElement | null = null;
  let uniforms: {
    res: WebGLUniformLocation | null;
    cell: WebGLUniformLocation | null;
    time: WebGLUniformLocation | null;
    scroll: WebGLUniformLocation | null;
    mouse: WebGLUniformLocation | null;
    mvel: WebGLUniformLocation | null;
    pat: WebGLUniformLocation | null;
    pal: WebGLUniformLocation | null;
    int: WebGLUniformLocation | null;
    atlas: WebGLUniformLocation | null;
  } = {
    res: null,
    cell: null,
    time: null,
    scroll: null,
    mouse: null,
    mvel: null,
    pat: null,
    pal: null,
    int: null,
    atlas: null,
  };

  const compile = (type: number, source: string): WebGLShader | null => {
    if (!gl) return null;
    const shader = gl.createShader(type);
    if (!shader) return null;
    gl.shaderSource(shader, source);
    gl.compileShader(shader);
    if (!gl.getShaderParameter(shader, gl.COMPILE_STATUS)) {
      gl.deleteShader(shader);
      return null;
    }
    return shader;
  };

  const disposeGlResources = (): void => {
    if (gl) {
      try {
        if (program) gl.deleteProgram(program);
        if (vertexShader) gl.deleteShader(vertexShader);
        if (fragmentShader) gl.deleteShader(fragmentShader);
        if (quadBuffer) gl.deleteBuffer(quadBuffer);
        if (atlasTex) gl.deleteTexture(atlasTex);
      } catch {
        /* ignore GL teardown failures */
      }
    }
    program = null;
    vertexShader = null;
    fragmentShader = null;
    quadBuffer = null;
    atlasTex = null;
    uniforms = {
      res: null,
      cell: null,
      time: null,
      scroll: null,
      mouse: null,
      mvel: null,
      pat: null,
      pal: null,
      int: null,
      atlas: null,
    };
  };

  const setupGlResources = (): boolean => {
    if (!gl) return false;
    disposeGlResources();
    const vs = compile(gl.VERTEX_SHADER, VERTEX_SHADER);
    if (!vs) return false;
    const fs = compile(gl.FRAGMENT_SHADER, FRAGMENT_SHADER);
    if (!fs) {
      gl.deleteShader(vs);
      return false;
    }
    const prog = gl.createProgram();
    if (!prog) {
      gl.deleteShader(vs);
      gl.deleteShader(fs);
      return false;
    }
    gl.attachShader(prog, vs);
    gl.attachShader(prog, fs);
    gl.linkProgram(prog);
    if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) {
      gl.deleteProgram(prog);
      gl.deleteShader(vs);
      gl.deleteShader(fs);
      return false;
    }
    vertexShader = vs;
    fragmentShader = fs;
    program = prog;
    gl.useProgram(prog);

    const buffer = gl.createBuffer();
    if (!buffer) return false;
    quadBuffer = buffer;
    gl.bindBuffer(gl.ARRAY_BUFFER, buffer);
    gl.bufferData(
      gl.ARRAY_BUFFER,
      new Float32Array([-1, -1, 1, -1, -1, 1, -1, 1, 1, -1, 1, 1]),
      gl.STATIC_DRAW
    );
    const loc = gl.getAttribLocation(prog, 'a_p');
    gl.enableVertexAttribArray(loc);
    gl.vertexAttribPointer(loc, 2, gl.FLOAT, false, 0, 0);

    const tex = gl.createTexture();
    if (!tex) return false;
    atlasTex = tex;
    gl.bindTexture(gl.TEXTURE_2D, tex);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);
    gl.texImage2D(
      gl.TEXTURE_2D,
      0,
      gl.RGBA,
      gl.RGBA,
      gl.UNSIGNED_BYTE,
      buildGlyphAtlas()
    );

    uniforms = {
      res: gl.getUniformLocation(prog, 'u_res'),
      cell: gl.getUniformLocation(prog, 'u_cell'),
      time: gl.getUniformLocation(prog, 'u_time'),
      scroll: gl.getUniformLocation(prog, 'u_scroll'),
      mouse: gl.getUniformLocation(prog, 'u_mouse'),
      mvel: gl.getUniformLocation(prog, 'u_mvel'),
      pat: gl.getUniformLocation(prog, 'u_pat'),
      pal: gl.getUniformLocation(prog, 'u_pal'),
      int: gl.getUniformLocation(prog, 'u_int'),
      atlas: gl.getUniformLocation(prog, 'u_atlas'),
    };
    return true;
  };

  const initWebGL = (): 'ok' | 'no-context' | 'failed' => {
    let context: WebGLRenderingContext | null = null;
    try {
      context = canvas.getContext('webgl', {
        alpha: false,
        antialias: false,
        depth: false,
      }) as WebGLRenderingContext | null;
    } catch {
      gl = null;
      return 'no-context';
    }
    if (!context) {
      gl = null;
      return 'no-context';
    }
    gl = context;
    try {
      if (!setupGlResources()) {
        disposeGlResources();
        return 'failed';
      }
    } catch {
      disposeGlResources();
      return 'failed';
    }
    if (glEventCanvas !== canvas) {
      glEventCanvas = canvas;
      canvas.addEventListener('webglcontextlost', onContextLost);
      canvas.addEventListener('webglcontextrestored', onContextRestored);
    }
    return 'ok';
  };

  let rafId: number | null = null;
  let lastTs = 0;
  let destroyed = false;

  const renderFrame = (time: number, dt: number): void => {
    if (contextLost) return;
    state.mouseX += (state.tMouseX - state.mouseX) * Math.min(1, dt * 8);
    state.mouseY += (state.tMouseY - state.mouseY) * Math.min(1, dt * 8);
    state.mouseVel = Math.max(0, state.mouseVel - dt * 2.2);
    const dpr = Math.min(window.devicePixelRatio || 1, 1.5);
    if (gl && program) {
      gl.useProgram(program);
      if (atlasTex) {
        gl.activeTexture(gl.TEXTURE0);
        gl.bindTexture(gl.TEXTURE_2D, atlasTex);
      }
      gl.uniform2f(uniforms.res, canvas.width, canvas.height);
      gl.uniform2f(uniforms.cell, cell[0] * dpr, cell[1] * dpr);
      gl.uniform1f(uniforms.time, time);
      gl.uniform1f(uniforms.scroll, state.scrollY);
      gl.uniform2f(uniforms.mouse, state.mouseX, state.mouseY);
      gl.uniform1f(uniforms.mvel, state.mouseVel);
      gl.uniform1f(uniforms.pat, cfg.pattern);
      gl.uniform1f(uniforms.pal, cfg.palette);
      gl.uniform1f(uniforms.int, cfg.intensity);
      gl.uniform1i(uniforms.atlas, 0);
      gl.drawArrays(gl.TRIANGLES, 0, 6);
    } else if (fb2d) {
      const w = canvas.width;
      const h = canvas.height;
      const glyphs = ' .,:;-~=+*#%@01!';
      const baseCw = Math.max(1, cell[0] * dpr);
      const baseCh = Math.max(1, cell[1] * dpr);
      const baseCols = Math.max(1, Math.ceil(w / baseCw));
      const baseRows = Math.max(1, Math.ceil(h / baseCh));
      const baseCells = baseCols * baseRows;
      const cellScale =
        baseCells > FALLBACK_MAX_CELLS
          ? Math.sqrt(baseCells / FALLBACK_MAX_CELLS)
          : 1;
      const cw = baseCw * cellScale;
      const ch = baseCh * cellScale;
      const mpx = state.mouseX * w;
      const mpy = (1 - state.mouseY) * h;
      const rippleR = Math.min(w, h) * 0.35;
      if (isAppPreset) {
        // 1-BIT monochrome architectural grid fallback (calm contrast, zero tint).
        fb2d.fillStyle = '#050506';
        fb2d.fillRect(0, 0, w, h);
        const fontPx = Math.max(9, Math.round(cw));
        fb2d.font = `700 ${fontPx}px "JetBrains Mono", ui-monospace, "SF Mono", Menlo, monospace`;
        fb2d.textBaseline = 'top';
        const cols = Math.ceil(w / cw);
        const rows = Math.ceil(h / ch);
        for (let row = 0; row < rows; row++) {
          for (let col = 0; col < cols; col++) {
            const x = col * cw;
            const y = row * ch;
            const dx = x + cw * 0.5 - mpx;
            const dy = y + ch * 0.5 - mpy;
            const md = Math.sqrt(dx * dx + dy * dy);
            const lens = Math.exp(-(md / Math.max(1, rippleR)) * 3.4);
            const rip =
              Math.sin((md / Math.max(1, rippleR)) * 14 - time * 4.5) *
              Math.exp(-(md / Math.max(1, rippleR)) * 3.8) *
              (0.10 + state.mouseVel * 0.2);
            const cx = (x + cw * 0.5) / Math.max(1, w);
            const cy = (y + ch * 0.5) / Math.max(1, h);
            const asp = w / Math.max(1, h);
            const px = (cx - 0.5) * asp;
            const py = 0.5 - cy - state.scrollY * 0.00036;
            const w1 = Math.sin(px * 7.0 + time * 0.9) * Math.cos(py * 6.0 - time * 0.7);
            const w2 = Math.sin((px - py) * 9.5 + time * 1.15);
            const sstep = (edge0: number, edge1: number, val: number): number => {
              const t = Math.max(0, Math.min(1, (val - edge0) / (edge1 - edge0)));
              return t * t * (3 - 2 * t);
            };
            const gwave = Math.max(
              sstep(0.88, 1.0, Math.abs(Math.sin(px * 16.0 + w1 * 0.6))),
              sstep(0.88, 1.0, Math.abs(Math.sin(py * 16.0 + w2 * 0.5)))
            );
            const f = Math.max(
              0,
              Math.min(1, (w1 * 0.35 + w2 * 0.25 + 0.5) * 0.68 + gwave * 0.42)
            );
            const v = Math.max(0, Math.min(1, f + lens * 0.34 + rip));
            const g = glyphs[Math.max(0, Math.min(glyphs.length - 1, Math.floor(v * glyphs.length)))];
            if (g === ' ') continue;
            const alpha = Math.min(1, (0.16 + v * 0.74) * cfg.intensity);
            fb2d.fillStyle = `rgba(245,245,240,${alpha.toFixed(2)})`;
            fb2d.fillText(g, x, y);
          }
        }
      } else {
        fb2d.fillStyle = '#050608';
        fb2d.fillRect(0, 0, w, h);
        const fontPx = Math.max(9, Math.round(cw));
        fb2d.font = `700 ${fontPx}px "JetBrains Mono", ui-monospace, "SF Mono", Menlo, monospace`;
        for (let y = 0; y < h; y += ch) {
          for (let x = 0; x < w; x += cw) {
            const dx = x - mpx;
            const dy = y - mpy;
            const md = Math.sqrt(dx * dx + dy * dy);
            const lens = Math.exp(-(md / Math.max(1, rippleR)) * 3.4);
            const rip =
              Math.sin((md / Math.max(1, rippleR)) * 14 - time * 4.5) *
              Math.exp(-(md / Math.max(1, rippleR)) * 3.8) *
              (0.12 + state.mouseVel * 0.25);
            const flow =
              Math.sin(x * 0.01 + time * 0.9 + y * 0.002 + state.scrollY * 0.0004) *
                Math.cos(y * 0.012 - time * 0.7) *
                0.5 +
              0.5;
            const v = Math.max(0, Math.min(1, flow + lens * 0.34 + rip));
            const g = glyphs[Math.max(0, Math.min(glyphs.length - 1, Math.floor(v * glyphs.length)))];
            if (g === ' ') continue;
            const alpha = (v * 0.48 * cfg.intensity).toFixed(2);
            fb2d.fillStyle = `rgba(165,243,252,${alpha})`;
            fb2d.fillText(g, x, y);
          }
        }
      }
    }
  };

  const resize = (): void => {
    const dpr = Math.min(window.devicePixelRatio || 1, 1.5);
    const w = Math.max(1, Math.round(window.innerWidth * dpr));
    const h = Math.max(1, Math.round(window.innerHeight * dpr));
    if (canvas.width !== w) canvas.width = w;
    if (canvas.height !== h) canvas.height = h;
    if (gl) gl.viewport(0, 0, w, h);
    if (reduced) renderFrame(0, 0);
  };

  const frame = (ts: number): void => {
    rafId = null;
    if (document.hidden || reduced || contextLost) return;
    if (lastTs === 0) lastTs = ts;
    const dt = Math.min(0.05, Math.max(0, (ts - lastTs) * 0.001));
    lastTs = ts;
    renderFrame(ts * 0.001, dt);
    rafId = requestAnimationFrame(frame);
  };

  const start = (): void => {
    if (reduced || document.hidden || contextLost || rafId !== null) return;
    lastTs = 0;
    rafId = requestAnimationFrame(frame);
  };

  const stop = (): void => {
    if (rafId !== null) {
      cancelAnimationFrame(rafId);
      rafId = null;
    }
  };

  const onContextLost = (event: Event): void => {
    if (typeof event.preventDefault === 'function') event.preventDefault();
    contextLost = true;
    stop();
  };

  const swapTo2dCanvas = (): boolean => {
    if (glEventCanvas) {
      glEventCanvas.removeEventListener('webglcontextlost', onContextLost);
      glEventCanvas.removeEventListener('webglcontextrestored', onContextRestored);
      glEventCanvas = null;
    }
    disposeGlResources();
    gl = null;
    contextLost = false;
    const previous = canvas;
    const replacement = document.createElement('canvas');
    const attrs = previous.attributes;
    if (attrs) {
      for (let i = 0; i < attrs.length; i++) {
        const attr = attrs[i];
        if (!attr || attr.name.toLowerCase() === 'style') continue;
        try {
          replacement.setAttribute(attr.name, attr.value);
        } catch {
          /* ignore non-copyable attributes */
        }
      }
    }
    const parent = previous.parentNode;
    if (parent) parent.replaceChild(replacement, previous);
    canvas = replacement;
    try {
      fb2d = canvas.getContext('2d');
    } catch {
      fb2d = null;
    }
    return fb2d !== null;
  };

  const onContextRestored = (): void => {
    contextLost = false;
    if (!gl) return;
    let ok = false;
    try {
      ok = setupGlResources();
    } catch {
      ok = false;
    }
    if (!ok) {
      swapTo2dCanvas();
    }
    resize();
    if (reduced) renderFrame(0, 0);
    else start();
  };

  const onMouseMove = (event: MouseEvent): void => {
    if (reduced) return;
    const nx = event.clientX / Math.max(1, window.innerWidth);
    const ny = 1.0 - event.clientY / Math.max(1, window.innerHeight);
    const dx = nx - state.tMouseX;
    const dy = ny - state.tMouseY;
    state.mouseVel = Math.min(1.0, state.mouseVel + Math.sqrt(dx * dx + dy * dy) * 7.5);
    state.tMouseX = nx;
    state.tMouseY = ny;
  };

  const onScroll = (): void => {
    state.scrollY = window.scrollY || 0;
  };

  const onVisibility = (): void => {
    if (document.hidden) {
      stop();
    } else if (reduced) {
      renderFrame(0, 0);
    } else {
      start();
    }
  };

  const mq = typeof window.matchMedia === 'function' ? window.matchMedia('(prefers-reduced-motion: reduce)') : null;
  const onMqChange = (): void => {
    reduced = mq ? mq.matches : false;
    if (reduced) {
      stop();
      renderFrame(0, 0);
    } else {
      start();
    }
  };

  window.addEventListener('mousemove', onMouseMove, { passive: true });
  window.addEventListener('scroll', onScroll, { passive: true });
  window.addEventListener('resize', resize, { passive: true });
  document.addEventListener('visibilitychange', onVisibility);
  if (mq) {
    if (typeof mq.addEventListener === 'function') mq.addEventListener('change', onMqChange);
    else if (typeof (mq as MediaQueryList & { addListener?: (cb: () => void) => void }).addListener === 'function') {
      (mq as MediaQueryList & { addListener?: (cb: () => void) => void }).addListener?.(onMqChange);
    }
  }

  const glMode = initWebGL();
  if (glMode === 'failed') {
    swapTo2dCanvas();
  } else if (glMode === 'no-context') {
    gl = null;
    try {
      fb2d = canvas.getContext('2d');
    } catch {
      fb2d = null;
    }
  }

  resize();
  if (reduced) renderFrame(0, 0);
  else start();

  // Once self-hosted JetBrains Mono is ready, rebuild + re-upload the glyph
  // atlas so ASCII glyphs pick up the crisp display weight. Guarded for
  // environments without document.fonts and for late resolution after destroy.
  const refreshGlyphAtlas = (): void => {
    if (destroyed || contextLost || !gl || !atlasTex) return;
    try {
      gl.bindTexture(gl.TEXTURE_2D, atlasTex);
      gl.texImage2D(
        gl.TEXTURE_2D,
        0,
        gl.RGBA,
        gl.RGBA,
        gl.UNSIGNED_BYTE,
        buildGlyphAtlas()
      );
      if (reduced) renderFrame(0, 0);
    } catch {
      /* ignore atlas refresh failures */
    }
  };
  const fonts =
    typeof document !== 'undefined'
      ? (document as Document & { fonts?: FontFaceSet }).fonts
      : undefined;
  const fontsReady = fonts && (fonts as FontFaceSet & { ready?: Promise<unknown> }).ready;
  if (fontsReady && typeof fontsReady.then === 'function') {
    fontsReady
      .then(() => {
        refreshGlyphAtlas();
      })
      .catch(() => undefined);
  }

  return {
    destroy(): void {
      destroyed = true;
      stop();
      window.removeEventListener('mousemove', onMouseMove);
      window.removeEventListener('scroll', onScroll);
      window.removeEventListener('resize', resize);
      document.removeEventListener('visibilitychange', onVisibility);
      if (mq) {
        if (typeof mq.removeEventListener === 'function') mq.removeEventListener('change', onMqChange);
        else if (typeof (mq as MediaQueryList & { removeListener?: (cb: () => void) => void }).removeListener === 'function') {
          (mq as MediaQueryList & { removeListener?: (cb: () => void) => void }).removeListener?.(onMqChange);
        }
      }
      if (glEventCanvas) {
        glEventCanvas.removeEventListener('webglcontextlost', onContextLost);
        glEventCanvas.removeEventListener('webglcontextrestored', onContextRestored);
        glEventCanvas = null;
      }
      disposeGlResources();
      gl = null;
      fb2d = null;
    },
  };
}

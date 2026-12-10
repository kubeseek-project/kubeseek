// One-off migration: re-point the colours hard-coded in the older style files at the
// --k-* tokens in theme.css, so every screen draws from one palette in both themes.
// Each colour gets a role from the property it sits in (text, fill, line) and a token
// by lightness (neutrals) or by hue (verdict and accent colours).
//   node scripts/retoken.mjs          prints the mapping
//   node scripts/retoken.mjs --write  rewrites the files
import fs from "node:fs";
import path from "node:path";
import {fileURLToPath} from "node:url";

const dir = path.join(path.dirname(fileURLToPath(import.meta.url)), "../src/styles");
const FILES = ["globals.css", "posture.css", "attack-graph.css", "asset-details.css", "console-refresh.css", "theme-dark.css", "theme-light.css", "navigation.css", "kubeseek.css"];
const write = process.argv.includes("--write");

const TOKENS = {
  dark: {ground: "#0e141b", surface: "#151d26", "surface-2": "#1b2530", hover: "#1f2a36", line: "#263241", "line-strong": "#364555", ink: "#e6edf3", "ink-2": "#b8c4cf", "ink-3": "#93a1ae"},
  light: {ground: "#f3f5f7", surface: "#ffffff", "surface-2": "#f7f9fb", hover: "#eef2f6", line: "#dfe4ea", "line-strong": "#c4cdd7", ink: "#121c26", "ink-2": "#3c4a58", "ink-3": "#4f5d6b"},
};

function parse(c) {
  c = c.toLowerCase();
  let r, g, b, a = 1;
  if (c.startsWith("#")) {
    let h = c.slice(1);
    if (h.length === 3 || h.length === 4) h = [...h].map(x => x + x).join("");
    r = parseInt(h.slice(0, 2), 16); g = parseInt(h.slice(2, 4), 16); b = parseInt(h.slice(4, 6), 16);
    if (h.length === 8) a = parseInt(h.slice(6, 8), 16) / 255;
  } else {
    const n = c.match(/[\d.]+%?/g).map(x => x.endsWith("%") ? parseFloat(x) / 100 : parseFloat(x));
    [r, g, b] = n; if (n.length > 3) a = n[3];
  }
  return {r, g, b, a};
}
function oklch({r, g, b}) {
  const lin = v => { v /= 255; return v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; };
  const [R, G, B] = [lin(r), lin(g), lin(b)];
  const l = Math.cbrt(0.4122214708 * R + 0.5363325363 * G + 0.0514459929 * B);
  const m = Math.cbrt(0.2119034982 * R + 0.6806995451 * G + 0.1073969566 * B);
  const s = Math.cbrt(0.0883024619 * R + 0.2817188376 * G + 0.6299787005 * B);
  const L = 0.2104542553 * l + 0.793617963 * m - 0.0040720468 * s;
  const A = 1.9779984951 * l - 2.428592205 * m + 0.4505937099 * s;
  const Bb = 0.0259040371 * l + 0.7827717662 * m - 0.808675766 * s;
  return {L, C: Math.hypot(A, Bb), h: ((Math.atan2(Bb, A) * 180) / Math.PI + 360) % 360};
}
const Lof = hex => oklch(parse(hex)).L;
function nearest(L, names, theme) {
  return names.reduce((best, n) => (Math.abs(Lof(TOKENS[theme][n]) - L) < Math.abs(Lof(TOKENS[theme][best]) - L) ? n : best));
}
function family(h) {
  if (h < 45 || h >= 320) return "crit";
  if (h < 75) return "high";
  if (h < 115) return "med";
  // mint (hue 158-200: active tabs, primary buttons, focus) maps to the accent; only the
  // greener greens are the "complete" status
  if (h < 158) return "ok";
  if (h < 285) return "accent";
  return "unk";
}
const mix = (token, a) => `color-mix(in srgb, var(--k-${token}) ${Math.round(a * 100)}%, transparent)`;

function roleOf(prop) {
  if (/^--/.test(prop)) {
    if (/text|ink|foreground|muted|icon/.test(prop)) return "text";
    if (/line|border|grid|divider|ring/.test(prop)) return "line";
    return "fill";
  }
  if (/^(color|stroke|fill|caret-color|text-decoration-color|accent-color)$/.test(prop)) return "text";
  if (/^(border|outline)/.test(prop)) return "line";
  if (/^background/.test(prop)) return "fill";
  return null;
}

function token(color, role, scope, ctx) {
  const p = parse(color);
  if (p.a === 0) return null;
  const {L, C, h} = oklch(p);
  // Rules without a theme in their selector were written for either theme (globals.css
  // is light-first, the graph files dark-first): read the theme off the colour itself.
  const theme = scope ?? (role === "text" ? (L < 0.55 ? "light" : "dark") : C > 0.08 ? "dark" : L > 0.72 ? "light" : "dark");
  let out;
  // blue-greys are neutrals; a faint tint of any other hue still means something
  const blueGrey = h >= 200 && h < 265;
  const hued = blueGrey ? C >= 0.075 : C >= (theme === "light" && L > 0.9 ? 0.012 : 0.025);
  if (ctx.primary && role === "text") return "var(--k-on-accent)";
  if (!hued) {
    // neutral: the nearest token of the role by lightness
    if (role === "text") out = (theme === "dark" ? L < 0.45 : L > 0.8) ? (ctx.onAccent ? "on-accent" : "ground") : nearest(L, ["ink", "ink-2", "ink-3"], theme);
    else if (role === "line") out = nearest(L, ["line", "line-strong"], theme);
    else out = (theme === "dark" ? L > 0.55 : L < 0.6) ? "ink-3" : nearest(L, ["ground", "surface", "surface-2", "hover", "line"], theme);
  } else {
    // greens on things that are done or connected keep meaning "ok"
    let f = ctx.ok && h >= 115 && h < 200 ? "ok" : family(h);
    if (f === "accent" && ctx.low) f = "low";
    if (ctx.primary && f === "accent") {
      if (role === "fill") return `var(--k-${ctx.hover ? "accent-hover" : "accent"})`;
      if (role === "text") return "var(--k-on-accent)";
    }
    if (role === "text") out = f === "accent" ? "accent-ink" : f;
    else if (role === "line") {
      if (f === "accent") out = (theme === "dark" ? L > 0.55 : L < 0.7) ? "accent" : "line-strong";
      else return mix(f, p.a < 1 ? Math.min(p.a, 0.5) : 0.4);
    } else {
      // fills: a saturated mid-tone is a solid mark, anything else a soft tint
      const solid = theme === "dark" ? C > 0.1 && L > 0.5 : L < 0.72;
      const solidAccent = theme === "dark" ? C > 0.12 || L > 0.5 : L < 0.72;
      if (f === "accent" || f === "low") out = solidAccent ? f : "accent-soft";
      else if (solid && p.a === 1) out = f;
      else if (f === "ok") return `color-mix(in srgb, var(--k-ok) 14%, var(--k-surface))`;
      else out = {crit: "crit-soft", unk: "unk-soft", high: "warn-soft", med: "warn-soft"}[f];
    }
  }
  if (p.a < 1 && !(role === "fill" && C >= 0.05)) return mix(out, p.a);
  return `var(--k-${out})`;
}

// custom properties that name categories (asset kinds, chart series) keep their own colours
const KEEP = /^--(graph-kind-|graph-(amber|blue|cyan|green|purple|slate|red)$|chart-|radius|sidebar-width)/;
// shadcn's own variables are re-pointed in theme.css; leave their definitions
const SHADCN = /^--(sidebar|background|foreground|card|popover|primary|secondary|muted|accent|destructive|border|input|ring)(-[a-z]+)*$/;
const COLOR = /#[0-9a-fA-F]{3,8}\b|rgba?\([^)]*\)/g;

const table = new Map();
for (const f of FILES) {
  const file = path.join(dir, f);
  let css = fs.readFileSync(file, "utf8");
  css = css.replace(/(\/\*[\s\S]*?\*\/)|([^{}]+)\{([^{}]*)\}/g, (all, comment, sel, body) => {
    if (comment) return all;
    const theme = /data-theme="light"|\.light\b/.test(sel) ? "light" : /data-theme="dark"|\.dark\b|not\(\[data-theme="light"\]\)/.test(sel) ? "dark" : undefined;
    const onAccent = /background[^;]*(#326ce5|#2b5fcc|#2856bb|#3b82f6|#2563eb)/i.test(body);
    const ok = /complete|accepted|succeeded|connected|change-plus|added-label|\.green\b|legend-inline/.test(sel);
    const low = /\.low\b/.test(sel);
    const primary = /primary-button|workflow-form>button/.test(sel.replace(/:not\([^)]*\)/g, ""));
    const hover = /:hover/.test(sel);
    const next = body.replace(/([-\w]+)(\s*:\s*)([^;]*)/g, (decl, prop, sep, value) => {
      // custom properties are defined once, by name, in theme.css
      if (prop.startsWith("--")) return decl;
      const role = roleOf(prop);
      if (!role) return decl;
      return prop + sep + value.replace(COLOR, c => {
        const t = token(c, role, theme, {onAccent, ok, low, primary, hover});
        if (!t) return c;
        if (process.env.ODD && new RegExp(process.env.ODD).test(t)) console.log(`${f}\t${prop}\t${c}\t${t}\t${sel.trim().slice(0, 90)}`);
        const k = `${theme ?? "auto"}\t${role}\t${c.toLowerCase()}\t${t}`;
        table.set(k, (table.get(k) ?? 0) + 1);
        return t;
      });
    });
    return sel + "{" + next + "}";
  });
  if (write) fs.writeFileSync(file, css);
}
if (!write) console.log([...table].sort().map(([k, n]) => `${n}\t${k}`).join("\n"));
else console.log(`rewrote ${[...table.values()].reduce((a, b) => a + b, 0)} colours`);

// Time, motion and big type. Everything is a pure function of its arguments.
import cues from "./cues.json";
import spoken from "./voice.json";

export const BEAT = 60 / cues.bpm;
export const INK = "#0b1417", BONE = "#e8f1f0", DIM = "#8fa5a3", CYAN = "#2ee6f6", GOLD = "#ffc24b", RED = "#ff4d50", GREEN = "#3ce8a0";
/** When each line is said, in beats: { at, end, words: [[word, beat]] } */
export const say = Object.fromEntries(
  Object.entries(spoken).map(([id, v]) => [
    id,
    { at: v.at / BEAT, end: (v.at + v.length) / BEAT, words: v.words.map(([w, x]) => [w, (v.at + x) / BEAT]) },
  ]),
);

// ---------- motion (all times in beats) ----------
export const clamp = (x, a = 0, b = 1) => Math.min(b, Math.max(a, x));
export const mix = (a, b, p) => a + (b - a) * p;
export const out = (p) => (p >= 1 ? 1 : 1 - 2 ** (-10 * p));
export const inOut = (p) => (p < 0.5 ? 8 * p ** 4 : 1 - (-2 * p + 2) ** 4 / 2);
export const line = (p) => p;
/** Progress from 0 to 1 that starts at `at` and lasts `dur` beats. */
export const go = (b, at, dur, ease = out) => ease(clamp((b - at) / dur));
/** 1 at the hit, then fades. */
export const hit = (b, at, decay = 2.5) => (b < at ? 0 : Math.exp(-(b - at) * decay));
/** A short bump around `at`. */
export const bump = (b, at, width) => clamp(1 - Math.abs(b - at) / width);
export const rand = (n) => {
  const x = Math.sin(n * 127.1 + 311.7) * 43758.5453;
  return x - Math.floor(x);
};

// ---------- DOM ----------
export const el = (html, parent) => {
  const box = document.createElement("template");
  box.innerHTML = html.trim();
  return parent.appendChild(box.content.firstChild);
};
export const css = (node, style) => Object.assign(node.style, style);
export const show = (node, on) => (node.style.display = on ? "" : "none");
export const esc = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;");
/** Sets innerHTML only when it changes. */
export const put = (node, html) => node.kept !== html && (node.innerHTML = node.kept = html);

/** Big text, centred on (x, y) or starting there, never wider than `fit`. */
export function big(parent, html, { x = 960, y = 540, size = 200, color = BONE, align = "center", mono = false, fit = align === "left" ? 1810 - x : Math.min(x, 1920 - x) * 2 - 200 } = {}) {
  const node = el(`<div class="big${mono ? " mono" : ""}" style="font-size:${size}px;color:${color};text-align:${align}">${html}</div>`, parent);
  node.style.fontSize = `${size * Math.min(1, fit / node.offsetWidth)}px`;
  node.at = { x, y, left: align === "left" };
  place(node);
  return node;
}
export function place(node, { x = node.at.x, y = node.at.y, s = 1, r = 0, o = 1 } = {}) {
  css(node, { transform: `translate(${x}px, ${y}px) translate(${node.at.left ? "0" : "-50%"}, -50%) rotate(${r}deg) scale(${s})`, opacity: o, display: o <= 0 || s <= 0 ? "none" : "" });
}
/** The words of a line, each one cut in when it is said. `rows` says how many words are on each row. */
export function shout(parent, id, { rows, from, leave = Infinity, colors = {}, upper = true, ...options }) {
  const words = say[id].words;
  let i = 0;
  const html = (rows ?? [words.length]).map((n) => `<div>${words.slice(i, (i += n)).map(([w]) => `<span class="w">${esc(upper ? w.toUpperCase() : w)}</span>`).join(" ")}</div>`).join("");
  const node = big(parent, html, options);
  const spans = [...node.querySelectorAll(".w")];
  spans.forEach((s, k) => colors[k] && (s.style.color = colors[k]));
  return (b, more = {}) => {
    const on = b >= Math.min(from ?? Infinity, words[0][1] - 0.05) && b < leave;
    if (!on) return show(node, false);
    place(node, more);
    spans.forEach((s, k) => {
      const at = k === 0 && from !== undefined ? from : words[k][1] - 0.05;
      // For two frames it is somewhere else, as if the tape had slipped.
      const slip = b - at < 0.09 ? (rand(at * 31 + k) - 0.5) * 30 : 0;
      css(s, { visibility: b < at ? "hidden" : "", transform: `translateX(${slip}px) scale(${1 + hit(b, at, 5) * 0.06})` });
    });
  };
}
/** The part of a text that has been typed so far. People type unevenly, and so does it. */
export const typed = (text, b, at, dur) => {
  const p = clamp((b - at) / dur) * text.length, n = Math.floor(p);
  return text.slice(0, Math.max(0, n - (rand(n * 7 + at) > 0.75 && n < text.length ? 1 : 0)));
};
const NOISE = "█▓▒░/\\|<>#%&*+=?01";
/** One text eaten by static until another one is there. */
export function morph(from, to, p, b) {
  if (p <= 0) return from;
  if (p >= 1) return to;
  const n = Math.round(mix(from.length, to.length, p));
  return Array.from({ length: n }, (_, i) => {
    const turn = rand(i * 13 + from.length) * 0.6;
    return p < turn ? (from[i] ?? " ") : p > turn + 0.4 ? (to[i] ?? " ") : NOISE[Math.floor(rand(i * 5 + Math.floor(b * 9)) * NOISE.length)];
  }).join("");
}
export const cursor = (b, color = BONE, solid = false) => `<i class="cur" style="background:${solid || Math.floor(b * 1.6) % 2 === 0 ? color : "transparent"}"></i>`;
export const layer = (parent) => el('<svg class="abs" width="1920" height="1080" viewBox="0 0 1920 1080" style="overflow:visible"></svg>', parent);
export const pointer = (x, y, press = 0, s = 1) => `<g transform="translate(${x} ${y}) scale(${s * (1 - press * 0.22)})">${press > 0 ? `<circle r="${30 + (1 - press) * 70}" fill="none" stroke="#fff" stroke-width="8" opacity="${press}"/>` : ""}<path d="M0 0 0 78 20 60 35 92 52 84 38 54 64 52Z" fill="#fff" stroke="#000" stroke-width="8" stroke-linejoin="round"/></g>`;

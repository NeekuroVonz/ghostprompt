// The old camera that films the screen: takes a clean frame of film.js and makes it a bad tape.
import "@fontsource-variable/geist";
import "@fontsource-variable/jetbrains-mono";
import "./film.css";
import { BEAT, el, esc, put, say, show } from "./kit.js";
import { tape } from "./tape.js";

const gl = document.getElementById("camera").getContext("webgl2", { preserveDrawingBuffer: true, antialias: false });
const VERTEX = `#version 300 es
in vec2 a; void main() { gl_Position = vec4(a, 0., 1.); }`;
const FRAGMENT = `#version 300 es
precision highp float;
uniform sampler2D film;
uniform float t, g, snow, rewind, paused, night, off, zoom, turn, kick, band, dim, roll;
uniform vec2 sway;
out vec4 color;
float hash(vec2 p) { uvec2 q = uvec2(ivec2(floor(p * 8.)) + 32768) * uvec2(1597334673u, 3812015801u); uint n = (q.x ^ q.y) * 1597334673u; n ^= n >> 15; n *= 2246822519u; n ^= n >> 13; return float(n >> 8) / 16777216.; }
float soft(float x, float s) { float i = floor(x), f = fract(x); return mix(hash(vec2(i, s)), hash(vec2(i + 1., s)), f * f * (3. - 2. * f)); }
const mat3 YIQ = mat3(.299, .596, .211, .587, -.274, -.523, .114, -.322, .312);
const mat3 RGB = mat3(1., 1., 1., .956, -.272, -1.106, .621, -.647, 1.703);
vec3 pick(vec2 uv) { return texture(film, clamp(uv, .001, .999)).rgb; }

vec3 screen(vec2 uv, float n) {
  float row = floor(uv.y * 360.);
  // Every line starts a little late, and much too late when the tape is hurt.
  float x = (hash(vec2(row, n)) - .5) * (.00025 + g * .008 + paused * .0008);
  float block = floor(uv.y * 14. + soft(n * .7, 3.) * 6.);
  x += (hash(vec2(block, floor(n / 2.))) - .5) * step(.55, hash(vec2(block, floor(n / 2.) + 9.))) * g * .12;
  float near = smoothstep(.055, 0., abs(uv.y - band));
  if (paused > .5) near = max(near, smoothstep(.03, 0., abs(uv.y - .84)));
  if (rewind > .5) near = max(near, smoothstep(.62, .9, soft(uv.y * 7. + n * .55, 5.)));
  x += near * (soft(uv.y * 160., n) - .5) * (.012 + rewind * .06);
  // The heads switch at the very bottom.
  x += smoothstep(.018, .0, uv.y) * (.02 + .01 * hash(vec2(row, n)));
  uv.x += x;
  uv.y = fract(uv.y + roll);
  float ca = .0004 + g * .005 + rewind * .003;
  vec3 c = vec3(pick(uv + vec2(ca, 0.)).r, pick(uv).g, pick(uv - vec2(ca, 0.)).b);
  // A tape keeps far less colour than light, so the colours smear.
  vec3 smear = vec3(0.);
  for (int i = 0; i < 7; i++) smear += pick(uv + vec2((float(i) - 2.) * .0016, .0007));
  vec3 yiq = YIQ * c, low = YIQ * (smear / 7.);
  c = RGB * vec3(yiq.x, mix(yiq.yz, low.yz, .8) * 1.08);
  // Bright things glow.
  vec3 glow = textureLod(film, uv, 4.5).rgb * .5 + textureLod(film, uv, 6.).rgb * .5;
  c += glow * glow * (.30 + g * .3);
  c = c * 1.06 + vec3(.016, .026, .028);
  float grain = hash(floor(gl_FragCoord.xy * .5) + n * 71.) - .5;
  c += grain * (.018 + g * .10 + night * .02) * (.6 + dot(c, vec3(.33)));
  // Drop-outs: short white scratches.
  float scratch = step(.99999 - near * .03 - g * .002, hash(vec2(floor(uv.x * 46. + hash(vec2(row, n)) * 9.), row + n * 367.)));
  c = mix(c, vec3(.92), scratch * .75);
  float white = hash(vec2(floor(gl_FragCoord.x / 3.), floor(gl_FragCoord.y / 3.)) + n * 131.);
  c = mix(c, vec3(white * .42 + .06), max(snow, near * (.17 + rewind * .35)));
  c *= .965 + .035 * sin(uv.y * 1080. * 2.0944);
  if (night > .5) { float l = dot(c, vec3(.4, .5, .3)); c = vec3(.30, .92, .58) * pow(l * 1.15 + .03, .9); }
  return c;
}

void main() {
  float n = floor(t * 30. + .01); // a tape has 30 pictures a second
  vec2 p = gl_FragCoord.xy / vec2(1920., 1080.) * 2. - 1.;
  p.x *= 16. / 9.;
  p = mat2(cos(turn), -sin(turn), sin(turn), cos(turn)) * p + sway * 2. + vec2(kick, kick * .5);
  p /= zoom;
  p.x /= 16. / 9.;
  // The glass of the monitor is curved.
  vec2 q = p * (1. + .018 * dot(p.yx * p.yx, vec2(1.)));
  vec2 size = vec2(1., 1.);
  vec2 s = q;
  if (off > 0.) { s.y /= max(.004, 1. - off * 1.25); s.x /= max(.02, 1. - max(0., off - .62) * 2.6); }
  vec2 d = abs(q) - vec2(.985, .975);
  float edge = length(max(d * vec2(1.78, 1.), 0.)) - .03 + min(max(d.x, d.y), 0.);
  vec3 c = vec3(0.);
  if (abs(s.x) < 1. && abs(s.y) < 1. && off < .995) c = screen(s * .5 + .5, n) * (1. + off * 2.5);
  if (off > 0.) c += vec3(.75, .95, 1.) * exp(-abs(q.y) * 26.) * exp(-q.x * q.x * mix(1.5, 40., off)) * smoothstep(0., .5, off) * (1. - smoothstep(.93, 1., off)) * .9;
  float inside = smoothstep(.006, -.006, edge);
  // The room: only the plastic around the glass catches some light.
  vec3 light = textureLod(film, clamp(q * .5 + .5, .02, .98), 7.).rgb * (1. - off) * (1. - snow * .3) + snow * .25;
  float rim = smoothstep(.17, .0, edge) * smoothstep(-.004, .012, edge);
  vec3 room = (light * .4 + .010) * vec3(.8, 1., 1.05) * exp(-max(edge, 0.) * 3.) + vec3(.004, .006, .007);
  room += (light * 1.1 + .05) * rim * (.35 + .65 * smoothstep(.02, .0, abs(edge - .03)));
  room *= smoothstep(.165, .150, edge) + .30 * smoothstep(.150, .185, edge);
  c = mix(room, c * dim, inside);
  c *= 1. - .22 * smoothstep(.7, 1.6, length(p * vec2(1.05, .95)));
  c += (hash(floor(gl_FragCoord.xy) + n * 53.) - .5) * .012;
  color = vec4(clamp(c, 0., 1.), 1.);
}`;
const shader = (type, source) => {
  const s = gl.createShader(type);
  gl.shaderSource(s, source);
  gl.compileShader(s);
  if (!gl.getShaderParameter(s, gl.COMPILE_STATUS)) throw new Error(gl.getShaderInfoLog(s));
  return s;
};
const program = gl.createProgram();
gl.attachShader(program, shader(gl.VERTEX_SHADER, VERTEX));
gl.attachShader(program, shader(gl.FRAGMENT_SHADER, FRAGMENT));
gl.linkProgram(program);
gl.useProgram(program);
gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer());
gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW);
gl.enableVertexAttribArray(0);
gl.vertexAttribPointer(0, 2, gl.FLOAT, false, 0, 0);
gl.bindTexture(gl.TEXTURE_2D, gl.createTexture());
gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR_MIPMAP_LINEAR);
gl.pixelStorei(gl.UNPACK_FLIP_Y_WEBGL, true);

// ---------- what the camera writes into the picture ----------
const hud = document.getElementById("hud");
const corner = (style) => el(`<div style="${style}"></div>`, hud);
const [rec, clock, date, info, mode] = ["left:64px;top:50px", "right:64px;top:50px;text-align:right", "left:64px;bottom:50px", "right:64px;bottom:50px;text-align:right", "left:50%;transform:translateX(-50%);top:50px"].map(corner);
const two = (n) => String(Math.floor(n)).padStart(2, "0");
/** [from, text]: the channel, and what it shows. */
const CHANNEL = [[0, "CAM 01"], [28, ""], [40, "CAM 01  YOUR MACHINE"], [54, "CAM 02  THE CLOUD"], [63.4, ""], [65.2, "CAM 01  YOUR MACHINE"], [70, ""], [76.5, ""], [108.2, "CAM 03  A WEB PAGE"], [118, ""], [139, ""], [152, "CAM 04-09"], [167, ""], [178.6, ""], [193, "STEP 1 OF 3"], [205, "STEP 2 OF 3"], [217, "STEP 3 OF 3"], [223, "MEMORY"], [232, "CAM 01"], [244, ""]];
const INFO = [[0, ""], [77, "SHIELD OFF"], [87.7, "SHIELD ON"], [108.2, ""], [110.5, "NIGHT VISION"], [118, "SHIELD ON"], [128, ""], [220.3, "SHIELD ON"], [223, ""], [232, "SHIELD ON"], [244, ""]];
const at = (list, b) => list.findLast(([x]) => b >= x)[1];

// ---------- subtitles, for the lines that the picture does not already spell out ----------
const CAPTIONS = ["v09", "v11", "v12", "v13", "v14", "v15", "v16", "v19", "v20", "v21", "v22", "v23", "v32", "v41", "v53", "v45"];
const parts = CAPTIONS.flatMap((id) => {
  const list = [[]];
  for (const w of say[id].words) {
    list.at(-1).push(w);
    if (/[.?!,]$/.test(w[0])) list.push([]);
  }
  const full = list.filter((p) => p.length);
  return full.map((words, i) => ({ words, from: words[0][1] - 0.1, to: full[i + 1] ? full[i + 1][0][1] - 0.1 : say[id].end + 0.5 }));
});
const caption = document.getElementById("caption");

/** Develops one clean frame. */
window.develop = async (jpeg, t) => {
  const b = t / BEAT, p = tape(b);
  const image = await createImageBitmap(await (await fetch(`data:image/jpeg;base64,${jpeg}`)).blob(), { imageOrientation: "flipY" });
  gl.pixelStorei(gl.UNPACK_FLIP_Y_WEBGL, false);
  gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, gl.RGBA, gl.UNSIGNED_BYTE, image);
  image.close();
  gl.generateMipmap(gl.TEXTURE_2D);
  for (const [k, v] of Object.entries({ ...p, t })) {
    const u = gl.getUniformLocation(program, k);
    if (Array.isArray(v)) gl.uniform2f(u, ...v);
    else gl.uniform1f(u, v);
  }
  gl.drawArrays(gl.TRIANGLES, 0, 3);

  const over = b > 261.2, s = p.rewind ? 28 - ((b - 63.4) / 1.8) * 14 : t;
  put(rec, `${over ? "■ STOP" : p.paused ? "❚❚ PAUSE" : p.rewind ? "◀◀ REW" : `<span style="color:#ff3b46;opacity:${Math.floor(t * 1.2) % 2 ? 0.15 : 1}">●</span> REC`}`);
  put(clock, p.rewind ? `0:${two(s % 60)}` : "");
  put(date, `DEC 28 2026\nAM 3:${two(13 + t / 60)}`);
  put(info, at(INFO, b));
  put(mode, at(CHANNEL, b));
  info.style.color = at(INFO, b) === "SHIELD OFF" ? "#ff6b6e" : "";
  const c = parts.find((x) => b >= x.from && b < x.to);
  show(caption, !!c);
  if (c) put(caption, c.words.map(([w, x], i) => `<span class="${b >= x - 0.06 && b < (c.words[i + 1]?.[1] ?? c.to) - 0.06 ? "now" : ""}">${esc(w)}</span>`).join(""));
};
await Promise.all([["700", "JetBrains Mono Variable"], ["750", "Geist Variable"]].map(([w, f]) => document.fonts.load(`${w} 30px "${f}"`)));
window.ready = true;

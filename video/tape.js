// What is wrong with the tape at each moment. All times in beats.
import { bump, clamp, go, hit, inOut, line, mix, rand } from "./kit.js";

/** [beat, strength]: the picture tears. */
const HITS = [[1.55, 0.35], [4.45, 1], [7.4, 0.5], [9.3, 0.5], [12.4, 0.5], [16, 0.9], [18, 0.9], [20, 0.9], [22.6, 0.6], [24.5, 0.5], [28, 1.5], [30.1, 0.5], [33.1, 0.7], [36, 1.1], [37, 0.3], [38, 0.3], [39, 0.4],
  [50.75, 0.45], [51.35, 0.45], [51.95, 0.45], [52.55, 0.45], [53.15, 0.6], [54.9, 0.3], [67.2, 0.9], [70, 0.5], [73.8, 0.8], [75.2, 0.8], [79.8, 0.5], [80.5, 0.7], [84, 0.7], [87.7, 1.3], [90.1, 0.4], [93.4, 0.4], [99.6, 0.4],
  [110.5, 0.7], [118, 1.6], [120.3, 0.7], [121.8, 0.5], [128, 0.8], [131, 0.7], [132.5, 0.7], [134, 0.7], [136.5, 0.8], [139, 0.7], [149.7, 0.6], [155.4, 0.35], [157.35, 0.35], [158.9, 0.35], [160.8, 0.35], [162.3, 0.35], [164.3, 0.35], [167, 0.6], [173, 0.6], [178.6, 0.6], [183, 1.4], [187, 0.7],
  [209.2, 0.4], [220.3, 1.2], [227, 0.5], [228, 0.6], [229, 0.6], [235, 0.35], [236.8, 0.4], [241, 1], [244, 1.4], [251.2, 0.4], [256, 0.3]];
/** The channel changes: a moment of snow. */
const CHANNELS = [40, 54, 63.4, 65.2, 76.5, 108.2, 152, 193, 205, 217, 223, 232];

export function tape(b) {
  const g = Math.max(...HITS.map(([at, s]) => hit(b, at, 3.4) * s)) * 0.4;
  const snow = Math.max(...CHANNELS.map((c) => bump(b, c, 0.22))) * 0.8;
  const rewind = b > 63.4 && b < 65.2 ? 1 : 0, paused = b > 118.3 && b < 120 ? 1 : 0, night = b > 110.5 && b < 118 ? 1 : 0;
  // The picture collapses into a line when the power goes.
  const off = b < 28 ? go(b, 26.9, 0.5, line) : b > 260 ? go(b, 260.4, 0.6, line) : 0;
  const zoom = b < 4.4 ? mix(0.8, 0.9, go(b, 0, 4.4, line)) : b < 13.8 ? 1.03 : b < 16 ? 0.8 : b < 26 ? 1.04 : b < 28 ? mix(1.04, 0.72, go(b, 26, 1.2, inOut)) : b < 30 ? 1.1 : b < 70 ? 1.02 : b < 73.8 ? 0.84 : b < 108 ? 1.03 : b < 110.5 ? 0.94 : b < 232 ? 1.03 : b < 241 ? mix(0.8, 0.9, go(b, 232, 9, line)) : b < 259 ? 1.03 : mix(1.03, 0.72, go(b, 259, 1.6, inOut));
  return {
    g, snow, rewind, paused, night, off, zoom,
    // The camera stands on something that is not quite stable.
    sway: [Math.sin(b * 0.31) * 0.002, Math.cos(b * 0.27) * 0.002],
    turn: Math.sin(b * 0.19) * 0.0015,
    kick: g * 0.028 * (rand(Math.floor(b * 8)) - 0.5),
    // A band of noise only rolls through where the tape is hurt.
    band: g > 0.12 ? ((b * 0.4) % 1.3) - 0.15 : -1,
    dim: 1,
    roll: clamp(bump(b, 28.15, 0.25) + bump(b, 118.1, 0.2)) * 0.12 + bump(b, 244.1, 0.2) * 0.1,
  };
}

"""Composes the music, places voice and effects, and writes the final mix.

Usage: audio.py <voice dir> <effects dir> <out.wav>   (cues.json holds every time)
The music is original: F sharp minor, 120 BPM, one chord per two-second bar.
"""
import json, pathlib, subprocess, sys
import numpy as np
from scipy.signal import butter, fftconvolve, resample_poly, sosfilt
import soundfile as sf

SR = 48000
voice_dir, fx_dir, out = map(pathlib.Path, sys.argv[1:4])
cues = json.loads((pathlib.Path(__file__).parent / "cues.json").read_text())
N = int(cues["duration"] * SR)
BEAT = 60 / cues["bpm"]
rng = np.random.default_rng(8787)

def db(x): return 10 ** (x / 20)
def hz(note): return 440 * 2 ** ((note - 69) / 12)
def filt(x, kind, freq, order=2): return sosfilt(butter(order, freq, kind, fs=SR, output="sos"), x, axis=-1)
def secs(d): return np.arange(int(d * SR)) / SR
def bus(): return np.zeros((2, N + SR * 6))
def place(track, sound, at, gain=1.0, pan=0.0):
    i = int(round(at * SR))
    if i < 0: sound, i = sound[..., -i:], 0
    sound = np.atleast_2d(sound)
    n = min(sound.shape[-1], track.shape[-1] - i)
    sides = np.array([[np.cos((pan + 1) * np.pi / 4)], [np.sin((pan + 1) * np.pi / 4)]]) * 2**0.5
    track[:, i : i + n] += sound[:, :n] * gain * (sides if sound.shape[0] == 1 else 1)
def ends(x, a=0.002, r=0.01):
    n, m = int(a * SR), int(r * SR)
    x = x.copy(); x[..., :n] *= np.linspace(0, 1, n); x[..., -m:] *= np.linspace(1, 0, m)
    return x

# ---------- instruments ----------
def kick():
    t = secs(0.42)
    return ends(np.tanh(1.7 * np.sin(2 * np.pi * (46 * t + 118 / 34 * (1 - np.exp(-34 * t)))) * np.exp(-8.5 * t)) + 0.25 * rng.normal(size=t.size) * np.exp(-500 * t))
def clap():
    t = secs(0.3)
    env = sum(np.where(t >= d, np.exp(-(t - d) * 190), 0) for d in (0, 0.011, 0.022)) * 0.5 + np.where(t >= 0.03, np.exp(-(t - 0.03) * 22), 0)
    return ends(filt(filt(rng.normal(size=t.size), "high", 900), "low", 6500) * env)
def hat(decay):
    t = secs(0.25)
    return ends(filt(rng.normal(size=t.size), "high", 7800, 4) * np.exp(-t * decay))
def pluck(note, d=0.9, bright=1.0):
    t, f, x = secs(d), hz(note), 0
    for k in range(1, 15):
        if f * k < 15000:
            for detune in (0.9985, 1.0015):
                x = x + np.sin(2 * np.pi * f * k * detune * t + k) / k * np.exp(-t * (4 + k * 3.0 / bright))
    return ends(x * 0.4, r=0.05)
def bell(note):
    t, f = secs(1.6), hz(note)
    return ends(np.sin(2 * np.pi * f * t + 1.6 * np.exp(-9 * t) * np.sin(2 * np.pi * f * 3.01 * t)) * np.exp(-4.2 * t), r=0.1)
def bass(note, d):
    t, f = secs(d), hz(note)
    x = sum(np.sin(2 * np.pi * f * k * t) / k * np.exp(-t * k * 1.6) for k in range(1, 10))
    return ends(np.tanh(1.3 * (0.7 * x + 0.8 * np.sin(2 * np.pi * f * t))), 0.004, 0.03)
def pad(notes, d, cutoff):
    t, sides = secs(d + 0.6), []
    for side in (0, 1):
        x = 0
        for n in notes:
            for c in (-0.09, 0.0, 0.08):
                f = hz(n + c + (0.03 if side else -0.03))
                x = x + 2 * ((f * t + rng.random()) % 1) - 1
        sides.append(x)
    x = filt(np.array(sides) / len(notes) / 3, "low", cutoff, 4)
    return ends(x, 0.25, 0.6)

KICK, CLAP, HAT, OPEN = kick(), clap(), hat(75), hat(16)
# F#m, D, A, E: chord notes, then the bass root.
CHORDS = [([54, 61, 64, 69], 30), ([54, 57, 62, 69], 26), ([57, 61, 64, 69], 33), ([56, 59, 64, 71], 28)]
chord_at = lambda t: CHORDS[int(t // 2) % 4]

drums, low, keys, pads, bells = bus(), bus(), bus(), bus(), bus()
kicks = []
def hit_kick(at, gain=1.0): place(drums, KICK, at, 0.85 * gain); kicks.append((at, gain))

def groove(a, b, full=True, melody=False):
    for i in range(round((b - a) / BEAT)):
        t = a + i * BEAT
        hit_kick(t)
        if i % 2: place(drums, CLAP, t, 0.34)
        place(drums, OPEN, t + BEAT / 2, 0.13, 0.15)
        for q in range(4): place(drums, HAT, t + q * BEAT / 4 + (0.012 if q % 2 else 0), (0.10, 0.045, 0.08, 0.055)[q], -0.25)
    steps = [0, 0.75, 1.0, 1.5, 2.25, 3.0, 3.5]
    for bar in np.arange(a, b, 2):
        notes, root = chord_at(bar)
        for s in steps:
            if bar + s * BEAT < b: place(low, bass(root + (12 if s in (1.5, 3.5) else 0), 0.24), bar + s * BEAT, 0.42)
        if full: arp(bar, min(bar + 2, b), 0.12)
        if melody:
            for s, n in ((0, 3), (1.5, 2), (2.5, 3), (3.25, 1)): place(keys, pluck(notes[n] + 12, 1.2, 1.6), bar + s * BEAT, 0.085, 0.3)

def arp(a, b, gain, bright=1.0, every=0.25):
    order = [0, 2, 1, 3, 2, 1, 3, 2]
    for i, t in enumerate(np.arange(a, b - 1e-6, BEAT * every)):
        notes, _ = chord_at(t)
        place(keys, pluck(notes[order[i % 8]] + 12, 0.7, bright), t, gain * (1.15 if i % 4 == 0 else 0.8), 0.55 * (-1) ** i)

def chords(a, b, gain, cutoff):
    for t in np.arange(a, b, 2): place(pads, pad(chord_at(t)[0], min(2, b - t), cutoff), t, gain)

# ---------- arrangement, bar by bar ----------
chords(0, 11.5, 0.34, 1100)
arp(0, 4, 0.16, 0.7, 0.5); arp(4, 8, 0.17, 0.8, 0.5); arp(8, 11.5, 0.17, 1.1)
for t in (4.05, 5.55, 7.05): hit_kick(t, 0.8); place(low, bass(30, 0.9), t, 0.35)
for i, t in enumerate(np.arange(8, 11.75, BEAT / 2)): place(drums, HAT, t, 0.04 + i * 0.007)
for i, t in enumerate(np.arange(10, 11.75, BEAT / 4)): place(drums, CLAP, t, 0.03 + i * 0.014)
# The name arrives.
hit_kick(12, 1.2); chords(12, 18, 0.34, 2200); place(low, bass(30, 1.9), 12, 0.5)
for t in (14, 16): place(low, bass(chord_at(t)[1], 1.8), t, 0.4); hit_kick(t, 0.8)
arp(14, 18, 0.10); [place(drums, HAT, t, 0.08) for t in np.arange(16, 18, BEAT / 2)]
groove(18, 29.5); chords(18, 30, 0.20, 1500)
groove(30, 41.5, melody=True); chords(30, 42, 0.22, 1900)
# Breakdown for the file, then the dark page.
chords(42, 50, 0.30, 1200); arp(42, 50, 0.10, 0.8, 0.5)
for t in np.arange(42, 50, 2): hit_kick(t, 0.7); place(low, bass(chord_at(t)[1], 1.6), t, 0.34)
place(pads, pad([54, 55, 61, 66], 4.0, 900), 50, 0.42)
for t in (50, 50.75, 52, 52.75, 53.5): hit_kick(t, 0.55)
for i, t in enumerate(np.arange(52, 54, BEAT / 4)): place(drums, HAT, t, 0.03 + i * 0.005)
hit_kick(54.5, 1.2); place(pads, pad(CHORDS[0][0], 1.5, 2600), 54.5, 0.34); place(low, bass(30, 1.4), 54.5, 0.5)
groove(56, 66, melody=True); chords(56, 66, 0.22, 1900)
place(pads, pad(CHORDS[1][0], 1.7, 1200), 66, 0.30)
# The tested apps.
groove(68, 74, melody=True); chords(68, 74, 0.22, 1900)
place(pads, pad(CHORDS[1][0], 1.7, 1200), 74, 0.30)
# End card.
hit_kick(76, 1.1); chords(76, 82, 0.32, 2000); arp(78, 82, 0.09, 0.9, 0.5)
for t in (76, 78, 80): place(low, bass(chord_at(t)[1], 1.8), t, 0.42)
place(pads, pad([54, 61, 66, 69, 73], 2.0, 1600), 82, 0.30); place(low, bass(30, 2.0), 82, 0.36)
for b in cues["bells"]: place(bells, bell(b["note"]), b["at"], 0.16, 0.2)

# ---------- space and movement ----------
t = secs(2.2)
room = np.array([filt(rng.normal(size=t.size) * np.exp(-t * 3.4), "high", 350) for _ in range(2)])
room /= np.sqrt((room**2).sum(axis=1, keepdims=True))
def reverb(x, amount): return x + amount * np.array([fftconvolve(x[c], room[c])[: x.shape[1]] for c in (0, 1)])
def echo(x, amount):
    y = x.copy()
    for k in range(1, 4):
        d = int(k * 0.75 * BEAT * SR)
        y[:, d:] += (x[::-1] if k % 2 else x)[:, :-d] * amount**k
    return y
pump = np.ones(N + SR * 6)
for at, g in kicks:
    i, n = int(at * SR), int(0.32 * SR)
    pump[i : i + n] = np.minimum(pump[i : i + n], 1 - 0.55 * min(g, 1) * (1 - np.linspace(0, 1, n)) ** 1.6)
# Kick and bass carry far more energy than they seem to, so they sit well under the notes.
drums = filt(drums, "high", 38)
low = filt(low, "high", 38)
music = drums * 0.5 + low * pump * 0.3 + reverb(echo(keys, 0.36), 0.25) * pump * 2.4 + reverb(filt(pads, "high", 140), 0.35) * pump * 2.6 + reverb(echo(bells, 0.4), 0.4) * 1.6
music = music[:, :N]

# ---------- effects ----------
# start, end and the moment inside the file that lands on the cue
CUT = {"typing": (0.08, 3.4, 0.10), "click": (0.08, 0.38, 0.10), "whoosh": (0, 1.6, 0.75), "impact": (0, 3.0, 0.02), "riser": (0, 4.05, 3.95), "chime": (0, 2.0, 0.05), "success": (0, 2.2, 0.05)}
def load(name):
    raw = subprocess.run(["ffmpeg", "-v", "error", "-i", str(fx_dir / f"sfx-{name}.m4a"), "-f", "f32le", "-ac", "2", "-ar", str(SR), "-"], capture_output=True, check=True).stdout
    a, b, anchor = CUT[name]
    return ends(np.frombuffer(raw, np.float32).reshape(-1, 2).T.astype(float)[:, int(a * SR) : int(b * SR)], 0.003, 0.03), anchor - a
library = {name: load(name) for name in CUT}
effects = np.zeros((2, N))
for e in cues["effects"]:
    sound, anchor = library[e["name"]]
    if e.get("length"): sound = ends(sound[:, : int(e["length"] * SR)], 0.003, 0.08)
    place(effects, sound, e["at"] - anchor, db(e["db"]))

# ---------- voice ----------
speech = np.zeros(N)
for line in cues["voice"]:
    x, rate = sf.read(voice_dir / f"{line['id']}.wav")
    x = filt(resample_poly(x, SR, rate), "high", 85)
    x = x / np.sqrt(np.mean(x[np.abs(x) > 0.02] ** 2)) * db(-19)
    i = int(line["at"] * SR); speech[i : i + x.size] += ends(x, 0.005, 0.03)
level = np.sqrt(filt(speech**2, "low", 12, 1).clip(0)) + 1e-9
speech = speech * np.minimum(1, (level / db(-20)) ** -0.35)  # gentle levelling of loud words
talk = np.clip(np.array([filt((level > db(-42)).astype(float), "low", 3, 1)]), 0, 1)[0]
air = np.array([fftconvolve(speech, room[c])[:N] for c in (0, 1)]) * 0.035

music *= db(-19) / np.sqrt(np.mean(music[:, 18 * SR : 29 * SR] ** 2))
mix = music * db(-8.5 * talk) + effects * db(-1) * db(-3 * talk) + speech * db(4.0) + air
fade = np.ones(N); fade[int(83.0 * SR) :] = np.linspace(1, 0, N - int(83.0 * SR)) ** 1.5
mix *= fade
peak = np.abs(mix).max()
sf.write(out, (mix / peak * 0.7).T, SR, subtype="PCM_24")
if len(sys.argv) > 4:  # stems for checking the balance
    np.savez(sys.argv[4], music=(music * db(-8.5 * talk) * fade)[:, ::4], speech=(speech * db(4.0) * fade)[::4], effects=(effects * db(-1) * db(-3 * talk) * fade)[:, ::4], raw=music[:, ::4])
print("peak before scaling", round(float(peak), 2))

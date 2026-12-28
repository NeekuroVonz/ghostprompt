"""Composes the music, makes the effects, places the voice and writes the mix.

Usage: audio.py <out.wav> [stems.npz]     (cues.json and voice.json hold every time)
The music is original: phonk at 116 BPM in F sharp phrygian, made of a cowbell and a distorted 808, on a tape that is not well.
"""
import json, pathlib, subprocess, sys
import numpy as np
from scipy.signal import butter, fftconvolve, resample_poly, sosfilt
import soundfile as sf

SR = 48000
here = pathlib.Path(__file__).parent
cues = json.loads((here / "cues.json").read_text())
spoken = json.loads((here / "voice.json").read_text())
BEAT = 60 / cues["bpm"]
N = int(cues["beats"] * BEAT * SR)
rng = np.random.default_rng(8787)

def db(x): return 10 ** (x / 20)
def hz(note): return 440 * 2 ** ((note - 69) / 12)
def filt(x, kind, freq, order=2): return sosfilt(butter(order, freq, kind, fs=SR, output="sos"), x, axis=-1)
def secs(d): return np.arange(int(d * SR)) / SR
def bus(): return np.zeros((2, N + SR * 6))
def place(track, sound, beat, gain=1.0, pan=0.0, early=0.0):
    i = int(round((beat * BEAT - early) * SR))
    sound = np.atleast_2d(sound)
    if i < 0: sound, i = sound[:, -i:], 0
    n = min(sound.shape[-1], track.shape[-1] - i)
    sides = np.array([[np.cos((pan + 1) * np.pi / 4)], [np.sin((pan + 1) * np.pi / 4)]]) * 2**0.5
    track[:, i : i + n] += sound[:, :n] * gain * (sides if sound.shape[0] == 1 else 1)
def ends(x, a=0.002, r=0.01):
    n, m = int(a * SR), int(r * SR)
    x = x.copy(); x[..., :n] *= np.linspace(0, 1, n); x[..., -m:] *= np.linspace(1, 0, m)
    return x
def sweep(f): return 2 * np.pi * np.cumsum(f) / SR
def noise(n): return rng.normal(size=n)

# ---------- instruments ----------
def kick():
    t = secs(0.36)
    return ends(np.tanh(2.6 * np.sin(sweep(48 + 190 * np.exp(-42 * t))) * np.exp(-9 * t)) + 0.3 * noise(t.size) * np.exp(-450 * t))
def clap():
    t = secs(0.32)
    env = sum(np.where(t >= d, np.exp(-(t - d) * 170), 0) for d in (0, 0.012, 0.024)) * 0.5 + np.where(t >= 0.034, np.exp(-(t - 0.034) * 20), 0)
    return ends(np.tanh(1.8 * filt(filt(noise(t.size), "high", 800), "low", 7500) * env))
def hat(decay):
    t = secs(0.25)
    return ends(filt(noise(t.size), "high", 7800, 4) * np.exp(-t * decay))
def cowbell(note, d=0.42):
    """The bell of the 808: two square waves a little less than a fifth apart, here tuned to the melody."""
    t, f = secs(d), hz(note)
    x = sum(np.tanh(6 * np.sin(2 * np.pi * f * r * t)) * a for r, a in ((1, 1.0), (1.4815, 0.62)))
    x = filt(filt(x, "high", f * 0.8), "low", 6500)
    return ends(np.tanh(1.4 * x * (0.75 * np.exp(-26 * t) + 0.5 * np.exp(-7 * t))), 0.001, 0.05)
def bass(note, d, slide=0):
    t = secs(d)
    f = hz(note) * 2 ** (slide / 12 * np.clip((t - d * 0.45) / (d * 0.3), 0, 1)) * (1 + 1.2 * np.exp(-60 * t))
    x = np.sin(sweep(f)) * np.exp(-1.1 * t)
    return ends(filt(np.tanh(4.2 * x) + 0.35 * np.tanh(12 * x), "low", 2600), 0.003, 0.03)
def pad(notes, d, cutoff):
    t = secs(d + 0.6)
    sides = [sum(2 * ((hz(n + c + s) * t + rng.random()) % 1) - 1 for n in notes for c in (-0.09, 0, 0.08)) for s in (-0.03, 0.03)]
    return ends(filt(np.array(sides) / len(notes) / 3, "low", cutoff, 4), 0.2, 0.6)
KICK, CLAP, HAT, OPEN = kick(), clap(), hat(80), hat(17)
# Two bars of melody in eighths, then an answer. 78 is F sharp.
RIFF = [78, 0, 78, 81, 0, 78, 79, 0, 78, 0, 76, 73, 0, 76, 79, 76]
REPLY = [78, 0, 78, 85, 0, 83, 81, 0, 79, 0, 78, 79, 0, 76, 73, 74]
ROOTS = [(0, 30, 1.4, 0), (1.5, 30, 0.45, 0), (2.5, 30, 0.45, 0), (3, 31, 0.9, 0), (4, 30, 1.4, 0), (5.5, 28, 0.45, 0), (6.5, 28, 0.45, 0), (7, 31, 0.9, -5)]

drums, low, bells, pads = bus(), bus(), bus(), bus()
kicks = []
def boom(beat, gain=1.0): place(drums, KICK, beat, 0.9 * gain); kicks.append((beat, gain))
def groove(a, b, start=None, melody=1.0, bottom=1.0, hats=1.0, claps=1.0):
    """`start` is the beat on which the two bars of the riff begin."""
    start = a if start is None else start
    for i in range(int(round((b - a) * 4))):
        beat = a + i / 4
        q, pos = i % 4, (beat - start) % 16
        if q == 0:
            boom(beat, 1 if bottom else 0.8)
            if round(beat - start) % 2: place(drums, CLAP, beat, 0.42 * claps)
        if q == 2: place(drums, OPEN, beat, 0.15 * hats, 0.15)
        place(drums, HAT, beat + (0.03 if q % 2 else 0), (0.11, 0.05, 0.09, 0.07)[q] * hats, -0.25)
        if pos % 8 > 7 and q: place(drums, HAT, beat + 0.125, 0.06 * hats, 0.3)  # a roll into the next bar
        if q % 2 == 0 and melody:
            n = (RIFF if pos < 8 else REPLY)[int(pos % 8 * 2)]
            if n: place(bells, cowbell(n), beat, 0.30 * melody * (1.12 if q == 0 else 0.9), 0.18 * (-1) ** i)
        for at, root, length, slide in ROOTS:
            if bottom and abs(pos % 8 - at) < 1e-6: place(low, bass(root, min(length, b - beat) * BEAT, slide), beat, 0.5 * bottom)
def fill(b):
    """Four fast claps before a new part."""
    for k in range(4): place(drums, CLAP, b - 1 + k / 4, 0.14 + 0.07 * k)
def stab(beat, length=1.8, gain=1.0):
    boom(beat, 1.1 * gain); place(low, bass(30, length * BEAT), beat, 0.55 * gain); place(drums, CLAP, beat, 0.3 * gain)
def bed(a, b, notes, cutoff, gain): place(pads, pad(notes, (b - a) * BEAT, cutoff), a, gain)

# ---------- arrangement, in beats ----------
DARK, OPENED = [54, 61, 66, 67], [54, 61, 66, 69]
def dread(a, b, gain=1.0):
    """Hardly any music: a low chord and a bell that is out of tune."""
    bed(a, b, [30, 42, 43], 260, 0.9 * gain)
    for k, n in enumerate((78, 79, 78, 73)):
        if a + 1 + k * 3 < b - 1: place(bells, cowbell(n - 12.4, 1.2), a + 1 + k * 3, 0.16 * gain, 0.3 * (-1) ** k)
dread(0, 15.5); stab(4.36, 1.6, 0.8)
for h in (16, 18, 20): stab(h, 1.2)
for i in range(24):
    place(drums, HAT, 16 + i / 4, 0.05 + i * 0.002)
stab(22.6, 1.4)
for i in range(12): place(drums, CLAP, 24 + i / 4, 0.05 + i * 0.02)
for k in range(3): boom(24 + k, 0.6 + k * 0.08)
bed(22.6, 26, DARK, 1500, 0.35)
# The power goes at 27. One beat of nothing, then it is here.
stab(28, 1.8, 1.2); groove(30, 40, 28); fill(36)
groove(40, 54, 40, melody=0.45, claps=0.8); fill(46); groove(54, 63.5, 54, melody=0.6); fill(54); groove(66, 70, 54, melody=0.6)
bed(70, 76, DARK, 700, 0.55); [boom(k, 0.5) for k in (70, 71, 72, 73)]; stab(73.8, 0.8); stab(75.15, 0.6)
groove(77, 87, 77, melody=0.55); closed = (77, 87.7)  # the shield is off: the music is behind a wall
groove(88, 108, 88, melody=0.6); fill(88)
bed(108, 117.3, [42, 48, 54, 55], 520, 0.8)
for k in np.arange(108, 117, 2): boom(k, 0.6); boom(k + 0.5, 0.4)
for k in (110.5, 112.5, 114.5, 115.5, 116.5): place(bells, cowbell(60, 0.8), k, 0.12)
stab(118, 0.5, 1.2)  # and the tape is paused
groove(120, 128, 120, melody=0.5); fill(128)
groove(128, 138.5, 128); groove(139, 151.5, 139, melody=0.5); fill(139)
groove(152, 166.8, 152); fill(152); groove(167, 178.5, 167, melody=0.7); fill(167)
bed(178.6, 182.6, DARK, 1100, 0.5)
for i in range(16): place(drums, CLAP, 178.75 + i / 4, 0.05 + i * 0.014)
stab(183, 1.8, 1.2); groove(184, 187, 183)
groove(187, 193, 187, melody=0.8)
for a, b in ((193, 205), (205, 217), (217, 223)): groove(a, b, a, melody=0.42, claps=0.7, hats=0.8); fill(a)
bed(223, 232, OPENED, 1300, 0.55); [boom(k, 0.55) for k in (223, 225, 227)]; place(low, bass(30, 1.6), 223, 0.4)
dread(232, 240.5, 0.9); stab(241, 1.8)
groove(244, 260); place(low, bass(30, 0.4), 260, 0.5)

# ---------- space and movement ----------
t = secs(1.8)
room = np.array([filt(noise(t.size) * np.exp(-t * 4.2), "high", 400) for _ in range(2)])
room /= np.sqrt((room**2).sum(axis=1, keepdims=True))
def reverb(x, amount): return x + amount * np.array([fftconvolve(x[c], room[c])[: x.shape[1]] for c in (0, 1)])
pump = np.ones(N + SR * 6)
for beat, g in kicks:
    i, n = int(beat * BEAT * SR), int(0.26 * SR)
    pump[i : i + n] = np.minimum(pump[i : i + n], 1 - 0.7 * min(g, 1) * (1 - np.linspace(0, 1, n)) ** 1.5)
music = (filt(drums, "high", 36) * 0.40 + filt(drums, "high", 1500) * 0.35) + (filt(low, "high", 36) * 0.27 + filt(low, "high", 160) * 0.35) * pump + reverb(bells, 0.22) * (0.5 + 0.5 * pump) * 1.75 + reverb(filt(pads, "high", 120), 0.3) * 1.1
music = np.tanh(music * 1.25) / 1.25  # glues it together, and phonk likes to be a bit too loud
a, b = (int(x * BEAT * SR) for x in closed)
wall = np.clip(np.minimum((np.arange(music.shape[1]) - a) / (0.6 * SR), 1 - (np.arange(music.shape[1]) - b) / (0.03 * SR)), 0, 1)
music = music * (1 - wall) + filt(music, "low", 480, 3) * 1.05 * wall
# The tape goes back, at twice the speed, and the music with it.
a, b = int(63.4 * BEAT * SR), int(65.2 * BEAT * SR)
music[:, a : b + int(0.1 * SR)] = 0
music[:, a:b] = ends(music[:, a - 2 * (b - a) : a][:, ::-1][:, ::2] * 0.8, 0.01, 0.03)
# An old tape never runs quite evenly.
t = np.arange(N) / SR
wow = np.arange(N) + SR * (0.0011 * np.sin(2 * np.pi * 0.6 * t) + 0.00005 * np.sin(2 * np.pi * 7.3 * t))
music = np.array([np.interp(wow, np.arange(music.shape[1]), c) for c in music])

# ---------- effects ----------
def up(p): return 2 ** (p / 12)
def glitch(p):
    """A torn piece of tape: noise and a broken tone, chopped up."""
    r = np.random.default_rng(int(p * 97) + 5); t = secs(0.34); step = (t * 38).astype(int)
    gate = (r.random(16) > 0.35)[step % 16]; tone = np.sign(np.sin(sweep(np.array(r.choice([92, 184, 370, 1480, 2960], 16))[step % 16].astype(float))))
    x = filt(noise(t.size), "bandpass", (700, 7000)) * 0.9 + tone * 0.35
    return ends(np.round(np.tanh(x * 1.5) * 6) / 6 * (0.15 + 0.85 * gate) * np.exp(-8 * t), 0.001, 0.05)
def snow(p):
    t = secs(0.26); return ends(filt(filt(noise(t.size), "high", 500), "low", 9000) * np.interp(t, [0, 0.11, 0.26], [0.5, 1, 0]), 0.004, 0.03)
def eat(p):
    """A word is swallowed by static."""
    r = np.random.default_rng(int(p) + 40); t = secs(0.30); f = r.uniform(500, 2600, 12)[(t * 40).astype(int) % 12] * np.exp(-3.5 * t)
    return ends(np.tanh(2 * np.sin(sweep(f))) * 0.5 * np.exp(-6 * t) + filt(noise(t.size), "bandpass", (1500, 6000)) * np.interp(t, [0, 0.12, 0.3], [0.1, 0.7, 0]), 0.002, 0.05)
def beep(p):
    t = secs(0.13); return ends(np.sign(np.sin(2 * np.pi * 988 * up(p) * t)) * 0.4 + np.sin(2 * np.pi * 988 * up(p) * t), 0.002, 0.01)
def rewind(p):
    t = secs(0.75); f = 900 + 2100 * t / 0.75 + 260 * np.sin(2 * np.pi * 19 * t)
    return ends(np.sin(sweep(f)) * 0.5 + filt(noise(t.size), "bandpass", (1200, 5000)) * (0.6 + 0.4 * np.sin(2 * np.pi * 27 * t)), 0.03, 0.03)
def dies(p):
    """An old monitor is switched off."""
    t = secs(0.9); return ends(np.sin(sweep(70 * np.exp(-3 * t) + 25)) * np.exp(-5 * t) * 1.2 + np.sin(sweep(15700 * np.exp(-1.1 * t))) * 0.05 * np.exp(-3 * t) + filt(noise(t.size), "high", 2500) * np.exp(-34 * t) * 0.8)
def wakes(p):
    t = secs(0.7); return ends(np.sin(sweep(36 + 90 * np.exp(-9 * t))) * np.exp(-5 * t) * 1.3 + filt(noise(t.size), "high", 1200) * np.exp(-9 * t) * 0.6)
def alarm(p):
    t = secs(0.9); return ends(np.tanh(3 * np.sin(sweep(np.where((t * 7).astype(int) % 2, 740, 554)))) * np.exp(-1.5 * t) * 0.8, r=0.1)
MADE = {f.__name__: f for f in (glitch, snow, eat, beep, rewind, dies, wakes, alarm)}
# From openmotion. start, end and the moment inside the file that lands on the cue.
CUT = {"typing": (0.08, 3.4, 0.10), "click": (0.08, 0.38, 0.10), "whoosh": (0, 1.6, 0.75), "impact": (0, 3.0, 0.02), "riser": (0, 4.05, 3.95), "chime": (0, 2.0, 0.05), "success": (0, 2.2, 0.05)}
def load(name):
    raw = subprocess.run(["ffmpeg", "-v", "error", "-i", str(here / f"audio/effects/sfx-{name}.m4a"), "-f", "f32le", "-ac", "2", "-ar", str(SR), "-"], capture_output=True, check=True).stdout
    a, b, anchor = CUT[name]
    x = ends(np.frombuffer(raw, np.float32).reshape(-1, 2).T.astype(float)[:, int(a * SR) : int(b * SR)], 0.003, 0.03)
    return x / np.abs(x).max(), anchor - a
# Soft sounds that would drown in the beat.
LIFT = {"typing": 14, "eat": 3, "glitch": 3, "beep": 2, "click": 2, "impact": 2, "snow": 2}
library = {name: load(name) for name in CUT}
effects = np.zeros((2, N))
for e in cues["effects"]:
    if e["name"] in CUT: sound, early = library[e["name"]]
    else:
        sound, early = MADE[e["name"]](e.get("pitch", 0)), 0
        sound = sound / np.abs(sound).max()
    if e.get("length"): sound = ends(sound[..., : int(e["length"] * SR)], 0.003, 0.08)
    place(effects, sound, e["beat"], db(e["db"] - 2 + LIFT.get(e["name"], 0)), 0, early)

# ---------- voice ----------
speech, close = np.zeros(N + SR), np.zeros(N + SR)
for line in cues["voice"]:
    x, rate = sf.read(here / f"audio/voice/{line['id']}.wav")
    x = filt(resample_poly(x, SR, rate), "high", 85)
    x = x / np.sqrt(np.mean(x[np.abs(x) > 0.02] ** 2)) * db(-19 + line.get("loud", 0))
    if line.get("who") == "villain": x = np.tanh(x * 4) / 3.2 + 0.5 * np.roll(x, int(0.018 * SR))
    if line.get("who") == "ai":  # it comes out of the little speaker of the monitor
        x = np.tanh(filt(x, "bandpass", (260, 4200)) * 5) / 4.2 + 0.25 * np.roll(x, int(0.011 * SR))
    i = int(spoken[line["id"]]["at"] * SR); speech[i : i + x.size] += ends(x, 0.005, 0.03)
    if line.get("who", "ghost") == "ghost": close[i : i + x.size] += ends(x, 0.005, 0.03)
speech = speech[:N]
level = np.sqrt(filt(speech**2, "low", 12, 1).clip(0)) + 1e-9
speech = speech * np.minimum(1, (level / db(-20)) ** -0.35)  # gentle levelling of loud words
speech = 0.32 * np.tanh(speech / 0.32)  # and no hard first consonants
talk = np.clip(filt((level > db(-42)).astype(float), "low", 4, 1), 0, 1)
wet = np.array([fftconvolve(speech, room[c])[:N] for c in (0, 1)]) * 0.03 + np.array([fftconvolve(close, room[c])[:N] for c in (0, 1)]) * 0.09  # the ghost is in the room

# What a tape sounds like when nobody speaks. The power is off from 27 to 28 and at the very end.
t = np.arange(N) / SR
hum = sum(np.sin(2 * np.pi * 50 * k * t) * g for k, g in ((1, 1), (2, 0.8), (3, 0.35), (6, 0.12))) * db(-50)
hiss = np.array([filt(filt(noise(N), "high", 1500), "low", 9000) for _ in (0, 1)]) * db(-60)
alive = np.interp(t / BEAT, [0, 26.95, 27, 27.95, 28, 260.4, 260.5, 262], [1, 1, 0, 0, 1, 1, 0, 0])
room_tone = (hum + hiss * (1 + 0.3 * np.sin(2 * np.pi * 0.23 * t))) * alive

ref = music[:, int(30 * BEAT * SR) : int(40 * BEAT * SR)]
music *= db(-17) / np.sqrt(np.mean(ref**2))
DUCK = -11.0
# The voice also gets its own place in the notes, not only in the volume.
ducked = music - 0.6 * filt(music, "bandpass", (900, 3600)) * talk
mix = ducked * db(DUCK * talk) + effects * db(-6 * talk) + speech * db(4.6) + wet + room_tone
fade = np.ones(N); k = int(1.0 * BEAT * SR); fade[-k:] = np.linspace(1, 0, k) ** 1.5
mix *= fade
peak = np.abs(mix).max()
sf.write(sys.argv[1], (mix / peak * 0.7).T, SR, subtype="PCM_24")
if len(sys.argv) > 2:  # stems for checking the balance
    np.savez(sys.argv[2], music=(ducked * db(DUCK * talk) * fade)[:, ::4], speech=(speech * db(4.6) * fade)[::4], effects=(effects * db(-6 * talk) * fade)[:, ::4], raw=music[:, ::4])
print("peak before scaling", round(float(peak), 2))

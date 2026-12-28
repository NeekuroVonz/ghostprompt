"""Speaks every line in cues.json with Kokoro and writes voice.json (when each word starts) and the captions.

Usage: voice.py <model dir> <output dir>

The ghost is `bf_emma`, slowed down like a tape, with a whisper laid over it. The AI is `am_michael`,
and the bad web page is the same voice on a much slower tape.
"""
import json, pathlib, sys
import numpy as np, soundfile as sf
from kokoro_onnx import Kokoro
from scipy.ndimage import gaussian_filter1d
from scipy.signal import butter, istft, resample_poly, sosfilt, stft

HERE = pathlib.Path(__file__).parent
models, out = map(pathlib.Path, sys.argv[1:3])
out.mkdir(parents=True, exist_ok=True)
cues = json.loads((HERE / "cues.json").read_text())
kokoro = Kokoro(str(models / "model.onnx"), str(models / "voices.bin"))
BEAT = 60 / cues["bpm"]
TAPE = {"ghost": ("bf_emma", 1.14, 92), "ai": ("am_michael", 1.1, 97), "villain": ("am_michael", 1.1, 84)}  # voice, speed, tape speed in %


def speak(text, name, speed, tape):
    audio, rate = kokoro.create(text.strip(), voice=name, speed=speed, lang="en-us")
    audio = resample_poly(audio, 100, tape)
    loud = np.flatnonzero(np.abs(audio) > 0.01)
    return audio[max(0, loud[0] - rate // 100) : loud[-1] + rate // 20], rate


def whisper(audio, rate):
    """The same words without a voice: noise in the shape of the speech."""
    n = 1024 if rate < 30000 else 2048
    _, _, z = stft(audio, rate, nperseg=n)
    shape = gaussian_filter1d(np.abs(z), 5, axis=0)  # wider than the gaps between the tones of a voice
    noise = np.random.default_rng(313).normal(size=len(audio))
    _, _, hiss = stft(noise, rate, nperseg=n)
    _, x = istft(hiss * shape, rate, nperseg=n)
    x = sosfilt(butter(2, 700, "high", fs=rate, output="sos"), np.resize(x, len(audio)))
    return x * np.sqrt(np.mean(audio**2) / np.mean(x**2))


def word_times(audio, rate, words):
    """Shares one part of a line among its words by phonemes, then moves to the nearest quiet moment."""
    size = rate // 100
    level = np.sqrt((audio[: len(audio) // size * size].reshape(-1, size) ** 2).mean(1))
    end = np.flatnonzero(level > level.max() * 0.06)[-1] + 1
    weight = [len(kokoro.tokenizer.phonemize(w, "en-us").replace(" ", "")) + 0.6 for w in words]
    times, t = [], 1.0
    for w in weight:
        near = range(max(0, int(t) - 5), min(len(level), int(t) + 6)) if times else [1]
        times.append(min(near, key=lambda k: level[k]) / 100)
        t += (end - 1) * w / sum(weight)
    return times


result, lines = {}, cues["voice"]
for line, following in zip(lines, lines[1:] + [{"beat": cues["beats"]}]):
    name, speed, tape = TAPE[line.get("who", "ghost")]
    # "|" splits a line into parts, so that the start of each part is known exactly.
    pieces, words, rate = [], [], 24000
    for part in line["text"].split("|"):
        audio, rate = speak(part, name, speed * line.get("speed", 1), tape)
        at = sum(map(len, pieces)) / rate
        spoken = part.split()
        words += [[w, round(float(at + x), 3)] for w, x in zip(spoken, word_times(audio, rate, spoken))]
        pieces += [audio, np.zeros(int(rate * (0.02 if part.endswith(",") else 0.07)), audio.dtype)]
    audio = np.concatenate(pieces[:-1])
    if line.get("who", "ghost") == "ghost":
        audio = audio * 0.92 + whisper(audio, rate) * 0.2
    shown = line.get("show", line["text"].replace("|", "")).split()
    assert len(shown) == len(words), line
    words = [[w, x] for w, (_, x) in zip(shown, words)]
    sf.write(out / f"{line['id']}.wav", audio, rate)
    at = line["beat"] * BEAT
    result[line["id"]] = {"at": round(at, 4), "length": round(len(audio) / rate, 3), "words": words}
    gap = following["beat"] * BEAT - at - len(audio) / rate
    print(f"{line['id']} beat {line['beat']:6.1f} {at:6.2f}s +{len(audio) / rate:4.2f} gap {gap:5.2f}{'  <<<' if gap < 0.03 else ''}  {result[line['id']]['words']}")
(HERE / "voice.json").write_text(json.dumps(result, ensure_ascii=False, separators=(",", ":")).replace('},"', '},\n"') + "\n")
stamp = lambda s: f"{int(s // 3600):02}:{int(s // 60 % 60):02}:{int(s % 60):02},{round(s % 1 * 1000) % 1000:03}"
(HERE / "GhostPrompt-intro.en.srt").write_text("\n".join(f"{i}\n{stamp(v['at'])} --> {stamp(v['at'] + v['length'] + 0.25)}\n{' '.join(w for w, _ in v['words'])}\n" for i, v in enumerate(result.values(), 1)))

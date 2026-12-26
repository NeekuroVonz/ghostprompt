"""Speaks every line in cues.json with Kokoro. Usage: voice.py <model dir> <output dir>"""
import json, pathlib, sys
import numpy as np, soundfile as sf
from kokoro_onnx import Kokoro

models, out = map(pathlib.Path, sys.argv[1:3])
out.mkdir(parents=True, exist_ok=True)
cues = json.loads((pathlib.Path(__file__).parent / "cues.json").read_text())
kokoro = Kokoro(str(models / "model.onnx"), str(models / "voices.bin"))
lines = cues["voice"]
for line, following in zip(lines, lines[1:] + [{"at": cues["duration"]}]):
    audio, rate = kokoro.create(line["text"], voice="af_heart", speed=1.0, lang="en-us")
    loud = np.flatnonzero(np.abs(audio) > 0.01)
    audio = audio[max(0, loud[0] - 480) : loud[-1] + 2400]
    sf.write(out / f"{line['id']}.wav", audio, rate)
    end = line["at"] + len(audio) / rate
    print(f"{line['id']} {line['at']:5.1f} -> {end:5.2f}  gap {following['at'] - end:5.2f}  {line['text']}")

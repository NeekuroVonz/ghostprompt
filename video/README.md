# GhostPrompt intro film

136 seconds, 1920x1080, 60 fps, English voice. `GhostPrompt-intro.mp4` is the film, `GhostPrompt-intro.en.srt` its captions.

Every frame is a function of the time, so a change of words or timing is a new render, not a new edit. Everything is counted in beats at 116 BPM, so every cut lands on the music.

| File | Purpose |
| --- | --- |
| `cues.json` | Script and effects, with the beat of each one |
| `kit.js` | Time, motion, typing and the big letters |
| `film.js`, `film.css` | What is on the monitor. The app's window takes its colours and fonts from `src/styles.css` |
| `camera.js`, `tape.js` | The old camera that films the monitor, and what is wrong with the tape at each beat |
| `ui.json` | The app's real interface, recorded while the real proxy handled a made-up prompt |
| `voice.py`, `voice.json` | The voice (Kokoro) and the moment of every word |
| `audio.py` | Original music, effects and the mix |
| `render.mjs`, `shots.mjs` | Frame renderer, interface recorder |

## Render again

```bash
npm install && npm run film
```

```bash
python3 audio.py mix.wav
```

```bash
ffmpeg -i silent.mp4 -i mix.wav -af "volume=6.3dB,aresample=192000,alimiter=limit=0.83:attack=3:release=80:level=false,aresample=48000" -c:v libx264 -preset slow -crf 26 -c:a aac -b:a 256k -movflags +faststart GhostPrompt-intro.mp4
```

`render.mjs` uses Playwright's Chromium; set `CHROME` to use another one. `audio.py` needs numpy, scipy, soundfile and ffmpeg. New voice lines also need `kokoro-onnx` and the model from `onnx-community/Kokoro-82M-v1.0-ONNX` on Hugging Face (see `voice.py`).

## Sources

- **Voice:** Kokoro-82M, voices `bf_emma` and `am_michael` at another tape speed, with a whisper from `voice.py`, Apache 2.0.
- **Effects:** most are made by `audio.py`. Those in `audio/effects` are from [nexu-io/openmotion](https://github.com/nexu-io/openmotion), Apache 2.0. That repository does not say where each sound was recorded.
- **Music:** original, composed by `audio.py`.
- **On screen:** names, addresses and keys are made up.
- **Tested services:** see "Tested AI services" in the project README. Change the scene when that table changes.

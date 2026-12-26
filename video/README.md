# GhostPrompt intro film

84 seconds, 1920x1080, 60 fps, English voice. `GhostPrompt-intro.mp4` is the film, `GhostPrompt-intro.en.srt` its captions.

Every frame is a function of the time, so a change of words or timing is a new render, not a new edit.

| File | Purpose |
| --- | --- |
| `cues.json` | Script, and the time of every line, effect and bell |
| `film.js`, `film.css` | The nine scenes. Colours and fonts come from the app's `src/styles.css` |
| `ui.json` | The app's real interface, recorded while the real proxy handled a made-up prompt |
| `voice.py`, `audio.py` | Voice (Kokoro), original music and the mix |
| `render.mjs`, `shots.mjs` | Frame renderer, interface recorder |

## Render again

```bash
npm install && npm run film
```

```bash
python3 audio.py audio/voice audio/effects mix.wav
```

```bash
ffmpeg -i silent.mp4 -i mix.wav -af "volume=6.8dB,aresample=192000,alimiter=limit=0.83:attack=3:release=80:level=false,aresample=48000" -c:v copy -c:a aac -b:a 256k -movflags +faststart GhostPrompt-intro.mp4
```

`render.mjs` uses Playwright's Chromium; set `CHROME` to use another one. `audio.py` needs numpy, scipy, soundfile and ffmpeg. New voice lines also need `kokoro-onnx` and the model from `onnx-community/Kokoro-82M-v1.0-ONNX` on Hugging Face (see `voice.py`).

## Sources

- **Voice:** Kokoro-82M, voice `af_heart`, Apache 2.0.
- **Effects:** `audio/effects`, from [nexu-io/openmotion](https://github.com/nexu-io/openmotion), Apache 2.0. That repository does not say where each sound was recorded.
- **Music:** original, composed by `audio.py`.
- **On screen:** names, addresses and keys are made up.
- **Tested apps:** see "Tested apps" in the project README. Change the scene when that table changes.

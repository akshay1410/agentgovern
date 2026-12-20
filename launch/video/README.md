# Launch video

`video.html` is a 105 second, 1920x1080 animation with narration, music and sound
effects. Everything is driven by one timeline (`window.seek(t)`), so it renders
the same every time. The script is `narration.json`; scene lengths follow the
spoken lines.

- `audio.py narrate` speaks each line with Piper, polishes the voice (EQ,
  compressor, limiter) and writes the timeline and the caption text.
- `audio.py mix` builds the music bed (a pulse from the first reveal, a fuller
  groove near the end), ducks it under the voice, and adds a light room, risers
  and effects.
- Captions are burned in from the narration, so the video reads without sound.
- `render.mjs` runs both, captures every frame with Chrome and encodes
  `site/media/agentgovern-demo.mp4` with ffmpeg.

Needs Chrome, ffmpeg, and a Python venv with `piper-tts` and `numpy`, plus a
Piper voice file (the published one used `en_US-ryan-high`).

```sh
npm run build:site
python3 -m http.server 8123 --directory site &     # serve the built site
npm i --no-save playwright-core
PIPER_VOICE=/path/to/en_US-ryan-high.onnx PIPER_PY=/path/to/venv/bin/python \
  node launch/video/render.mjs http://127.0.0.1:8123 site/media/agentgovern-demo.mp4
```

# Launch video

`video.html` is a 51 second, 1920x1080 animation driven by a single timeline (`window.seek(t)`), so it renders the same every time.
`render.mjs` captures every frame with Chrome and encodes `site/media/agentgovern-demo.mp4` with ffmpeg. It also grabs two real screenshots of the live site for the browser and survey scenes.

```sh
npm run build:site
python3 -m http.server 8123 --directory site &     # serve the built site
npm i --no-save playwright-core                    # Chrome and ffmpeg must be installed
node launch/video/render.mjs http://127.0.0.1:8123 site/media/agentgovern-demo.mp4
```

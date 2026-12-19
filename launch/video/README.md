# Launch video

`video.html` is a 51 second, 1920x1080 animation driven by a single timeline (`window.seek(t)`), so it renders the same every time.
`render.mjs` captures every frame with Chrome and encodes `site/media/agentgovern-demo.mp4` with ffmpeg. It also grabs two real screenshots of the live site for the browser and survey scenes.

```sh
python3 -m http.server 8123 --directory site &        # serve the built site
npm run build:site
mkdir -p /tmp/vr && cd /tmp/vr && npm i playwright-core  # Chrome and ffmpeg must be installed
cp /path/to/repo/launch/video/render.mjs . && cd /path/to/repo
node /tmp/vr/render.mjs http://127.0.0.1:8123 site/media/agentgovern-demo.mp4
```

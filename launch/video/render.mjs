// Renders launch/video/video.html to an MP4 with narration, music and sound effects.
//
//   PIPER_VOICE=/path/to/en_US-ryan-high.onnx PIPER_PY=/path/to/python-with-piper-and-numpy \
//     node launch/video/render.mjs http://127.0.0.1:8123 site/media/agentgovern-demo.mp4
//
// Needs: the built site served locally (for the two real screenshots), playwright-core, Google Chrome,
// ffmpeg, and a Python with piper-tts and numpy. See README.md in this folder.
import { chromium } from 'playwright-core';
import { mkdirSync, rmSync, writeFileSync, readFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const site = process.argv[2] ?? 'http://127.0.0.1:8123';
const out = resolve(process.argv[3] ?? 'agentgovern-demo.mp4');
const py = process.env.PIPER_PY ?? 'python3';
const FPS = 30;
const assets = resolve(here, 'assets');
const build = resolve(here, '.build');
const frames = resolve(here, '.frames');
mkdirSync(assets, { recursive: true });
rmSync(frames, { recursive: true, force: true });
mkdirSync(frames, { recursive: true });

// 1. Speak the narration and work out when each scene starts.
execFileSync(py, [resolve(here, 'audio.py'), 'narrate'], { stdio: 'inherit' });
const timeline = JSON.parse(readFileSync(resolve(build, 'timeline.json'), 'utf8'));
const SECONDS = Math.ceil(timeline.total + 0.5);

const browser = await chromium.launch({ channel: 'chrome' });

// 2. Real footage: the live check page with the sample loaded, and the survey section.
const shot = await (await browser.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 1.5 })).newPage();
await shot.goto(`${site}/check/?theme=dark#example`);
await shot.waitForTimeout(1500);
await shot.screenshot({ path: resolve(assets, 'check.png') });
await shot.goto(`${site}/learn/?theme=dark#survey`);
await shot.waitForTimeout(1500);
await shot.evaluate(() => document.getElementById('survey')?.scrollIntoView());
await shot.waitForTimeout(600);
await shot.screenshot({ path: resolve(assets, 'survey.png') });

// 3. Lay the page out, collect sound-effect cues, then mix the audio.
const page = await (await browser.newContext({ viewport: { width: 1920, height: 1080 } })).newPage();
await page.goto(pathToFileURL(resolve(here, 'video.html')).href);
await page.waitForTimeout(800);
writeFileSync(resolve(build, 'events.json'), JSON.stringify(await page.evaluate(() => window.events())));
execFileSync(py, [resolve(here, 'audio.py'), 'mix'], { stdio: 'inherit' });

// 4. Frames.
const total = FPS * SECONDS;
for (let i = 0; i < total; i += 1) {
  await page.evaluate((t) => window.seek(t), i / FPS);
  await page.screenshot({ path: resolve(frames, `f${String(i).padStart(5, '0')}.jpg`), type: 'jpeg', quality: 92 });
}
await browser.close();

// 5. Encode.
mkdirSync(dirname(out), { recursive: true });
execFileSync('ffmpeg', [
  '-y', '-framerate', String(FPS), '-i', resolve(frames, 'f%05d.jpg'), '-i', resolve(build, 'audio.wav'),
  '-c:v', 'libx264', '-preset', 'veryslow', '-crf', '30', '-pix_fmt', 'yuv420p',
  '-c:a', 'aac', '-b:a', '96k', '-shortest', '-movflags', '+faststart', out,
], { stdio: 'inherit' });
// A poster frame for the web page and social posts: the closing call to action.
const last = timeline.scenes.s9;
const posterAt = Math.round(FPS * (last.start + last.sent[2] + 2.2));
execFileSync('ffmpeg', ['-y', '-i', resolve(frames, `f${String(posterAt).padStart(5, '0')}.jpg`), '-vf', 'scale=1280:-1', '-q:v', '4', out.replace(/\.mp4$/, '-poster.jpg')], { stdio: 'ignore' });
rmSync(frames, { recursive: true, force: true });
console.log('wrote', out);

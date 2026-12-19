// Renders launch/video/video.html to an MP4, frame by frame.
// Needs: a built site served locally (for the two real screenshots), playwright-core, Google Chrome and ffmpeg.
//   npx --yes -p playwright-core node launch/video/render.mjs http://127.0.0.1:8123 site/media/agentgovern-demo.mp4
import { chromium } from 'playwright-core';
import { mkdirSync, rmSync, existsSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const site = process.argv[2] ?? 'http://127.0.0.1:8123';
const out = resolve(process.argv[3] ?? 'agentgovern-demo.mp4');
const FPS = 30;
const SECONDS = 51;
const assets = resolve(here, 'assets');
const frames = resolve(here, '.frames');
mkdirSync(assets, { recursive: true });
rmSync(frames, { recursive: true, force: true });
mkdirSync(frames, { recursive: true });

const browser = await chromium.launch({ channel: 'chrome' });

// Real footage: the live check page with the sample loaded, and the survey section.
const shot = await (await browser.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 1.5 })).newPage();
await shot.goto(`${site}/check/?theme=dark#example`);
await shot.waitForTimeout(1500);
await shot.screenshot({ path: resolve(assets, 'check.png') });
await shot.goto(`${site}/learn/?theme=dark#survey`);
await shot.waitForTimeout(1500);
await shot.evaluate(() => document.getElementById('survey')?.scrollIntoView());
await shot.waitForTimeout(600);
await shot.screenshot({ path: resolve(assets, 'survey.png') });

const page = await (await browser.newContext({ viewport: { width: 1920, height: 1080 } })).newPage();
await page.goto(pathToFileURL(resolve(here, 'video.html')).href);
await page.waitForTimeout(800);

const total = FPS * SECONDS;
for (let i = 0; i < total; i += 1) {
  await page.evaluate((t) => window.seek(t), i / FPS);
  await page.screenshot({ path: resolve(frames, `f${String(i).padStart(5, '0')}.jpg`), type: 'jpeg', quality: 94 });
}
await browser.close();

mkdirSync(dirname(out), { recursive: true });
execFileSync('ffmpeg', [
  '-y', '-framerate', String(FPS), '-i', resolve(frames, 'f%05d.jpg'),
  '-c:v', 'libx264', '-preset', 'slow', '-crf', '20', '-pix_fmt', 'yuv420p', '-movflags', '+faststart', out,
], { stdio: 'inherit' });
// A poster frame for social posts: the final call to action.
execFileSync('ffmpeg', ['-y', '-i', resolve(frames, `f${String(Math.round(FPS * 48.5)).padStart(5, '0')}.jpg`), out.replace(/\.mp4$/, '-poster.jpg')], { stdio: 'ignore' });
rmSync(frames, { recursive: true, force: true });
console.log('wrote', out);

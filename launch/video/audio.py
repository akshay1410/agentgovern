#!/usr/bin/env python3
"""Audio for the launch video: narration, music and sound effects, all generated locally.

  audio.py narrate   Speak every line of narration.json with Piper, then write the scene timings
                     (.build/timeline.json and .build/timeline.js) that video.html reads.
  audio.py mix       Mix narration, a synthesised music bed and sound effects into .build/audio.wav.
                     Needs .build/events.json, which render.mjs writes after the page has been laid out.

Environment: PIPER_VOICE is the path to a Piper .onnx voice (en_US-ryan-high is what the video uses).
Run it with a Python that has piper-tts and numpy installed. ffmpeg must be on PATH.
"""
import hashlib
import json
import os
import subprocess
import sys
import wave
from pathlib import Path

import numpy as np

SR = 44100
HERE = Path(__file__).resolve().parent
BUILD = HERE / ".build"


def load_audio(path):
    raw = subprocess.run(
        ["ffmpeg", "-v", "error", "-i", str(path), "-ar", str(SR), "-ac", "1", "-f", "f32le", "-"],
        check=True, capture_output=True,
    ).stdout
    return np.frombuffer(raw, dtype=np.float32).astype(np.float64)


def synth(text):
    voice = os.environ.get("PIPER_VOICE")
    if not voice:
        sys.exit("Set PIPER_VOICE to a Piper .onnx voice file.")
    key = hashlib.sha1((voice + "|" + text).encode()).hexdigest()[:16]
    out = BUILD / f"n-{key}.wav"
    if not out.exists():
        subprocess.run([sys.executable, "-m", "piper", "-m", voice, "-f", str(out)],
                       input=text.encode(), check=True, stderr=subprocess.DEVNULL)
    return out


def narrate():
    BUILD.mkdir(exist_ok=True)
    cfg = json.loads((HERE / "narration.json").read_text())
    lead, gap, tail, overlap = cfg["lead"], cfg["gap"], cfg["tail"], cfg["overlap"]
    scenes, clips, t = {}, [], 0.0
    for sc in cfg["scenes"]:
        start, cur, sent = t, lead, []
        for line in sc["lines"]:
            wav = synth(line)
            dur = len(load_audio(wav)) / SR
            sent.append(round(cur, 3))
            clips.append({"t": round(start + cur, 3), "file": str(wav)})
            cur += dur + gap
        dur = max(cur - gap + tail, sc["min"])
        scenes[sc["id"]] = {"start": round(start, 3), "dur": round(dur, 3), "sent": sent}
        t = start + dur - overlap
    total = max(s["start"] + s["dur"] for s in scenes.values())
    tl = {"scenes": scenes, "clips": clips, "total": round(total, 3)}
    (BUILD / "timeline.json").write_text(json.dumps(tl, indent=1))
    (BUILD / "timeline.js").write_text("window.TL = " + json.dumps({"scenes": scenes, "total": tl["total"]}) + ";\n")
    print(f"narrated {len(clips)} lines, total {total:.1f}s")


# ------------------------------------------------------------------ music

def smooth(x, n):
    c = np.cumsum(np.insert(x, 0, 0.0))
    y = (c[n:] - c[:-n]) / n
    return np.concatenate([y, np.full(len(x) - len(y), y[-1])])


def music(total, seed=7):
    n = int((total + 1.5) * SR)
    t = np.arange(n) / SR
    beat = 60 / 84
    seg = 8 * beat
    # bass, pad tones and arpeggio tones for Am, F, C, G
    chords = [
        (110.00, [220.00, 261.63, 329.63], [440.00, 523.25, 659.25, 880.00]),
        (87.31, [174.61, 220.00, 261.63], [349.23, 440.00, 523.25, 698.46]),
        (130.81, [196.00, 261.63, 329.63], [392.00, 523.25, 659.25, 783.99]),
        (98.00, [196.00, 246.94, 293.66], [392.00, 493.88, 587.33, 783.99]),
    ]
    pad = [np.zeros(n), np.zeros(n)]
    bass = np.zeros(n)
    arp = np.zeros(n)
    k = 0
    while k * seg < total + 1.5:
        s0 = k * seg
        root, tones, arpn = chords[k % 4]
        i0 = int(s0 * SR)
        length = int((seg + 1.6) * SR)
        i1 = min(n, i0 + length)
        tt = np.arange(i1 - i0) / SR
        env = np.minimum(1.0, tt / 1.4) * np.minimum(1.0, np.maximum(0.0, (seg + 1.6 - tt) / 1.6))
        for ch, sign in ((0, 1), (1, -1)):
            acc = np.zeros(i1 - i0)
            for f in tones:
                for det in (1 - 0.0035 * sign, 1 + 0.0035 * sign):
                    ff = f * det
                    vib = 0.0015 * np.sin(2 * np.pi * 0.23 * tt + f)
                    ph = 2 * np.pi * ff * tt + vib * 40
                    acc += np.sin(ph) + 0.35 * np.sin(2 * ph) + 0.12 * np.sin(3 * ph)
            pad[ch][i0:i1] += acc / 6 * env
        phase = (tt / beat) % 1.0
        bass[i0:i1] += np.sin(2 * np.pi * root * tt) * (0.55 + 0.45 * np.exp(-phase * 3.5)) * env
        k += 1
    # arpeggio: eighth notes with a short pluck envelope
    eighth = beat / 2
    pattern = [0, 1, 2, 1, 3, 2, 1, 2]
    j = 0
    while j * eighth < total + 1.0:
        tn = j * eighth
        arpn = chords[int(tn // seg) % 4][2]
        f = arpn[pattern[j % 8]]
        i0 = int(tn * SR)
        length = int(1.1 * SR)
        i1 = min(n, i0 + length)
        tt = np.arange(i1 - i0) / SR
        env = np.minimum(1.0, tt / 0.006) * np.exp(-tt * 7.5)
        arp[i0:i1] += (np.sin(2 * np.pi * f * tt) + 0.3 * np.sin(4 * np.pi * f * tt)) * env * 0.5
        j += 1
    echo = arp.copy()
    d = int(eighth * 1.5 * SR)
    for rep in range(1, 5):
        echo[d * rep:] += arp[: n - d * rep] * (0.42 ** rep)
    left = pad[0] * 0.55 + bass * 0.30 + echo * 0.42
    right = pad[1] * 0.55 + bass * 0.30 + np.roll(echo, int(0.012 * SR)) * 0.42
    stereo = np.stack([left, right])
    stereo /= np.abs(stereo).max()
    return stereo


# ------------------------------------------------------------------ effects

def add(buf, x, t0, gain, pan=0.0):
    i = int(t0 * SR)
    if i < 0 or i >= buf.shape[1]:
        return
    x = x[: buf.shape[1] - i]
    buf[0, i:i + len(x)] += x * gain * (1 - max(0, pan))
    buf[1, i:i + len(x)] += x * gain * (1 + min(0, pan))


def tick(rng):
    n = int(0.018 * SR)
    x = rng.standard_normal(n)
    x = np.diff(x, prepend=0.0)
    return x * np.exp(-np.arange(n) / (SR * 0.0035))


def blip(f0=1500, f1=1000, d=0.09):
    t = np.arange(int(d * SR)) / SR
    f = f0 + (f1 - f0) * t / d
    return np.sin(2 * np.pi * np.cumsum(f) / SR) * np.exp(-t * 38)


def whoosh(rng, d=0.7):
    n = int(d * SR)
    x = smooth(rng.standard_normal(n), 60)
    x = x - smooth(x, 600)
    env = np.sin(np.pi * np.arange(n) / n) ** 2
    return x * env / (np.abs(x).max() + 1e-9)


def chime(f, d=1.8):
    t = np.arange(int(d * SR)) / SR
    return (np.sin(2 * np.pi * f * t) + 0.25 * np.sin(2 * np.pi * 2 * f * t)) * np.exp(-t * 2.4) * np.minimum(1, t / 0.004)


def mix():
    tl = json.loads((BUILD / "timeline.json").read_text())
    events = json.loads((BUILD / "events.json").read_text())
    total = tl["total"]
    n = int((total + 1.5) * SR)
    rng = np.random.default_rng(11)

    voice = np.zeros(n)
    for c in tl["clips"]:
        x = load_audio(c["file"])
        i = int(c["t"] * SR)
        voice[i:i + len(x)] += x[: n - i]
    active = np.abs(voice) > 0.01
    voice *= 0.15 / np.sqrt(np.mean(voice[active] ** 2))
    voice = np.tanh(voice * 1.1) / 1.1

    bed = music(total)[:, :n]
    env = smooth(np.abs(voice), int(0.35 * SR))
    env = np.clip(env / 0.10, 0, 1)
    env = smooth(env, int(0.25 * SR))
    gain = 0.26 * (1 - 0.72 * env)
    tt = np.arange(n) / SR
    gain *= np.minimum(1.0, tt / 1.2) * np.minimum(1.0, np.maximum(0.0, (total + 1.2 - tt) / 2.4))
    out = bed * gain

    sfx = np.zeros((2, n))
    for sc in tl["scenes"].values():
        if sc["start"] > 0:
            add(sfx, whoosh(rng), sc["start"] - 0.05, 0.10)
    for e in events:
        if e["kind"] == "type":
            for k in range(0, int(e["n"]), 2):
                add(sfx, tick(rng), e["t"] + k * 0.045, 0.05 * (0.6 + 0.4 * rng.random()), pan=rng.uniform(-0.2, 0.2))
        elif e["kind"] == "blip":
            add(sfx, blip(), e["t"], 0.05)
        elif e["kind"] == "good":
            add(sfx, blip(900, 1500, 0.12), e["t"], 0.05)
        elif e["kind"] == "chime":
            for f, dt in ((880.0, 0.0), (1108.7, 0.12), (1318.5, 0.24)):
                add(sfx, chime(f), e["t"] + dt, 0.05)
    out += sfx
    out[0] += voice * 1.0
    out[1] += voice * 1.0
    peak = np.abs(out).max()
    if peak > 0.92:
        out *= 0.92 / peak
    pcm = (np.clip(out, -1, 1) * 32767).astype("<i2").T.copy()
    with wave.open(str(BUILD / "audio.wav"), "wb") as w:
        w.setnchannels(2)
        w.setsampwidth(2)
        w.setframerate(SR)
        w.writeframes(pcm.tobytes())
    print(f"mixed {total:.1f}s of audio, {len(events)} effects")


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "narrate":
        narrate()
    elif cmd == "mix":
        mix()
    else:
        sys.exit(__doc__)

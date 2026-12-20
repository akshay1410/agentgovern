#!/usr/bin/env python3
"""Audio for the launch video: narration, music and sound effects, all generated locally.

  audio.py narrate   Speak every line of narration.json with Piper, polish the voice, then write the
                     scene timings and caption text (.build/timeline.json and .build/timeline.js).
  audio.py mix       Mix narration, a synthesised music bed and sound effects into .build/audio.wav.
                     Needs .build/events.json, which render.mjs writes after the page has been laid out.

Environment: PIPER_VOICE is the path to a Piper .onnx voice (en_US-ryan-high is what the video uses).
Run it with a Python that has piper-tts and numpy installed. ffmpeg must be on PATH.
"""
import hashlib
import json
import os
import re
import subprocess
import sys
import wave
from pathlib import Path

import numpy as np

SR = 44100
HERE = Path(__file__).resolve().parent
BUILD = HERE / ".build"

# Piper: a little faster and livelier than the defaults.
PIPER_ARGS = ["--length-scale", "0.9", "--noise-scale", "0.72", "--noise-w", "0.85", "--sentence-silence", "0.12"]
# Voice polish: remove rumble, add presence, level it, keep peaks in check.
VOICE_FX = ("highpass=f=85,equalizer=f=220:t=q:w=1:g=-1.5,equalizer=f=3200:t=q:w=1.1:g=2.5,"
            "acompressor=threshold=0.08:ratio=3:attack=6:release=120:makeup=2,alimiter=limit=0.85")
FX_VERSION = "2"

# How the lines are spelled for the voice, and how the caption shows them.
CAPTION_FIXES = [
    (r"\bN P X agent govern\b", "npx agentgovern"),
    (r"\bagent govern dot org\b", "agentgovern.org"),
    (r"\bAgent Govern\b", "AgentGovern"),
    (r"\bA P C\b", "apc"),
    (r"\bS S H\b", "SSH"),
]


def caption_text(line):
    for pat, rep in CAPTION_FIXES:
        line = re.sub(pat, rep, line)
    return line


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
    key = hashlib.sha1((voice + "|" + text + "|" + " ".join(PIPER_ARGS) + "|" + VOICE_FX + FX_VERSION).encode()).hexdigest()[:16]
    out = BUILD / f"n-{key}.wav"
    if not out.exists():
        raw = BUILD / f"raw-{key}.wav"
        subprocess.run([sys.executable, "-m", "piper", "-m", voice, "-f", str(raw), *PIPER_ARGS],
                       input=text.encode(), check=True, stderr=subprocess.DEVNULL)
        subprocess.run(["ffmpeg", "-v", "error", "-y", "-i", str(raw), "-af", VOICE_FX, "-ar", str(SR), str(out)], check=True)
        raw.unlink()
    return out


def narrate():
    BUILD.mkdir(exist_ok=True)
    cfg = json.loads((HERE / "narration.json").read_text())
    lead, gap, tail, overlap = cfg["lead"], cfg["gap"], cfg["tail"], cfg["overlap"]
    scenes, clips, caps, t = {}, [], [], 0.0
    for sc in cfg["scenes"]:
        start, cur, sent = t, lead, []
        for line in sc["lines"]:
            wav = synth(line)
            dur = len(load_audio(wav)) / SR
            sent.append(round(cur, 3))
            clips.append({"t": round(start + cur, 3), "file": str(wav)})
            caps.append({"t": round(start + cur, 3), "d": round(dur, 3), "text": caption_text(line)})
            cur += dur + gap
        dur = max(cur - gap + tail, sc["min"])
        scenes[sc["id"]] = {"start": round(start, 3), "dur": round(dur, 3), "sent": sent}
        t = start + dur - overlap
    total = max(s["start"] + s["dur"] for s in scenes.values())
    tl = {"scenes": scenes, "clips": clips, "caps": caps, "total": round(total, 3)}
    (BUILD / "timeline.json").write_text(json.dumps(tl, indent=1))
    (BUILD / "timeline.js").write_text("window.TL = " + json.dumps({"scenes": scenes, "caps": caps, "total": tl["total"]}) + ";\n")
    print(f"narrated {len(clips)} lines, total {total:.1f}s")


# ------------------------------------------------------------------ music

def smooth(x, n):
    c = np.cumsum(np.insert(x, 0, 0.0))
    y = (c[n:] - c[:-n]) / n
    return np.concatenate([y, np.full(len(x) - len(y), y[-1])])


def level_curve(n, scenes, levels, ramp=1.5):
    """A smooth per-sample curve that steps to each scene's level when the scene starts."""
    step = np.zeros(n)
    for sid, sc in scenes.items():
        i = int(sc["start"] * SR)
        step[i:] = levels.get(sid, 0.0)
    return smooth(step, int(ramp * SR))


def kick():
    t = np.arange(int(0.28 * SR)) / SR
    f = 46 + 90 * np.exp(-t * 28)
    return np.sin(2 * np.pi * np.cumsum(f) / SR) * np.exp(-t * 11) * np.minimum(1, t / 0.002)


def hat(rng):
    n = int(0.06 * SR)
    x = np.diff(rng.standard_normal(n), n=2, prepend=[0.0, 0.0])
    return x * np.exp(-np.arange(n) / (SR * 0.012))


def music(total, scenes, rng):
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
        root, tones, _ = chords[k % 4]
        i0 = int(s0 * SR)
        i1 = min(n, i0 + int((seg + 1.6) * SR))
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
        f = chords[int(tn // seg) % 4][2][pattern[j % 8]]
        i0 = int(tn * SR)
        i1 = min(n, i0 + int(1.1 * SR))
        tt = np.arange(i1 - i0) / SR
        env = np.minimum(1.0, tt / 0.006) * np.exp(-tt * 7.5)
        arp[i0:i1] += (np.sin(2 * np.pi * f * tt) + 0.3 * np.sin(4 * np.pi * f * tt)) * env * 0.5
        j += 1
    echo = arp.copy()
    d = int(eighth * 1.5 * SR)
    for rep in range(1, 5):
        echo[d * rep:] += arp[: n - d * rep] * (0.42 ** rep)

    # Energy builds: pad only in the hook, a pulse from scene 2, a fuller groove for the last third.
    arp_lvl = level_curve(n, scenes, {"s1": 0.25, "s2": 0.6, "s3": 0.6, "s4": 0.65, "s5": 0.65, "s6": 0.8, "s7": 0.8, "s8": 0.9, "s9": 1.0})
    kick_lvl = level_curve(n, scenes, {"s2": 0.5, "s3": 0.5, "s4": 0.55, "s5": 0.55, "s6": 0.7, "s7": 0.7, "s8": 0.8, "s9": 0.95}, ramp=0.6)
    hat_lvl = level_curve(n, scenes, {"s6": 0.5, "s7": 0.5, "s8": 0.7, "s9": 0.9}, ramp=0.6)
    drums = np.zeros(n)
    kk = kick()
    b = 0
    while b * beat < total + 1.0:
        i = int(b * beat * SR)
        if i < n:
            x = kk[: n - i]
            drums[i:i + len(x)] += x * kick_lvl[i] * (1.0 if b % 4 == 0 else 0.8)
        h = int((b + 0.5) * beat * SR)
        if h < n:
            x = hat(rng)[: n - h]
            drums[h:h + len(x)] += x * hat_lvl[h] * 0.5
        b += 1

    left = pad[0] * 0.55 + bass * 0.30 + echo * 0.42 * arp_lvl + drums * 0.55
    right = pad[1] * 0.55 + bass * 0.30 + np.roll(echo, int(0.012 * SR)) * 0.42 * arp_lvl + drums * 0.55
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
    x = np.diff(rng.standard_normal(n), prepend=0.0)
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


def riser(rng, d=1.6):
    """Rising noise that swells into a scene change."""
    n = int(d * SR)
    x = rng.standard_normal(n)
    x = x - smooth(x, 40)
    env = (np.arange(n) / n) ** 2.5
    return x * env / (np.abs(x).max() + 1e-9)


def boom(d=1.4):
    t = np.arange(int(d * SR)) / SR
    f = 38 + 60 * np.exp(-t * 9)
    return np.sin(2 * np.pi * np.cumsum(f) / SR) * np.exp(-t * 2.6) * np.minimum(1, t / 0.003)


def chime(f, d=1.8):
    t = np.arange(int(d * SR)) / SR
    return (np.sin(2 * np.pi * f * t) + 0.25 * np.sin(2 * np.pi * 2 * f * t)) * np.exp(-t * 2.4) * np.minimum(1, t / 0.004)


def room(voice):
    """A short, quiet room: a few decaying echoes, a little different in each ear."""
    out = np.zeros((2, len(voice)))
    for ch, taps in enumerate(((0.023, 0.047, 0.083, 0.131), (0.031, 0.059, 0.097, 0.149))):
        for k, d in enumerate(taps):
            i = int(d * SR)
            out[ch, i:] += voice[: len(voice) - i] * (0.22 * (0.62 ** k))
        out[ch] = smooth(out[ch], 24)
    return out


def mix():
    tl = json.loads((BUILD / "timeline.json").read_text())
    events = json.loads((BUILD / "events.json").read_text())
    total = tl["total"]
    scenes = tl["scenes"]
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

    bed = music(total, scenes, rng)[:, :n]
    env = smooth(np.abs(voice), int(0.35 * SR))
    env = np.clip(env / 0.10, 0, 1)
    env = smooth(env, int(0.25 * SR))
    gain = 0.26 * (1 - 0.72 * env)
    tt = np.arange(n) / SR
    gain *= np.minimum(1.0, tt / 1.2) * np.minimum(1.0, np.maximum(0.0, (total + 1.2 - tt) / 2.4))
    out = bed * gain

    sfx = np.zeros((2, n))
    for sid, sc in scenes.items():
        if sc["start"] > 0:
            add(sfx, whoosh(rng), sc["start"] - 0.05, 0.10)
    # Bigger moments: a riser into the first reveal and into the closing call to action.
    for sid, rise_gain, hit in (("s2", 0.08, 0.30), ("s9", 0.10, 0.34)):
        t0 = scenes[sid]["start"]
        add(sfx, riser(rng), t0 - 1.5, rise_gain)
        add(sfx, boom(), t0, hit)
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
    out[0] += voice
    out[1] += voice
    out += room(voice)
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

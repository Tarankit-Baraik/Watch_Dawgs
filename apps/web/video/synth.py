"""Synthesiser for the Watch_Dawgs films: instruments, foley, mix bus and mastering, all generated in code.

Nothing is sampled, so there is nothing to license. soundtrack.py writes the arrangements. Times passed to place()
are score seconds; start(score_seconds, slow) sets how much slower the score plays (the promo uses 1.2).
"""

import json
import os
import subprocess
import wave
from pathlib import Path

import numpy as np
from scipy import signal

SR = 48_000
STEP = 0.125  # a 16th note at 120 BPM, in score seconds
OUT = Path(__file__).resolve().parents[3] / "out" / "video"
rng = np.random.default_rng(7)

SLOW = 1.0
N = 0
BUS: dict[str, np.ndarray] = {}
KICKS: list[float] = []  # score times of every kick, for the sidechain


def start(score_seconds: float, slow: float = 1.0) -> None:
    """Clear the buses for a new piece of score_seconds that plays `slow` times slower."""
    global SLOW, N
    SLOW, N = slow, int(SR * score_seconds * slow)
    for name in ("drums", "music", "fx", "rev", "dly"):
        BUS[name] = np.zeros((2, N))
    KICKS.clear()


# ---------- building blocks ----------
def midi(m: float) -> float:
    return 440.0 * 2 ** ((m - 69) / 12)


def T(d: float) -> np.ndarray:
    return np.arange(int(d * SR)) / SR


def noise(n: int) -> np.ndarray:
    return rng.uniform(-1, 1, n)


def filt(x, kind, f, order=2):
    return signal.sosfilt(signal.butter(order, f, kind, fs=SR, output="sos"), x)


def saw(f, t, phase=0.0):
    """Band-limited (polyBLEP) sawtooth, so high notes do not alias."""
    dt = f / SR
    ph = (f * t + phase) % 1.0
    y = 2 * ph - 1
    lo, hi = ph < dt, ph > 1 - dt
    x = ph[lo] / dt
    y[lo] -= x + x - x * x - 1
    x = (ph[hi] - 1) / dt
    y[hi] -= x * x + x + x + 1
    return y


def square(f, t, phase=0.0):
    return saw(f, t, phase) - saw(f, t, phase + 0.5)


def sweep_lp(x, f0, f1):
    """One-pole low-pass whose cutoff glides exponentially from f0 to f1 (Hz) over the signal."""
    cut = f0 * (f1 / f0) ** (np.arange(len(x)) / len(x))
    a = 1 - np.exp(-2 * np.pi * cut / SR)
    y, s = np.empty(len(x)), 0.0
    for i in range(len(x)):
        s += a[i] * (x[i] - s)
        y[i] = s
    return y


def env(t, attack=0.002, decay=0.2):
    return (1 - np.exp(-t / attack)) * np.exp(-t / decay)


def place(bus, sig, t, gain=1.0, pan=0.0, rev=0.0, dly=0.0):
    """Mix a mono (equal-power panned) or stereo signal into a bus at score time t; rev and dly feed the sends."""
    if sig.ndim == 1:
        a = (pan + 1) * np.pi / 4
        sig = np.stack([sig * np.cos(a), sig * np.sin(a)]) * np.sqrt(2)
    i = int(round(t * SLOW * SR))
    lo, hi = max(i, 0), min(N, i + sig.shape[1])
    if hi <= lo:
        return
    part = gain * sig[:, lo - i : hi - i]
    BUS[bus][:, lo:hi] += part
    if rev:
        BUS["rev"][:, lo:hi] += rev * part
    if dly:
        BUS["dly"][:, lo:hi] += dly * part


# ---------- drums ----------
def kick():
    t = T(0.6)
    body = np.sin(2 * np.pi * np.cumsum(46 + 130 * np.exp(-t / 0.032)) / SR) * np.exp(-t / 0.26)
    sub = 0.35 * np.sin(2 * np.pi * 46 * t) * env(t, 0.01, 0.38)
    click = filt(noise(len(t)), "high", 2500) * np.exp(-t / 0.003)
    return np.tanh(2.2 * (body + sub + 0.35 * click))


def kick_at(t, gain=0.9):
    place("drums", kick(), t, gain)
    KICKS.append(t)


def boom(d=2.5):
    t = T(d)
    return np.sin(2 * np.pi * np.cumsum(28 + 72 * np.exp(-t / 0.15)) / SR) * np.exp(-t / 0.75)


def clap():
    t = T(0.45)
    e = sum(np.where(t >= o, np.exp(-np.clip(t - o, 0, None) / 0.006), 0) for o in (0, 0.009, 0.019, 0.03))
    e = e + 0.8 * np.exp(-np.clip(t - 0.03, 0, None) / 0.11) * (t >= 0.03)
    body = 0.45 * np.sin(2 * np.pi * 185 * t) * np.exp(-t / 0.045)
    return filt(noise(len(t)), "band", [950, 6500]) * e + body


def snare():
    t = T(0.3)
    return filt(noise(len(t)), "band", [1200, 9000]) * np.exp(-t / 0.08) + 0.6 * np.sin(2 * np.pi * 195 * t) * np.exp(
        -t / 0.045
    )


def hat(open_=False):
    t = T(0.45 if open_ else 0.09)
    metal = sum(square(f, t) for f in (3150, 4430, 5210, 6720, 7330, 8910)) / 6
    x = filt(0.6 * noise(len(t)) + 0.5 * metal, "band", [6500, 15000], 2)
    return x * env(t, 0.0005, 0.2 if open_ else 0.028)


def shaker():
    t = T(0.08)
    return filt(noise(len(t)), "band", [4500, 11000]) * (1 - np.exp(-t / 0.008)) * np.exp(-t / 0.03)


def crash(d=2.2):
    t = T(d)
    metal = sum(square(f, t) for f in (205.3, 304.4, 369.6, 522.7, 540.0, 800.0)) / 6
    return filt(noise(len(t)) + 0.3 * metal, "high", 3800) * np.exp(-t / 0.8) * (1 - np.exp(-t / 0.002))


def reverse_crash(d=1.2):
    c = crash(d * SLOW)
    return c[::-1] * np.linspace(0, 1, len(c)) ** 2


# ---------- tonal ----------
def blip(m, d=0.12, bright=0.3):
    t, f = T(d), midi(m)
    return (np.sin(2 * np.pi * f * t) + bright * np.sin(4 * np.pi * f * t)) * env(t, 0.001, 0.035)


def bell(m, d=1.6):
    t, f = T(d), midi(m)
    return np.sin(2 * np.pi * f * t + 2.0 * np.exp(-t / 0.3) * np.sin(2 * np.pi * 3.5 * f * t)) * np.exp(-t / 0.5)


def pluck(m, d=0.35, cutoff=6000):
    t, f = T(d), midi(m)
    x = 0.5 * saw(f, t) + 0.3 * saw(f * 1.004, t, 0.3) + 0.3 * square(f, t)
    bright = filt(x, "low", cutoff) * np.exp(-t / 0.05)
    dark = filt(x, "low", min(900, cutoff)) * np.exp(-t / 0.22)
    return (bright + dark) * (1 - np.exp(-t / 0.002))


def bass(m, d, cutoff=380):
    """Reese-style bass: two detuned saws through a low-pass that opens on the attack, over a sine sub."""
    d *= SLOW
    t, f = T(d + 0.05), midi(m)
    x = saw(f * 2 ** (-9 / 1200), t) + saw(f * 2 ** (9 / 1200), t, 0.4)
    bright = filt(x, "low", min(cutoff * 2.5, 6000)) * np.exp(-t / 0.06)
    x = 0.55 * (filt(x, "low", cutoff) + 0.6 * bright) + 0.8 * np.sin(2 * np.pi * f * t)
    gate = (1 - np.exp(-t / 0.004)) * np.where(t < d, 1.0, np.exp(-np.clip(t - d, 0, None) / 0.015))
    return np.tanh(1.6 * x * gate)


def pad(ms, d, cutoff=1400, attack=0.35):
    d *= SLOW
    t = T(d + 1.0)
    e = np.minimum(1, t / attack) * np.where(t < d, 1.0, np.exp(-np.clip(t - d, 0, None) / 0.4))
    vib = 1 + 0.0015 * np.sin(2 * np.pi * 0.3 * t)
    sides = []
    for cents in ((-11, -3, 7), (-8, 2, 12)):  # different detune per side for width
        x = sum(saw(midi(m) * 2 ** (c / 1200), t * vib, rng.uniform(0, 1)) for m in ms for c in cents)
        sides.append(filt(x, "low", cutoff) / (len(ms) * 3) * e)
    return np.stack(sides)


def lead(m, d, cutoff=3800):
    d *= SLOW
    t, f = T(d + 0.12), midi(m)
    vib = 2 ** ((9 * np.sin(2 * np.pi * 5.5 * t) * np.clip((t - 0.15) / 0.2, 0, 1)) / 1200)
    x = sum(saw(f * 2 ** (c / 1200), t * vib, rng.uniform(0, 1)) for c in (-14, -6, 0, 7, 15)) / 5
    e = (1 - np.exp(-t / 0.008)) * np.where(t < d, 1.0, np.exp(-np.clip(t - d, 0, None) / 0.09))
    return filt(x, "low", cutoff) * e


# ---------- risers, impacts, foley ----------
def riser(d, f0=300, f1=9000):
    d *= SLOW
    t = T(d)
    tone = 0.25 * np.sin(2 * np.pi * np.cumsum(150 * 8 ** (t / d)) / SR)
    return (1.5 * sweep_lp(noise(len(t)), f0, f1) + tone) * (t / d) ** 2


def downlifter(d=1.5):
    t = T(d)
    tone = 0.3 * np.sin(2 * np.pi * np.cumsum(900 * 0.12 ** (t / d)) / SR)
    return (sweep_lp(noise(len(t)), 9000, 200) + tone) * np.exp(-t / (d * 0.4))


def sub_drop(d=1.4):
    t = T(d)
    return np.sin(2 * np.pi * np.cumsum(90 * 0.33 ** (t / d)) / SR) * env(t, 0.005, d * 0.45)


def whoosh(d=0.7, peak=0.78):
    """Filtered noise that swells to its loudest at peak * d and pans across."""
    d *= SLOW
    t = T(d)
    x = sweep_lp(noise(len(t)), 400, 7000) * np.exp(-((((t / d) - peak) / 0.2) ** 2))
    a = (np.linspace(-0.8, 0.8, len(t)) + 1) * np.pi / 4
    return np.stack([x * np.cos(a), x * np.sin(a)]) * np.sqrt(2)


def key_thock():
    """A mechanical keyboard key: plastic thump, switch click and a little case ring."""
    t = T(0.12)
    thump = np.sin(2 * np.pi * np.cumsum(140 * np.exp(-t / 0.01) + 70) / SR) * env(t, 0.0005, 0.018)
    click = filt(noise(len(t)), "band", [2200, 7000]) * np.exp(-t / 0.003)
    ring = 0.15 * np.sin(2 * np.pi * rng.uniform(1600, 2100) * t) * np.exp(-t / 0.014)
    return thump + 0.7 * click + ring


def mouse_click():
    t = T(0.05)
    return filt(noise(len(t)), "band", [2500, 9000]) * np.exp(-t / 0.0025) + 0.3 * np.sin(
        2 * np.pi * 2400 * t
    ) * np.exp(-t / 0.006)


def glass_tap(m=93):
    t, f = T(0.5), midi(m)
    tone = np.sin(2 * np.pi * f * t) + 0.45 * np.sin(2 * np.pi * f * 2.76 * t) + 0.2 * np.sin(2 * np.pi * f * 5.4 * t)
    return tone * env(t, 0.0008, 0.09) + 0.2 * filt(noise(len(t)), "high", 5000) * np.exp(-t / 0.004)


def ui_tick(m=88):
    t = T(0.06)
    return np.sin(2 * np.pi * midi(m) * t) * env(t, 0.001, 0.012)


def scan_sweep(d):
    t = T(d)
    tone = 0.3 * np.sin(2 * np.pi * np.cumsum(300 * 8 ** (t / d)) / SR)
    return (filt(sweep_lp(noise(len(t)), 500, 10000), "high", 300) + tone) * np.sin(np.pi * t / d) ** 2


def sparkle(t0, d, n=14, gain=0.05, rev=0.6):
    for when in sorted(t0 + d * rng.uniform(0, 1, n)):
        place("fx", bell(rng.choice([93, 96, 98, 100, 105]), 0.8), when, gain, pan=rng.uniform(-0.7, 0.7), rev=rev)


# ---------- gestures ----------
def hit(t, big=1.0):
    """Cut accent: sub boom, crash and a kick, all on the beat."""
    place("fx", boom(), t, 0.8 * big)
    place("fx", crash(), t, 0.28 * big, rev=0.4)
    kick_at(t)


def whoosh_into(t, d=0.7, gain=0.32):
    place("fx", whoosh(d), t - 0.78 * d, gain)


def build(t_hit, length=1.0):
    """Riser, snare roll and reverse crash into t_hit, with a 16th of silence before it."""
    place("fx", riser(length - STEP), t_hit - length, 0.22)
    place("fx", reverse_crash(length), t_hit - length, 0.3)
    s, step = t_hit - length * 0.5, STEP
    while s < t_hit - STEP - 1e-6:
        q = 1 - (t_hit - s) / (length * 0.5)
        place("drums", snare(), s, 0.15 + 0.4 * q, pan=0.1, rev=0.15)
        if s > t_hit - length * 0.25:
            step = STEP / 2
        s += step


# ---------- mix, master, mux ----------
def master(name: str, delay_beats: float = 0.75) -> Path:
    """Sidechain, reverb and ping-pong delay sends, glue compression and a soft clip; writes out/video/<name>.wav."""
    duck = np.ones(N)
    for k in KICKS:  # music ducks under every kick
        i, m = int(k * SLOW * SR), int(0.3 * SR)
        seg = duck[i : i + m]
        duck[i : i + m] = np.minimum(seg, 1 - 0.6 * np.exp(-np.arange(len(seg)) / (0.09 * SR)))
    ir_t = T(2.8)
    wet = np.zeros((2, N))
    for ch in range(2):
        ir = filt(noise(len(ir_t)), "low", 6000) * np.exp(-ir_t / 0.6)
        ir[: int(0.018 * SR)] = 0
        for tap in rng.uniform(0.02, 0.09, 6):  # a few early reflections
            ir[int(tap * SR)] += rng.uniform(0.3, 0.6) * np.max(np.abs(ir))
        wet[ch] = signal.fftconvolve(BUS["rev"][ch], ir / np.sqrt(np.sum(ir**2)))[:N]
    gap = int(0.5 * delay_beats * SLOW * SR)  # ping-pong: taps alternate sides and fade
    echo = np.zeros((2, N))
    mono = BUS["dly"].mean(0)
    for k in range(1, 7):
        if k * gap < N:
            echo[k % 2, k * gap :] += 0.5**k * mono[: N - k * gap]
    echo = filt(echo, "low", 4500)
    bus = BUS["drums"] + (BUS["music"] + echo) * duck + BUS["fx"] + 0.3 * wet
    bus = signal.sosfilt(signal.butter(2, 28, "high", fs=SR, output="sos"), bus)
    level = np.sqrt(signal.sosfilt(signal.butter(1, 8, "low", fs=SR, output="sos"), np.mean(bus**2, axis=0)) + 1e-9)
    thr = np.percentile(level, 90) * 0.7  # 2:1 above the threshold
    bus *= np.minimum(1, (thr / level) ** 0.5)
    bus = np.tanh(1.4 * bus / np.max(np.abs(bus))) / np.tanh(1.4)
    dur = N / SR
    bus *= np.minimum(1, T(dur)[:N] / 0.005) * np.clip((dur - T(dur)[:N]) / 0.45, 0, 1)
    bus *= 10 ** (-1 / 20) / np.max(np.abs(bus))
    OUT.mkdir(parents=True, exist_ok=True)
    wav = OUT / f"{name}.wav"
    with wave.open(str(wav), "wb") as w:
        w.setnchannels(2)
        w.setsampwidth(2)
        w.setframerate(SR)
        dither = rng.uniform(-0.5, 0.5, (2, N)) + rng.uniform(-0.5, 0.5, (2, N))  # TPDF
        w.writeframes(np.clip(np.round(bus * 32767 + dither), -32768, 32767).astype("<i2").T.tobytes())
    return wav


def mux(audio: Path, film: str, fade_at: float | None = None) -> Path:
    """Loudness-normalise audio to -14 LUFS (two-pass, linear) and join it to out/video/<film>_silent.mp4."""
    ffmpeg = os.environ.get("FFMPEG", "ffmpeg")
    fade = f"afade=t=out:st={fade_at}:d=1.5," if fade_at else ""
    probe = subprocess.run(  # noqa: S603 - fixed argument list, ffmpeg from PATH or FFMPEG
        [
            ffmpeg,
            "-hide_banner",
            "-i",
            str(audio),
            "-af",
            f"{fade}loudnorm=I=-14:TP=-1:LRA=11:print_format=json",
            "-f",
            "null",
            "-",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    m = json.loads(probe.stderr[probe.stderr.rindex("{") : probe.stderr.rindex("}") + 1])
    norm = (
        f"{fade}loudnorm=I=-14:TP=-1:LRA=11:measured_I={m['input_i']}:measured_TP={m['input_tp']}"
        f":measured_LRA={m['input_lra']}:measured_thresh={m['input_thresh']}:offset={m['target_offset']}:linear=true"
    )
    video = OUT / f"watch_dawgs_{film}.mp4"
    subprocess.run(  # noqa: S603 - fixed argument list
        [
            ffmpeg,
            "-y",
            "-loglevel",
            "error",
            "-i",
            str(OUT / f"{film}_silent.mp4"),
            "-i",
            str(audio),
            "-map",
            "0:v",
            "-map",
            "1:a",
            "-c:v",
            "copy",
            "-af",
            norm,
            "-ar",
            "48000",
            "-c:a",
            "aac",
            "-b:a",
            "320k",
            "-movflags",
            "+faststart",
            "-shortest",
            str(video),
        ],
        check=True,
    )
    print(f"wrote {video} (audio measured {m['input_i']} LUFS, normalised to -14)")
    return video

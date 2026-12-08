"""Original soundtrack for the Watch_Dawgs launch film, synthesised from scratch (no samples, nothing to license).

120 BPM in score time (100 BPM once slowed by SLOW) in A minor; bars start at 0.5 s so the logo hit (4.5 s),
the drop (6.5 s) and the end card (28.5 s) land on downbeats. The hit times below match WARP in stage.html,
which moves each visual cut onto these beats.

Writes out/video/soundtrack.wav, then muxes it with out/video/watch_dawgs_launch_silent.mp4 (from render.mjs)
into out/video/watch_dawgs_launch.mp4, loudness-normalised to -14 LUFS.
Run: .venv\\Scripts\\python apps/web/video/soundtrack.py   (needs ffmpeg on PATH or in FFMPEG)
"""

import json
import os
import subprocess
import wave
from pathlib import Path

import numpy as np
from scipy import signal

SR = 48_000
SLOW = 1.2  # score runs 20% slower (100 BPM, 36 s); keep equal to SLOW in stage.html
DUR = 30.0 * SLOW  # real seconds
N = int(SR * DUR)
STEP = 0.125  # a 16th note in score time (all times below are score seconds; place() scales them by SLOW)
ORIGIN = 0.5  # bars start at 0.5 + 2k seconds
OUT = Path(__file__).resolve().parents[3] / "out" / "video"
rng = np.random.default_rng(7)

drums, music, fx, send = (np.zeros((2, N)) for _ in range(4))
kicks: list[float] = []


# ---------- building blocks ----------
def midi(m: float) -> float:
    return 440.0 * 2 ** ((m - 69) / 12)


def T(d: float) -> np.ndarray:
    return np.arange(int(d * SR)) / SR


def noise(n: int) -> np.ndarray:
    return rng.uniform(-1, 1, n)


def filt(x, kind, f, order=2):
    return signal.sosfilt(signal.butter(order, f, kind, fs=SR, output="sos"), x)


def saw(f, t):
    return 2 * ((f * t) % 1.0) - 1


def sweep_lp(x, f0, f1):
    """One-pole low-pass whose cutoff glides exponentially from f0 to f1 (Hz) over the signal."""
    cut = f0 * (f1 / f0) ** (np.arange(len(x)) / len(x))
    a = 1 - np.exp(-2 * np.pi * cut / SR)
    y, s = np.empty(len(x)), 0.0
    for i in range(len(x)):
        s += a[i] * (x[i] - s)
        y[i] = s
    return y


def place(bus, sig, t, gain=1.0, pan=0.0, rev=0.0):
    """Mix a mono (equal-power panned) or stereo signal into bus at t seconds; rev feeds the reverb send."""
    if sig.ndim == 1:
        a = (pan + 1) * np.pi / 4
        sig = np.stack([sig * np.cos(a), sig * np.sin(a)]) * np.sqrt(2)
    i = int(round(t * SLOW * SR))
    lo, hi = max(i, 0), min(N, i + sig.shape[1])
    if hi <= lo:
        return
    part = sig[:, lo - i : hi - i]
    bus[:, lo:hi] += gain * part
    if rev:
        send[:, lo:hi] += gain * rev * part


# ---------- instruments ----------
def kick():
    t = T(0.5)
    body = np.sin(2 * np.pi * np.cumsum(42 + 120 * np.exp(-t / 0.03)) / SR) * np.exp(-t / 0.18)
    click = filt(noise(len(t)), "low", 4000) * np.exp(-t / 0.004)
    return np.tanh(2.0 * (body + 0.4 * click))


def boom(d=2.5):
    t = T(d)
    return np.sin(2 * np.pi * np.cumsum(28 + 70 * np.exp(-t / 0.15)) / SR) * np.exp(-t / 0.7)


def clap():
    t = T(0.4)
    env = sum(np.where(t >= o, np.exp(-np.clip(t - o, 0, None) / 0.007), 0) for o in (0, 0.011, 0.022))
    env = env + 0.7 * np.exp(-t / 0.09) * (t >= 0.022)
    return filt(noise(len(t)), "band", [900, 5000]) * env + 0.4 * np.sin(2 * np.pi * 190 * t) * np.exp(-t / 0.05)


def snare():
    t = T(0.3)
    return filt(noise(len(t)), "band", [1000, 8000]) * np.exp(-t / 0.07) + 0.6 * np.sin(2 * np.pi * 200 * t) * np.exp(
        -t / 0.05
    )


def hat(open_=False):
    t = T(0.5 if open_ else 0.08)
    return filt(noise(len(t)), "high", 7000, 4) * np.exp(-t / (0.16 if open_ else 0.018))


def crash(d=2.2):
    t = T(d)
    metal = sum(np.sign(np.sin(2 * np.pi * f * t)) for f in (205.3, 304.4, 369.6, 522.7, 540.0, 800.0)) / 6
    return filt(noise(len(t)) + 0.3 * metal, "high", 3500) * np.exp(-t / 0.7) * (1 - np.exp(-t / 0.002))


def reverse_crash(d=1.2):
    d *= SLOW
    c = crash(d)
    return c[::-1] * np.linspace(0, 1, len(c)) ** 2


def blip(m, d=0.12, bright=0.3):
    t, f = T(d), midi(m)
    return (
        (np.sin(2 * np.pi * f * t) + bright * np.sin(4 * np.pi * f * t)) * np.exp(-t / 0.035) * (1 - np.exp(-t / 0.001))
    )


def bell(m, d=1.6):
    t, f = T(d), midi(m)
    return np.sin(2 * np.pi * f * t + 2.0 * np.exp(-t / 0.3) * np.sin(2 * np.pi * 3.5 * f * t)) * np.exp(-t / 0.5)


def pluck(m, d=0.35):
    t, f = T(d), midi(m)
    x = 0.6 * saw(f, t) + 0.4 * np.sign(np.sin(2 * np.pi * f * t))
    return (filt(x, "low", 6000) * np.exp(-t / 0.045) + filt(x, "low", 900) * np.exp(-t / 0.22)) * (
        1 - np.exp(-t / 0.002)
    )


def bass(m, d, cutoff=380):
    d *= SLOW
    t, f = T(d + 0.05), midi(m)
    x = filt(saw(f, t), "low", cutoff) + 0.8 * np.sin(2 * np.pi * f * t)
    env = (
        (1 - np.exp(-t / 0.004))
        * np.where(t < d, 1.0, np.exp(-np.clip(t - d, 0, None) / 0.015))
        * (0.7 + 0.3 * np.exp(-t / 0.1))
    )
    return np.tanh(1.5 * x * env)


def pad(ms, d, cutoff=1400, attack=0.35):
    d *= SLOW
    t = T(d + 1.0)
    env = np.minimum(1, t / attack) * np.where(t < d, 1.0, np.exp(-np.clip(t - d, 0, None) / 0.35))
    sides = []
    for cents in ((-9, 0, 8), (-7, 0, 10)):  # different detune per side for width
        x = sum(saw(midi(m) * 2 ** (c / 1200), t + rng.uniform(0, 1)) for m in ms for c in cents)
        sides.append(filt(x, "low", cutoff) / (len(ms) * 3) * env)
    return np.stack(sides)


def lead(m, d):
    d *= SLOW
    t, f = T(d + 0.1), midi(m)
    vib = 2 ** ((8 * np.sin(2 * np.pi * 5.5 * t) * np.clip((t - 0.15) / 0.2, 0, 1)) / 1200)
    x = sum(saw(f * vib * 2 ** (c / 1200), t + rng.uniform(0, 1)) for c in (-12, -5, 0, 6, 13)) / 5
    env = (1 - np.exp(-t / 0.01)) * np.where(t < d, 1.0, np.exp(-np.clip(t - d, 0, None) / 0.08))
    return filt(x, "low", 3500) * env


def riser(d, f0=300, f1=9000):
    d *= SLOW
    t = T(d)
    tone = 0.25 * np.sin(2 * np.pi * np.cumsum(150 * 8 ** (t / d)) / SR)
    return (1.5 * sweep_lp(noise(len(t)), f0, f1) + tone) * (t / d) ** 2


def whoosh(d=0.7, peak=0.78):
    """Filtered noise that swells to its loudest at peak * d and pans across."""
    d *= SLOW
    t = T(d)
    up = sweep_lp(noise(len(t)), 400, 7000)
    x = up * np.exp(-((((t / d) - peak) / 0.2) ** 2))
    pan = np.linspace(-0.8, 0.8, len(t))
    a = (pan + 1) * np.pi / 4
    return np.stack([x * np.cos(a), x * np.sin(a)]) * np.sqrt(2)


def hit(t, big=1.0):
    """Cut accent: sub boom, crash and a kick, all on the beat."""
    place(fx, boom(), t, 0.8 * big)
    place(fx, crash(), t, 0.28 * big, rev=0.4)
    place(drums, kick(), t, 0.9)
    kicks.append(t)


def whoosh_into(t, d=0.7):
    place(fx, whoosh(d), t - 0.78 * d, 0.32)


def build(t_hit, length=1.0):
    """Riser, snare roll and reverse crash into t_hit, with a 16th of silence before it."""
    place(fx, riser(length - STEP), t_hit - length, 0.22)
    place(fx, reverse_crash(length), t_hit - length, 0.3)
    s, step = t_hit - length * 0.5, STEP
    while s < t_hit - STEP - 1e-6:
        q = 1 - (t_hit - s) / (length * 0.5)
        place(drums, snare(), s, 0.15 + 0.4 * q, pan=0.1, rev=0.15)
        if s > t_hit - length * 0.25:
            step = STEP / 2
        s += step


# ---------- arrangement ----------
CHORDS = [  # per bar from the drop: (bass root, pad voicing, arp/lead tones) for Am, F, C, G
    (33, [57, 60, 64, 69], [69, 72, 76, 81]),
    (29, [53, 57, 60, 65], [65, 69, 72, 77]),
    (36, [55, 60, 64, 67], [67, 72, 76, 79]),
    (31, [55, 59, 62, 67], [67, 71, 74, 79]),
]
AM = CHORDS[0]
GAPS = [(4.375, 4.5), (23.875, 24.0), (26.875, 27.0), (28.5, 30.0)]  # drums drop out before a hit


def chord_at(t):
    return AM if t < 6.5 else CHORDS[int((t - 6.5) // 2) % 4]


def muted(t):
    return any(a <= t < b for a, b in GAPS)


def warp_inv(v):
    """Animation time -> soundtrack time; the inverse of WARP in stage.html."""
    pairs = [
        (0, 0),
        (4.5, 4.48),
        (6.5, 6.62),
        (9.5, 9.62),
        (12, 12.2),
        (15, 15.3),
        (18, 18.25),
        (21, 21.22),
        (24, 24.25),
        (25.5, 25.7),
        (27, 27.15),
        (28.5, 28.45),
        (30, 30),
    ]
    return float(np.interp(v, [p[1] for p in pairs], [p[0] for p in pairs]))


# intro: 980 packages appear as dots, then 315 light up and sort into bands
dt = T(4.42 * SLOW)
drone = np.sin(2 * np.pi * 55 * dt) + 0.3 * filt(saw(110, dt), "low", 300)
place(music, drone * np.minimum(1, dt / (3.0 * SLOW)) * np.minimum(1, (4.42 * SLOW - dt) / 0.03), 0.0, 0.22)
place(music, pad(AM[1], 4.3, cutoff=700, attack=2.0), 0.0, 0.5)
for when in sorted(0.1 + 1.0 * np.sqrt(rng.uniform(0, 1, 110))):  # denser as the grid fills
    place(
        fx,
        blip(rng.choice([93, 96, 98, 100, 103]), 0.08),
        when,
        rng.uniform(0.03, 0.06),
        pan=rng.uniform(-0.8, 0.8),
        rev=0.3,
    )
for i, m in enumerate([81, 79, 76, 74, 72, 69]):  # the vulnerable dots light up
    place(fx, pluck(m), 2.0 + i * STEP, 0.12, pan=0.5 - 0.2 * i, rev=0.3)
for s in np.arange(2.0, 4.375, STEP * 2):  # a pulse starts under the tension
    place(music, bass(33, 0.2, cutoff=200), s, 0.25 * (0.4 + 0.6 * (s - 2) / 2.4))
for s in np.arange(2.5, 4.375, STEP):
    place(drums, hat(), s, 0.03 + 0.05 * (s - 2.5) / 1.9, pan=0.3)
for s in (3.0, 3.5, 4.0):
    place(drums, kick(), s, 0.7)
    kicks.append(s)
place(fx, bell(93), 3.5, 0.16, rev=0.6)  # the one P0 dot pings
build(4.5, 1.1)

# logo
hit(4.5, 1.3)
place(music, pad([45, 52, 57, 60, 64, 71], 1.8, cutoff=4000, attack=0.005), 4.5, 0.9, rev=0.6)
for i, m in enumerate([81, 84, 86, 88, 91, 93, 96, 98, 100, 103, 105]):  # letters of the wordmark
    place(fx, blip(m, 0.15, 0.1), warp_inv(4.62 + i * 0.03), 0.05, pan=-0.6 + 0.12 * i, rev=0.5)
gl = T(0.45)
place(
    fx,
    np.sin(2 * np.pi * np.cumsum(400 * 4 ** (gl / 0.45)) / SR) * np.sin(np.pi * gl / 0.45) ** 2,
    warp_inv(5.05),
    0.05,
    rev=0.5,
)
for s in np.arange(4.75, 6.0, STEP * 2):
    place(drums, hat(), s, 0.05, pan=-0.3)
build(6.5, 0.6)

# groove: upload, feeds, findings, score, upgrade, AI, tickets, final chorus
for k in range(int((28.5 - 6.5) / STEP)):
    t = 6.5 + k * STEP
    s16 = k % 16
    root, voicing, tones = chord_at(t)
    ai = 21.0 <= t < 24.0
    if s16 == 0:
        place(music, pad(voicing, 2.0, cutoff=2600 if ai else 1400), t, 0.9 if ai else 0.6)
    if muted(t):
        continue
    if ai:  # half-time with bells over the AI scene
        if s16 in (0, 10):
            place(drums, kick(), t, 0.9)
            kicks.append(t)
        if s16 == 8:
            place(drums, clap(), t, 0.45, rev=0.25)
        if s16 % 2 == 0:
            place(drums, hat(), t, 0.08, pan=0.25)
        if s16 % 4 == 2:
            place(fx, bell(tones[rng.integers(4)] + 12, 1.0), t, 0.05, pan=rng.uniform(-0.6, 0.6), rev=0.5)
        if s16 == 0:
            place(music, bass(root, 1.9, cutoff=220), t, 0.32)
        continue
    if s16 in (0, 3, 8, 10):
        place(drums, kick(), t, 0.9)
        kicks.append(t)
    if s16 in (4, 12):
        place(drums, clap(), t, 0.45, rev=0.2)
    place(drums, hat(s16 == 14), t, (0.12 if s16 == 14 else [0.11, 0.04, 0.07, 0.04][s16 % 4]), pan=0.25)
    if s16 in (0, 2, 3, 6, 8, 10, 11, 14):
        place(music, bass(root + {3: 12, 11: 12, 14: 7}.get(s16, 0), STEP * 0.9), t, 0.34)
    if t >= 9.5:  # arp joins on the data-sources scene
        idx = [0, 1, 2, 3, 2, 1, 2, 3][s16 % 8]
        place(
            music,
            pluck(tones[idx] + (12 if s16 >= 8 and t >= 12.0 else 0)),
            t,
            0.1,
            pan=0.4 if k % 2 else -0.4,
            rev=0.25,
        )
    hook = 18.5 <= t < 21.0 or 27.0 <= t < 28.5
    if hook and s16 in (0, 3, 6, 8, 10, 12, 14):
        idx = {0: 3, 3: 2, 6: 1, 8: 2, 10: 3, 12: 2, 14: 0}[s16]
        place(music, lead(tones[idx], STEP * (3 if s16 in (0, 3) else 2) * 0.9), t, 0.15, pan=0.1, rev=0.3)

for t in (9.5, 12.0, 15.0, 18.0, 21.0):  # scene cuts
    whoosh_into(t)
    place(fx, crash(), t, 0.22, rev=0.4)
    place(fx, boom(0.8), t, 0.5)
place(fx, riser(0.7, 500, 8000), 11.3, 0.2)  # zoom through the matcher
for k in range(9):  # score terms pop in, then the total counts up
    place(fx, blip(76 + 2 * k, 0.08), warp_inv(15.75 + k * 0.12), 0.06, pan=-0.4 + 0.1 * k)
cnt = T(0.6 * SLOW)
place(
    fx,
    np.sin(2 * np.pi * np.cumsum(300 * 6 ** (cnt / cnt[-1])) / SR) * (cnt / cnt[-1]) * np.exp(-cnt / 0.4),
    warp_inv(16.8),
    0.05,
)
place(fx, pluck(81), warp_inv(17.35), 0.2, rev=0.4)
for i in (2, 3, 5):  # version digits roll over
    place(
        fx,
        filt(noise(1500), "band", [2000, 6000]) * np.exp(-T(1500 / SR) / 0.006),
        warp_inv(19.05 + i * 0.07 + 0.25),
        0.25,
    )
build(24.0, 1.0)
hit(24.0)
for i, m in enumerate([69, 72, 74, 76, 79, 81]):  # ticket states light up
    place(fx, pluck(m), warp_inv(24.5 + i * 0.2), 0.22, pan=-0.6 + 0.2 * i, rev=0.3)
    place(fx, blip(m + 12), warp_inv(24.5 + i * 0.2), 0.11, pan=-0.6 + 0.2 * i, rev=0.3)
place(fx, pad([81, 84, 88, 93], 0.8, cutoff=6000, attack=0.003), 25.5, 1.2, rev=0.6)  # Verified
place(fx, bell(93), 25.5, 0.15, rev=0.6)
place(fx, crash(), 25.5, 0.25, rev=0.4)
whoosh_into(warp_inv(26.3), 0.6)  # audit log slides in
build(27.0, 0.5)
hit(27.0, 1.2)
for s in np.arange(28.25, 28.5, STEP / 2):
    place(drums, snare(), s, 0.5, rev=0.2)

# end card
hit(28.5, 1.4)
place(music, pad([45, 52, 57, 60, 64, 71], 1.4, cutoff=3000, attack=0.005), 28.5, 1.0, rev=0.7)
place(fx, bell(81), 28.5, 0.14, rev=0.7)
for i, m in enumerate([81, 84, 86, 88, 91, 93, 96, 98, 100, 103, 105]):
    place(fx, blip(m, 0.15, 0.1), warp_inv(28.55 + i * 0.025), 0.045, pan=-0.6 + 0.12 * i, rev=0.6)

# ---------- mix and master ----------
duck = np.ones(N)
for k in kicks:  # sidechain: music ducks under every kick
    i, m = int(k * SLOW * SR), int(0.3 * SR)
    seg = duck[i : i + m]
    duck[i : i + m] = np.minimum(seg, 1 - 0.6 * np.exp(-np.arange(len(seg)) / (0.09 * SR)))
ir_t = T(2.6)
wet = np.zeros((2, N))
for ch in range(2):
    ir = filt(noise(len(ir_t)), "low", 5000) * np.exp(-ir_t / 0.55)
    ir[: int(0.012 * SR)] = 0
    wet[ch] = signal.fftconvolve(send[ch], ir / np.sqrt(np.sum(ir**2)))[:N]
bus = drums + music * duck + fx + 0.3 * wet
bus = signal.sosfilt(signal.butter(2, 28, "high", fs=SR, output="sos"), bus)
bus = np.tanh(1.3 * bus / np.max(np.abs(bus))) / np.tanh(1.3)
bus *= np.minimum(1, T(DUR) / 0.005) * np.clip((DUR - T(DUR)) / 0.45, 0, 1)
bus *= 10 ** (-1 / 20) / np.max(np.abs(bus))

OUT.mkdir(parents=True, exist_ok=True)
wav = OUT / "soundtrack.wav"
with wave.open(str(wav), "wb") as w:
    w.setnchannels(2)
    w.setsampwidth(2)
    w.setframerate(SR)
    dither = rng.uniform(-0.5, 0.5, (2, N)) + rng.uniform(-0.5, 0.5, (2, N))  # TPDF
    w.writeframes(np.clip(np.round(bus * 32767 + dither), -32768, 32767).astype("<i2").T.tobytes())
print(f"wrote {wav}")

ffmpeg = os.environ.get("FFMPEG", "ffmpeg")
probe = subprocess.run(  # noqa: S603 - fixed argument list, ffmpeg from PATH or FFMPEG
    [ffmpeg, "-hide_banner", "-i", str(wav), "-af", "loudnorm=I=-14:TP=-1:LRA=11:print_format=json", "-f", "null", "-"],
    capture_output=True,
    text=True,
    check=True,
)
m = json.loads(probe.stderr[probe.stderr.rindex("{") : probe.stderr.rindex("}") + 1])
norm = (
    f"loudnorm=I=-14:TP=-1:LRA=11:measured_I={m['input_i']}:measured_TP={m['input_tp']}:measured_LRA={m['input_lra']}"
    f":measured_thresh={m['input_thresh']}:offset={m['target_offset']}:linear=true"
)
video = OUT / "watch_dawgs_launch.mp4"
subprocess.run(  # noqa: S603 - fixed argument list
    [
        ffmpeg,
        "-y",
        "-loglevel",
        "error",
        "-i",
        str(OUT / "watch_dawgs_launch_silent.mp4"),
        "-i",
        str(wav),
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
print(f"wrote {video} (soundtrack measured {m['input_i']} LUFS, normalised to -14)")

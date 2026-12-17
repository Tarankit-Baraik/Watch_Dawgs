"""Soundtracks for the Watch_Dawgs films, arranged on the synthesiser in synth.py (nothing sampled, nothing to license).

  promo        36 s, 100 BPM (a 120 BPM score played 1.2x slower); hits match WARP in promo.html.
  walkthrough  118 s, 120 BPM; chapter changes sit on bar lines and the foley (keys, clicks, sweeps) follows the
               cue sheet render.mjs exports from walkthrough.html (out/video/walkthrough_cues.json).

Run after render.mjs:  .venv\\Scripts\\python apps/web/video/soundtrack.py <promo|walkthrough> [--music track.wav]
--music joins your own track instead (faded and normalised), for when a licensed track is preferred.
Needs ffmpeg on PATH or in FFMPEG.
"""

import argparse
import json
from pathlib import Path

import numpy as np
import synth as S
from synth import (
    KICKS,
    SR,
    STEP,
    T,
    bass,
    bell,
    blip,
    boom,
    build,
    clap,
    crash,
    filt,
    glass_tap,
    hat,
    hit,
    key_thock,
    kick,
    kick_at,
    lead,
    mouse_click,
    noise,
    pad,
    place,
    pluck,
    riser,
    rng,
    saw,
    scan_sweep,
    shaker,
    snare,
    sparkle,
    sub_drop,
    ui_tick,
    whoosh_into,
)

CHORDS = [  # (bass root, pad voicing, arp/lead tones) for Am, F, C, G, one chord per 2 s bar
    (33, [57, 60, 64, 69], [69, 72, 76, 81]),
    (29, [53, 57, 60, 65], [65, 69, 72, 77]),
    (36, [55, 60, 64, 67], [67, 72, 76, 79]),
    (31, [55, 59, 62, 67], [67, 71, 74, 79]),
]
AM = CHORDS[0]
LOGO = [81, 84, 86, 88, 91, 93, 96, 98, 100, 103, 105]  # A minor pentatonic, one note per wordmark letter


def promo():
    S.start(30, slow=1.2)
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
    dt = T(4.42 * S.SLOW)
    drone = np.sin(2 * np.pi * 55 * dt) + 0.3 * filt(saw(110, dt), "low", 300)
    place("music", drone * np.minimum(1, dt / (3.0 * S.SLOW)) * np.minimum(1, (4.42 * S.SLOW - dt) / 0.03), 0.0, 0.22)
    place("music", pad(AM[1], 4.3, cutoff=700, attack=2.0), 0.0, 0.5)
    for when in sorted(0.1 + 1.0 * np.sqrt(rng.uniform(0, 1, 110))):  # denser as the grid fills
        place(
            "fx",
            blip(rng.choice([93, 96, 98, 100, 103]), 0.08),
            when,
            rng.uniform(0.03, 0.06),
            pan=rng.uniform(-0.8, 0.8),
            rev=0.3,
        )
    for i, m in enumerate([81, 79, 76, 74, 72, 69]):  # the vulnerable dots light up
        place("fx", pluck(m), 2.0 + i * STEP, 0.12, pan=0.5 - 0.2 * i, rev=0.3)
    for s in np.arange(2.0, 4.375, STEP * 2):  # a pulse starts under the tension
        place("music", bass(33, 0.2, cutoff=200), s, 0.25 * (0.4 + 0.6 * (s - 2) / 2.4))
    for s in np.arange(2.5, 4.375, STEP):
        place("drums", hat(), s, 0.03 + 0.05 * (s - 2.5) / 1.9, pan=0.3)
    for s in (3.0, 3.5, 4.0):
        place("drums", kick(), s, 0.7)
        KICKS.append(s)
    place("fx", bell(93), 3.5, 0.16, rev=0.6)  # the one P0 dot pings
    build(4.5, 1.1)

    # logo
    hit(4.5, 1.3)
    place("music", pad([45, 52, 57, 60, 64, 71], 1.8, cutoff=4000, attack=0.005), 4.5, 0.9, rev=0.6)
    for i, m in enumerate([81, 84, 86, 88, 91, 93, 96, 98, 100, 103, 105]):  # letters of the wordmark
        place("fx", blip(m, 0.15, 0.1), warp_inv(4.62 + i * 0.03), 0.05, pan=-0.6 + 0.12 * i, rev=0.5)
    gl = T(0.45)
    place(
        "fx",
        np.sin(2 * np.pi * np.cumsum(400 * 4 ** (gl / 0.45)) / SR) * np.sin(np.pi * gl / 0.45) ** 2,
        warp_inv(5.05),
        0.05,
        rev=0.5,
    )
    for s in np.arange(4.75, 6.0, STEP * 2):
        place("drums", hat(), s, 0.05, pan=-0.3)
    build(6.5, 0.6)

    # groove: upload, feeds, findings, score, upgrade, AI, tickets, final chorus
    for k in range(int((28.5 - 6.5) / STEP)):
        t = 6.5 + k * STEP
        s16 = k % 16
        root, voicing, tones = chord_at(t)
        ai = 21.0 <= t < 24.0
        if s16 == 0:
            place("music", pad(voicing, 2.0, cutoff=2600 if ai else 1400), t, 0.9 if ai else 0.6)
        if muted(t):
            continue
        if ai:  # half-time with bells over the AI scene
            if s16 in (0, 10):
                place("drums", kick(), t, 0.9)
                KICKS.append(t)
            if s16 == 8:
                place("drums", clap(), t, 0.45, rev=0.25)
            if s16 % 2 == 0:
                place("drums", hat(), t, 0.08, pan=0.25)
            if s16 % 4 == 2:
                place("fx", bell(tones[rng.integers(4)] + 12, 1.0), t, 0.05, pan=rng.uniform(-0.6, 0.6), rev=0.5)
            if s16 == 0:
                place("music", bass(root, 1.9, cutoff=220), t, 0.32)
            continue
        if s16 in (0, 3, 8, 10):
            place("drums", kick(), t, 0.9)
            KICKS.append(t)
        if s16 in (4, 12):
            place("drums", clap(), t, 0.45, rev=0.2)
        place("drums", hat(s16 == 14), t, (0.12 if s16 == 14 else [0.11, 0.04, 0.07, 0.04][s16 % 4]), pan=0.25)
        if s16 in (0, 2, 3, 6, 8, 10, 11, 14):
            place("music", bass(root + {3: 12, 11: 12, 14: 7}.get(s16, 0), STEP * 0.9), t, 0.34)
        if t >= 9.5:  # arp joins on the data-sources scene
            idx = [0, 1, 2, 3, 2, 1, 2, 3][s16 % 8]
            place(
                "music",
                pluck(tones[idx] + (12 if s16 >= 8 and t >= 12.0 else 0)),
                t,
                0.1,
                pan=0.4 if k % 2 else -0.4,
                rev=0.25,
            )
        hook = 18.5 <= t < 21.0 or 27.0 <= t < 28.5
        if hook and s16 in (0, 3, 6, 8, 10, 12, 14):
            idx = {0: 3, 3: 2, 6: 1, 8: 2, 10: 3, 12: 2, 14: 0}[s16]
            place("music", lead(tones[idx], STEP * (3 if s16 in (0, 3) else 2) * 0.9), t, 0.15, pan=0.1, rev=0.3)

    for t in (9.5, 12.0, 15.0, 18.0, 21.0):  # scene cuts
        whoosh_into(t)
        place("fx", crash(), t, 0.22, rev=0.4)
        place("fx", boom(0.8), t, 0.5)
    place("fx", riser(0.7, 500, 8000), 11.3, 0.2)  # zoom through the matcher
    for k in range(9):  # score terms pop in, then the total counts up
        place("fx", blip(76 + 2 * k, 0.08), warp_inv(15.75 + k * 0.12), 0.06, pan=-0.4 + 0.1 * k)
    cnt = T(0.6 * S.SLOW)
    place(
        "fx",
        np.sin(2 * np.pi * np.cumsum(300 * 6 ** (cnt / cnt[-1])) / SR) * (cnt / cnt[-1]) * np.exp(-cnt / 0.4),
        warp_inv(16.8),
        0.05,
    )
    place("fx", pluck(81), warp_inv(17.35), 0.2, rev=0.4)
    for i in (2, 3, 5):  # version digits roll over
        place(
            "fx",
            filt(noise(1500), "band", [2000, 6000]) * np.exp(-T(1500 / SR) / 0.006),
            warp_inv(19.05 + i * 0.07 + 0.25),
            0.25,
        )
    build(24.0, 1.0)
    hit(24.0)
    for i, m in enumerate([69, 72, 74, 76, 79, 81]):  # ticket states light up
        place("fx", pluck(m), warp_inv(24.5 + i * 0.2), 0.22, pan=-0.6 + 0.2 * i, rev=0.3)
        place("fx", blip(m + 12), warp_inv(24.5 + i * 0.2), 0.11, pan=-0.6 + 0.2 * i, rev=0.3)
    place("fx", pad([81, 84, 88, 93], 0.8, cutoff=6000, attack=0.003), 25.5, 1.2, rev=0.6)  # Verified
    place("fx", bell(93), 25.5, 0.15, rev=0.6)
    place("fx", crash(), 25.5, 0.25, rev=0.4)
    whoosh_into(warp_inv(26.3), 0.6)  # audit log slides in
    build(27.0, 0.5)
    hit(27.0, 1.2)
    for s in np.arange(28.25, 28.5, STEP / 2):
        place("drums", snare(), s, 0.5, rev=0.2)

    # end card
    hit(28.5, 1.4)
    place("music", pad([45, 52, 57, 60, 64, 71], 1.4, cutoff=3000, attack=0.005), 28.5, 1.0, rev=0.7)
    place("fx", bell(81), 28.5, 0.14, rev=0.7)
    for i, m in enumerate([81, 84, 86, 88, 91, 93, 96, 98, 100, 103, 105]):
        place("fx", blip(m, 0.15, 0.1), warp_inv(28.55 + i * 0.025), 0.045, pan=-0.6 + 0.12 * i, rev=0.6)

    return S.master("promo")


# ---------- walkthrough ----------
# (start, end, energy) per chapter; energy picks the drum pattern and how open the filters are.
SECTIONS = [
    (0, 8, "intro"),
    (8, 12, "logo"),
    (12, 18, "rise"),
    (18, 30, "full"),
    (30, 42, "full"),
    (42, 52, "full"),
    (52, 66, "half"),
    (66, 74, "air"),
    (74, 78, "lift"),
    (78, 90, "peak"),
    (90, 100, "full"),
    (100, 106, "half"),
    (106, 112, "lift"),
    (112, 118, "outro"),
]
DROPS = [(18, 1.3), (30, 0.8), (42, 0.9), (52, 0.8), (78, 1.4), (90, 0.9), (100, 0.7), (106, 0.6), (112, 1.6)]


def walkthrough():
    cues = json.loads((S.OUT / "walkthrough_cues.json").read_text())
    S.start(118, slow=1 / 1.18)  # 1.18 = SPEED in walkthrough.html: 118 s of score in 100 s

    # cold open: a low drone and a dark pad under the typing
    dt = T(8.0 * S.SLOW)
    drone = np.sin(2 * np.pi * 55 * dt) + 0.3 * filt(saw(110, dt), "low", 260)
    place("music", drone * np.minimum(1, dt / 3.0) * np.minimum(1, (8.0 * S.SLOW - dt) / 0.05), 0.0, 0.2)
    place("music", pad(AM[1], 7.8, cutoff=520, attack=3.0), 0.0, 0.55)
    for at, space in cues["type"]:
        place("fx", key_thock() * (0.7 if space else 1.0), at, 0.42, pan=rng.uniform(-0.25, 0.25), rev=0.06)
    build(8.0, 1.0)

    for t, big in DROPS:
        hit(t, big)
    for t in (18, 78):
        place("fx", sub_drop(), t, 0.55)
    place("music", pad([45, 52, 57, 60, 64, 71], 2.2, cutoff=4200, attack=0.005), 8.0, 0.9, rev=0.6)
    place("music", pad([45, 52, 57, 60, 64, 71], 4.0, cutoff=3200, attack=0.005), 112.0, 1.0, rev=0.7)
    place("fx", bell(93), 112.0, 0.14, rev=0.7)
    for start in cues["letters"]:  # wordmark letters
        for i, m in enumerate(LOGO):
            place("fx", blip(m, 0.15, 0.1), start + i * 0.03, 0.05, pan=-0.6 + 0.12 * i, rev=0.5)
    build(18.0, 1.0)
    build(42.0, 0.5)
    build(52.0, 0.75)
    build(78.0, 1.5)
    build(112.0, 2.0)
    place("fx", riser(4.0, 200, 10000), 108.0, 0.18)

    for start, end, energy in SECTIONS:
        if energy == "outro":
            sparkle(114.1, 1.6, n=10, gain=0.04)
            continue
        for k in range(int((end - start) / STEP)):
            t = start + k * STEP
            s16 = k % 16
            root, voicing, tones = CHORDS[int((t - start) // 2) % 4] if energy not in ("intro", "logo") else AM
            open_ = {"intro": 400, "logo": 900, "rise": 1600, "half": 1300, "air": 2400, "lift": 2200}.get(energy, 4500)
            if s16 == 0 and energy not in ("intro",):
                place(
                    "music",
                    pad(voicing, 2.0, cutoff=3000 if energy == "air" else 1500),
                    t,
                    0.85 if energy == "air" else 0.55,
                )
            gap = any(t2 - STEP <= t < t2 for t2, _ in DROPS) and energy != "air"
            if gap:
                continue
            # drums
            if energy in ("full", "peak"):
                if s16 in (0, 3, 8, 10) or (s16 == 14 and (k // 16) % 4 == 3):
                    kick_at(t)
                if s16 in (4, 12):
                    place("drums", clap(), t, 0.42, rev=0.2)
                place("drums", hat(s16 == 14), t, 0.11 if s16 == 14 else [0.1, 0.035, 0.065, 0.035][s16 % 4], pan=0.25)
                if s16 % 4 == 2:
                    place("drums", shaker(), t, 0.05, pan=-0.35)
            elif energy == "half":
                if s16 in (0, 10):  # a quieter half-time bed while there is more to read
                    kick_at(t, 0.6)
                if s16 == 8:
                    place("drums", clap(), t, 0.28, rev=0.35)
                if s16 % 2 == 0:
                    place("drums", hat(), t, 0.045, pan=0.25)
            elif energy in ("lift", "rise"):
                rise = (t - start) / (end - start)
                if s16 % 4 == 0 and (energy == "lift" or s16 in (0, 8)):
                    kick_at(t, 0.55 + 0.35 * rise)
                place("drums", hat(), t, 0.02 + 0.06 * rise, pan=0.25)
            elif energy == "logo" and s16 % 2 == 0 and t >= 9.0:
                place("drums", hat(), t, 0.04, pan=0.25)
            # bass
            if energy in ("full", "peak", "lift") and s16 in (0, 2, 3, 6, 8, 10, 11, 14):
                place(
                    "music",
                    bass(root + {3: 12, 11: 12, 14: 7}.get(s16, 0), STEP * 0.9, cutoff=min(open_, 520)),
                    t,
                    0.32,
                )
            elif energy in ("half", "air") and s16 == 0:
                place("music", bass(root, 1.9, cutoff=200), t, 0.3)
            elif energy in ("logo", "rise") and s16 % 2 == 0:
                place("music", bass(root, 0.2, cutoff=220 + 200 * (t - 8) / 10), t, 0.24)
            # arp with a dotted-8th ping-pong
            if energy in ("full", "peak", "rise", "lift", "half") or (energy == "logo" and t >= 10):
                if energy != "half" or s16 % 2 == 0:
                    idx = [0, 1, 2, 3, 2, 1, 2, 3][s16 % 8]
                    up = 12 if s16 >= 8 and energy in ("full", "peak") else 0
                    place(
                        "music",
                        pluck(tones[idx] + up, cutoff=open_),
                        t,
                        0.09,
                        pan=0.4 if k % 2 else -0.4,
                        rev=0.2,
                        dly=0.35,
                    )
            if energy == "air" and s16 % 4 == 2:
                place(
                    "fx", bell(tones[rng.integers(4)] + 12, 1.0), t, 0.045, pan=rng.uniform(-0.6, 0.6), rev=0.5, dly=0.3
                )
            # lead hook on the second drop
            if energy == "peak" and s16 in (0, 3, 6, 8, 10, 12, 14) and t >= 80:
                idx = {0: 3, 3: 2, 6: 1, 8: 2, 10: 3, 12: 2, 14: 0}[s16]
                place(
                    "music",
                    lead(tones[idx], STEP * (3 if s16 in (0, 3) else 2) * 0.9),
                    t,
                    0.13,
                    pan=0.1,
                    rev=0.3,
                    dly=0.25,
                )

    # foley on the walkthrough's own cues
    for t in cues["whips"]:
        whoosh_into(t, 0.7, 0.28)
    for t in cues["clicks"]:
        place("fx", mouse_click(), t, 0.5, pan=0.2)
        place("fx", glass_tap(96), t, 0.08, pan=0.2, rev=0.3)
    for t in cues["spots"]:
        place("fx", ui_tick(), t, 0.12, rev=0.2)
    for b0, b1 in cues["beams"]:
        place("fx", scan_sweep(b1 - b0), b0, 0.18, rev=0.2)
    for t in cues["swaps"]:
        place("fx", glass_tap(93), t, 0.14, rev=0.5)
    r0, r1 = cues["reveal"]
    sparkle(r0, r1 - r0, n=16, gain=0.05)
    place("fx", riser(r1 - r0, 800, 9000), r0, 0.08)
    f0, _ = cues["formula"]
    for i in range(9):
        place("fx", ui_tick(76 + 2 * i), f0 + i * 0.16, 0.1, pan=-0.4 + 0.1 * i)
    cnt = T(0.8)
    place(
        "fx",
        np.sin(2 * np.pi * np.cumsum(300 * 6 ** (cnt / cnt[-1])) / SR) * (cnt / cnt[-1]) * np.exp(-cnt / 0.5),
        f0 + 1.5,
        0.04,
    )
    r0, _ = cues["roll"]
    for i in (2, 3, 5):  # version digits roll over
        place("fx", filt(noise(1500), "band", [2000, 6000]) * np.exp(-T(1500 / SR) / 0.006), r0 + 0.95 + i * 0.07, 0.25)
    return S.master("walkthrough")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("film", choices=["promo", "walkthrough"])
    ap.add_argument("--music", type=Path, help="use this track instead of the synthesised score")
    a = ap.parse_args()
    if a.music:
        S.mux(a.music, a.film, fade_at={"promo": 34.5, "walkthrough": 116.5}[a.film])
    else:
        S.mux({"promo": promo, "walkthrough": walkthrough}[a.film](), a.film)


if __name__ == "__main__":
    main()

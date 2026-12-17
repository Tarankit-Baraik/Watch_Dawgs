// Shared by stage.html (promo) and walkthrough.html: easing, kinetic words, shot framing and the frame clock.
// Every frame is a pure function of time. film() exposes seek(t) for render.mjs, #play for real-time preview
// and #t=12.5 to inspect one frame.
const $ = (s) => document.querySelector(s);
const clamp = (x, a = 0, b = 1) => Math.min(b, Math.max(a, x));
const mix = (a, b, q) => a + (b - a) * q;
const E = {
  lin: (t) => t,
  out3: (t) => 1 - (1 - t) ** 3,
  expo: (t) => (t >= 1 ? 1 : 1 - 2 ** (-10 * t)),
  inOut: (t) => (t < 0.5 ? 4 * t * t * t : 1 - (-2 * t + 2) ** 3 / 2),
  in3: (t) => t * t * t,
  back: (t) => 1 + 2.70158 * (t - 1) ** 3 + 1.70158 * (t - 1) ** 2,
};
// progress of t through [a, b], eased
const p = (t, a, b, e = E.out3) => e(clamp((t - a) / (b - a)));
const lr = (r1, r2, q) => r1.map((v, i) => mix(v, r2[i], q));
const css = (el, o) => Object.assign(el.style, o);

// Headline words rise out of a mask; {id} tokens become counters.
function split(el) {
  el.innerHTML = el.textContent.trim().split(/\s+/).map((w) => {
    if (w === "|") return "<br>";
    const m = w.match(/^\{(\w+)\}(.*)$/);
    return `<span class="w"><span>${m ? `<b class="num" id="${m[1]}">0</b>${m[2]}` : w}</span></span>`;
  }).join(" ");
  el._w = [...el.querySelectorAll(".w > span")];
}
function words(el, t, tin, tout = Infinity, st = 0.05) {
  const n = el._w.length;
  el.style.visibility = t < tin || t > tout + n * st * 0.5 + 0.4 ? "hidden" : "visible";
  el._w.forEach((s, i) => {
    const a = p(t, tin + i * st, tin + i * st + 0.6, E.expo);
    const b = p(t, tout + i * st * 0.5, tout + i * st * 0.5 + 0.34, E.in3);
    s.style.transform = `translateY(${(1 - a) * 115 + b * -115}%)`;
  });
}
// Fit page rectangle r = [x, y, w, h] (CSS px of the 1920-wide capture) into a .shot frame; .layer children share the
// page coordinates, so overlays drawn in page pixels follow the camera. Returns the zoom.
function frame(el, r) {
  const W = parseFloat(el.style.width), H = parseFloat(el.style.height);
  const s = Math.max(W / r[2], H / r[3]);
  const tf = `translate(${(W - r[2] * s) / 2 - r[0] * s}px,${(H - r[3] * s) / 2 - r[1] * s}px) scale(${s})`;
  for (const img of el.querySelectorAll("img, .layer")) img.style.transform = tf;
  return s;
}
const show = (el, o) => (el.style.opacity = o);

function film({ duration, scenes, whips = [], warp = (m) => m, after = () => {} }) {
  const grain = $("#grain").getContext("2d");
  const noise = [0, 1, 2, 3, 4, 5].map(() => {
    const d = grain.createImageData(512, 512);
    for (let i = 0; i < d.data.length; i += 4) { const v = Math.random() * 255; d.data[i] = d.data[i + 1] = d.data[i + 2] = v; d.data[i + 3] = 255; }
    return d;
  });
  const els = Object.keys(scenes).map((id) => document.getElementById(id));
  function seek(m) {
    const t = warp(m);
    Object.values(scenes).forEach((fn, i) => {
      const el = els[i];
      const on = t >= +el.dataset.a && t < +el.dataset.b;
      el.style.display = on ? "block" : "none";
      if (on) fn(t);
    });
    let bx = 0, by = 0;
    for (const [w, dir] of whips) {
      const b = 34 * Math.exp(-(((t - w) / 0.07) ** 2));
      if (dir === "x") bx += b; else by += b;
    }
    $("#mbg").setAttribute("stdDeviation", `${bx.toFixed(2)} ${by.toFixed(2)}`);
    $("#world").style.filter = bx + by > 0.4 ? "url(#mb)" : "none";
    after(t, m);
    const f = Math.floor(m * 60);
    grain.putImageData(noise[f % 6], 0, 0);
    $("#grain").style.transform = `translate(${(f * 37) % 64}px, ${(f * 53) % 64}px)`;
  }
  window.DURATION = duration;
  window.seek = seek;
  window.ready = Promise.all([...document.images].map((i) => i.decode().catch(() => {}))).then(() => document.fonts.ready).then(() => true);
  window.ready.then(() => {
    const h = location.hash;
    if (h.startsWith("#t=")) seek(parseFloat(h.slice(3)));
    else if (h === "#play") {
      const sc = $("#scrub");
      sc.max = duration;
      sc.style.display = "block";
      let t0 = performance.now(), off = 0;
      sc.oninput = () => { off = +sc.value; t0 = performance.now(); };
      const loop = () => { const t = (off + (performance.now() - t0) / 1000) % duration; sc.value = t; seek(t); requestAnimationFrame(loop); };
      loop();
    } else seek(0);
  });
}

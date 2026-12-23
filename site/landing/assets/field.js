/* Sabotix landing page: the opening picture. 1,000 sample findings fall into place by score; seven stand apart.
   The same picture every time (a fixed seed), drawn at rest at once when the reader asks for less motion. */
(function () {
  'use strict';
  var box = document.getElementById('field');
  if (!box || !window.requestAnimationFrame) { return; }
  var canvas = document.createElement('canvas'), ctx = canvas.getContext('2d');
  if (!ctx) { return; }
  box.appendChild(canvas);
  var still = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  var seed = 7, dots = [], start = null, W = 0, H = 0;
  function rnd() { seed = (seed * 16807) % 2147483647; return seed / 2147483647; }
  var i, score;
  for (i = 0; i < 993; i++) {
    do { score = 0.27 + 0.13 * Math.sqrt(-2 * Math.log(rnd())) * Math.cos(6.2832 * rnd()); if (rnd() < 0.3) { score += 0.18; } } while (score < 0.02 || score > 0.78);
    dots.push({ s: score, w: rnd(), top: false });
  }
  [0.845, 0.865, 0.885, 0.905, 0.925, 0.945, 0.965].forEach(function (s) { dots.push({ s: s, w: rnd(), top: true }); });

  function layout() {
    var r = box.getBoundingClientRect(), dpr = Math.min(window.devicePixelRatio || 1, 2);
    W = r.width; H = r.height;
    canvas.width = Math.round(W * dpr); canvas.height = Math.round(H * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    var pad = Math.max(W * 0.05, 16), step, size, cols, tall;
    /* the seven keep clear ground around them on a narrow screen: the others end before them */
    var span = Math.min(W - 2 * pad, (W - 2 * pad - 150) / 0.78);
    /* the largest square that keeps the tallest pile inside the picture */
    for (step = 22; step > 3; step -= 0.5) {
      cols = {}; tall = 0;
      dots.forEach(function (d) { if (!d.top) { var c = Math.floor(d.s * span / step); cols[c] = (cols[c] || 0) + 1; tall = Math.max(tall, cols[c]); } });
      if (tall * step < H - 8) { break; }
    }
    size = step * 0.74; cols = {};
    var big = Math.max(step * 1.35, 11), gap = big * 1.3, right = W - pad;
    dots.forEach(function (d, n) {
      if (d.top) { var k = n - 993; d.x = right - (7 - k) * gap; d.y = H - big - 4; d.z = big; return; }
      var c = Math.floor(d.s * span / step), row = cols[c] || 0;
      cols[c] = row + 1; d.x = pad + c * step; d.y = H - 4 - (row + 1) * step; d.z = size;
    });
  }
  function draw(t) {
    ctx.clearRect(0, 0, W, H);
    dots.forEach(function (d) {
      var p = d.top ? (t - 1300 - 60 * (d.s - 0.845) * 50) / 500 : (t - d.w * 800) / 700, y;
      p = Math.max(0, Math.min(1, p));
      if (!p) { return; }
      y = d.y - (1 - p * p) * (d.y + 30);
      ctx.fillStyle = d.top ? '#ffd23f' : 'rgba(255,255,255,' + (0.38 + 0.4 * d.w) + ')';
      ctx.fillRect(d.x, y, d.z, d.z);
    });
  }
  function frame(now) {
    if (start === null) { start = now; }
    draw(now - start);
    if (now - start < 2200) { window.requestAnimationFrame(frame); }
  }
  layout();
  if (still) { draw(1e6); } else { window.requestAnimationFrame(frame); }
  var last = W + 'x' + H;
  window.addEventListener('resize', function () {
    layout();
    if (last !== W + 'x' + H) { last = W + 'x' + H; draw(1e6); }
  });
}());

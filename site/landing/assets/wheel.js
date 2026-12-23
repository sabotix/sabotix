/* Sabotix landing page: the wheel of famous CVEs beside the opening text. The page holds the cabins and their
   lines; the stylesheet turns the wheel. This file shows the line of the cabin at the top, or of the one under the
   pointer, and runs the pause button. A reader who asks for less motion gets a wheel at rest and may start it. */
(function () {
  'use strict';
  var wheel = document.getElementById('wheel');
  if (!wheel) { return; }
  var cabins = Array.prototype.slice.call(wheel.querySelectorAll('.cabin'));
  var id = wheel.querySelector('.wheel-id'), line = wheel.querySelector('.wheel-line'), button = wheel.querySelector('button');
  var paused = !!(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
  var held = null, shown = null, release = 0;

  function show(cabin) {
    if (cabin === shown) { return; }
    if (shown) { shown.classList.remove('is-on'); }
    shown = cabin;
    cabin.classList.add('is-on');
    id.textContent = cabin.getAttribute('data-id');
    line.textContent = cabin.querySelector('.cabin-line').textContent;
  }
  function highest() {
    return cabins.reduce(function (a, b) { return b.getBoundingClientRect().top < a.getBoundingClientRect().top ? b : a; });
  }
  function apply() {
    wheel.classList.toggle('is-paused', paused || !!held);
    button.textContent = button.getAttribute(paused ? 'data-play' : 'data-pause');
  }
  function hold(cabin) { held = cabin; if (cabin) { show(cabin); } apply(); }

  cabins.forEach(function (c) {
    c.addEventListener('pointerenter', function (e) {
      window.clearTimeout(release);
      hold(c);
      /* a finger leaves at once: its line stays long enough to be read */
      if (e.pointerType === 'touch') { release = window.setTimeout(function () { hold(null); }, 5000); }
    });
    c.addEventListener('pointerleave', function (e) { if (e.pointerType !== 'touch') { hold(null); } });
  });
  button.addEventListener('click', function () { paused = !paused; apply(); });
  show(cabins[0]);
  apply();
  window.setInterval(function () { if (!paused && !held && !document.hidden && wheel.offsetWidth) { show(highest()); } }, 1000);
}());

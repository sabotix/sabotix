/* Sabotix landing page: the repository's stars beside the link to it. The number comes from this site
   (/api/stars, kept for an hour), so the reader's browser never talks to GitHub. A small number is not shown. */
(function () {
  'use strict';
  var FROM = 25;
  var places = Array.prototype.slice.call(document.querySelectorAll('[data-stars]'));
  if (!places.length || !window.fetch) { return; }
  window.fetch('/api/stars', { credentials: 'omit' }).then(function (r) { return r.ok ? r.json() : null; }).then(function (d) {
    if (!d || typeof d.stars !== 'number' || d.stars < FROM) { return; }
    var text = d.stars < 1000 ? String(d.stars) : (Math.floor(d.stars / 100) / 10).toLocaleString(document.documentElement.lang) + 'k';
    places.forEach(function (p) { p.querySelector('b').textContent = text; p.hidden = false; });
  }).catch(function () { /* the link stands without the number */ });
}());

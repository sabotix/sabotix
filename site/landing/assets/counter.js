/* Sabotix landing page: the findings in the title keep coming, the decisions do not. The number grows by 3 to 5,
   and after 20 seconds of watching it is suddenly 999,999 and red. The wheel's pause button stops it too; a reader who
   asks for less motion keeps the plain title. A screen reader always reads the first number. */
(function () {
  'use strict';
  var title = document.getElementById('hero-count'), wheel = document.getElementById('wheel');
  if (!title || (window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches)) { return; }
  var number = title.querySelector('b'), count = 1000, ticks = 0, timer = 0;
  var format = new Intl.NumberFormat(document.documentElement.lang);

  function tick() {
    if (document.hidden || (wheel && wheel.classList.contains('is-paused'))) { return; }
    ticks += 1;
    count += 3 + Math.floor(Math.random() * 3);
    if (ticks === 50) { /* 50 x 400 ms */
      count = 999999;
      title.classList.add('is-flood');
      window.clearInterval(timer);
    }
    number.textContent = format.format(count);
  }
  timer = window.setInterval(tick, 400);
}());

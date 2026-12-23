// SITE-01: when this browser sees the public demo's card (partials/demo_ask.html). The card comes after AFTER pages,
// and once it is closed or one of its links is followed it never comes back. Both facts live in localStorage and
// nothing is sent to the server. Where storage is blocked there is no card.
(function () {
    'use strict';
    var card = document.getElementById('demoAsk');
    if (!card) { return; }
    var PAGES = 'demoAsk.pages';
    var DONE = 'demoAsk.done';
    var AFTER = 5;

    function done() {
        try {
            return localStorage.getItem(DONE) !== null;
        } catch (e) {
            return true;
        }
    }

    try {
        if (done()) { return; }
        var pages = Math.min((parseInt(localStorage.getItem(PAGES), 10) || 0) + 1, AFTER);
        localStorage.setItem(PAGES, String(pages));
        if (pages < AFTER) { return; }
    } catch (e) {
        return;
    }

    // The page gets as much room at its end as the card takes, so its last controls can be scrolled clear of it.
    function makeRoom() {
        if (card.hidden) { return; }
        document.body.style.setProperty('--demo-ask-space', (card.offsetHeight + 32) + 'px');
        document.body.classList.add('demo-ask-open');
    }

    function hide() {
        card.hidden = true;
        document.body.classList.remove('demo-ask-open');
    }

    function dismiss() {
        hide();
        try {
            localStorage.setItem(DONE, '1');
        } catch (e) { /* the card is gone from this page either way */ }
    }

    card.querySelector('[data-demo-ask-close]').addEventListener('click', dismiss);
    card.querySelectorAll('[data-demo-ask-link]').forEach(function (link) {
        link.addEventListener('click', dismiss);
        link.addEventListener('auxclick', function (event) {
            if (event.button === 1) { dismiss(); }   // opened in a new tab with the middle button
        });
    });
    // Closed in another tab, or on a later page before "back" brought this one out of the browser's page cache.
    function follow() {
        if (done()) { hide(); }
    }
    window.addEventListener('storage', follow);
    window.addEventListener('pageshow', follow);
    window.addEventListener('resize', makeRoom);

    card.hidden = false;
    makeRoom();
})();

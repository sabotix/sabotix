/**
 * INV-10: the internal advisory page's "matches Inventory Watch has not opened" band.
 *
 * The page draws the band hidden. This reads GET <data-pending-url> once, after the page is drawn (the answer runs the
 * matcher, so the page itself never does), and shows the band only when the server sends a message: the switch is off
 * and something is pending. The message is the server's own translated text; it is written with textContent, never as
 * markup. A failed read leaves the band hidden.
 */
(function () {
    'use strict';

    function start() {
        const holder = document.querySelector('[data-pending-matches]');
        if (!holder || !holder.dataset.pendingUrl) return;
        fetch(holder.dataset.pendingUrl, {credentials: 'same-origin', headers: {'Accept': 'application/json'}})
            .then(function (response) { return response.ok ? response.json() : null; })
            .then(function (answer) {
                if (!answer || !answer.message) return;
                const message = holder.querySelector('.status-band-message');
                if (!message) return;
                message.textContent = answer.message;
                holder.hidden = false;
            })
            .catch(function () { /* the band stays hidden */ });
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', start);
    } else {
        start();
    }
})();

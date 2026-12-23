// ERR-01: the error pages' only script (templates/errors/). Loaded in <head> so the
// theme is set before the page paints, as base.html does inline. Without JS the
// pages still work: "Go back" and "Copy" stay hidden and the reference remains
// selectable text.
(function () {
    try {
        var stored = localStorage.getItem('theme');
        var theme = stored || (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches
            ? 'dark' : 'light');
        document.documentElement.setAttribute('data-bs-theme', theme);
    } catch (err) {
        document.documentElement.setAttribute('data-bs-theme', 'light');
    }

    document.addEventListener('DOMContentLoaded', function () {
        var back = document.querySelector('[data-error-back]');
        if (back && window.history.length > 1) {
            back.hidden = false;
            back.addEventListener('click', function () { window.history.back(); });
        }

        var copy = document.querySelector('[data-error-copy]');
        var reference = document.querySelector('[data-error-reference]');
        if (copy && reference && navigator.clipboard && window.isSecureContext) {
            copy.hidden = false;
            var label = copy.querySelector('span');
            var original = label ? label.textContent : '';
            copy.addEventListener('click', function () {
                navigator.clipboard.writeText(reference.dataset.errorReference).then(function () {
                    if (label) label.textContent = copy.dataset.copiedLabel || original;
                    setTimeout(function () { if (label) label.textContent = original; }, 2000);
                }).catch(function (err) { console.warn('Copy failed', err); });
            });
        }
    });
}());

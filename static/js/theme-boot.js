// LOGIN-02: theme init for a standalone page (the sign-in page), loaded in <head> so the theme is set before the page
// paints. The same order as base.html and the error pages (static/js/error-pages.js, which stays as it is): the
// stored choice, then the system preference. No inline script: the page keeps the CSP-friendly shape of ERR-01.
(function () {
    try {
        var stored = localStorage.getItem('theme');
        var theme = stored || (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches
            ? 'dark' : 'light');
        document.documentElement.setAttribute('data-bs-theme', theme);
    } catch (err) {
        document.documentElement.setAttribute('data-bs-theme', 'light');
    }
}());

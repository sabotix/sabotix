/* Diagrams for the user guide (DOCS-INFRA-01, U-06 A).
 *
 * A ```mermaid block is written by pymdownx.superfences as <pre class="diagram-source"><code>...</code></pre>
 * (mkdocs.base.yml, custom_fences). The class is deliberately not "mermaid": Material's own integration watches
 * pre.mermaid and fetches Mermaid from a CDN when no global `mermaid` exists, and this site loads nothing from another
 * host. The Mermaid copy is assets/vendor/mermaid-<version>/mermaid.min.js, loaded before this file.
 *
 * Every diagram is drawn again when the reader switches between light and dark, so its colours follow the page. */
(function () {
  'use strict';

  var counter = 0;

  function scheme() {
    return document.body.getAttribute('data-md-color-scheme') === 'slate' ? 'dark' : 'default';
  }

  function draw(root) {
    if (typeof window.mermaid === 'undefined') {
      return;
    }
    window.mermaid.initialize({ startOnLoad: false, theme: scheme(), securityLevel: 'strict' });
    var blocks = (root || document).querySelectorAll('pre.diagram-source');
    Array.prototype.forEach.call(blocks, function (pre) {
      var source = pre.getAttribute('data-diagram') || pre.textContent;
      pre.setAttribute('data-diagram', source);
      counter += 1;
      window.mermaid.render('doc-diagram-' + counter, source).then(function (result) {
        var figure = pre.nextElementSibling;
        if (!figure || !figure.classList.contains('diagram')) {
          figure = document.createElement('div');
          figure.className = 'diagram';
          pre.parentNode.insertBefore(figure, pre.nextSibling);
        }
        figure.innerHTML = result.svg;
        pre.hidden = true;
      }).catch(function () {
        /* The source stays visible as a code block: a reader still gets the content. */
        pre.hidden = false;
      });
    });
  }

  function start() {
    draw(document);
    new MutationObserver(function () { draw(document); })
      .observe(document.body, { attributes: true, attributeFilter: ['data-md-color-scheme'] });
  }

  if (window.document$ && typeof window.document$.subscribe === 'function') {
    window.document$.subscribe(function () { draw(document); });
    new MutationObserver(function () { draw(document); })
      .observe(document.body, { attributes: true, attributeFilter: ['data-md-color-scheme'] });
  } else if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', start);
  } else {
    start();
  }
})();

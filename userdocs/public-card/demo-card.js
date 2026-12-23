/* The way from the public guide to the demo form of the project site: a button in the header of every page, and a card in
   the corner from the second page a reader opens, in whatever tab. Both are links: nothing is collected or sent. The card,
   closed or followed once, stays away in this browser; the button stays. Added to the public build by
   tools/build_public.py --demo-card; the guide bundled with the product never has them. */
(function () {
  "use strict";
  var data = document.currentScript.dataset;
  var CLOSED = "demoCardClosed";
  var FIRST = "demoCardFirstPage";

  function make(tag, className, text) {
    var element = document.createElement(tag);
    element.className = className;
    if (text) element.textContent = text;
    return element;
  }

  function demoLink(className) {
    var link = make("a", className, data.label);
    link.href = data.href;
    return link;
  }

  var search = document.querySelector(".md-header__inner .md-search");
  if (search) search.parentNode.insertBefore(demoLink("demo-link"), search);

  try {
    if (window.localStorage.getItem(CLOSED)) return;
    var first = window.localStorage.getItem(FIRST);
    if (!first) window.localStorage.setItem(FIRST, window.location.pathname);
    if (!first || first === window.location.pathname) return;
  } catch (error) {
    return; // without storage a closed card could not stay closed, so there is none
  }

  var card = make("aside", "demo-card");
  var link = demoLink("demo-card__link");
  var close = make("button", "demo-card__close", "\u00d7");
  card.setAttribute("aria-label", data.label);
  close.type = "button";
  close.setAttribute("aria-label", data.close);

  function dismiss() {
    try { window.localStorage.setItem(CLOSED, "1"); } catch (error) { /* gone for this page only */ }
    card.remove();
  }
  close.addEventListener("click", dismiss);
  link.addEventListener("click", dismiss);
  card.append(make("p", "demo-card__title", data.title), make("p", "demo-card__text", data.text), link, close);
  document.body.appendChild(card);
})();

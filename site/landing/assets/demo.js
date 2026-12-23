/* The demo request form. The spam check (Cloudflare Turnstile) is loaded when the reader reaches or focuses the form,
   never with the page. The texts are data- attributes of the form, so both languages share this file. */
(function () {
  "use strict";
  var form = document.getElementById("demo-form");
  if (!form) return;
  var status = document.getElementById("demo-status");
  var button = form.querySelector('button[type="submit"]');
  var email = form.querySelector('input[type="email"]');
  var widget = null;
  var requested = false;
  var sending = false;

  function say(key, state) {
    status.textContent = form.dataset[key];
    status.dataset.state = state || "";
  }

  function loadCheck() {
    if (requested) return;
    requested = true;
    window.demoCheckReady = function () {
      widget = window.turnstile.render("#demo-turnstile", {
        sitekey: form.dataset.sitekey,
        action: "demo-request",
        language: document.documentElement.lang,
        size: "flexible"
      });
    };
    var script = document.createElement("script");
    script.src = "https://challenges.cloudflare.com/turnstile/v0/api.js?onload=demoCheckReady&render=explicit";
    script.async = true;
    script.onerror = function () {
      requested = false;
      script.remove();
      say("unavailable", "error");
    };
    document.head.appendChild(script);
  }

  form.addEventListener("focusin", loadCheck);
  if ("IntersectionObserver" in window) {
    var seen = new IntersectionObserver(function (entries) {
      if (entries.some(function (entry) { return entry.isIntersecting; })) {
        seen.disconnect();
        loadCheck();
      }
    });
    seen.observe(form);
  } else {
    loadCheck();
  }

  function failed(code) {
    var messages = { invalid_email: "invalidEmail", too_long: "tooLong", check_failed: "checkFailed" };
    say(messages[code] || "unavailable", "error");
    if (code === "invalid_email") {
      email.setAttribute("aria-invalid", "true");
      email.focus();
    }
    // A token is good for one attempt.
    if (widget !== null) window.turnstile.reset(widget);
  }

  email.addEventListener("input", function () { email.removeAttribute("aria-invalid"); });

  form.addEventListener("submit", function (event) {
    event.preventDefault();
    loadCheck();
    if (sending) return;
    var fields = Object.fromEntries(new FormData(form));
    if (!fields["cf-turnstile-response"]) {
      say("wait", "error");
      return;
    }
    sending = true;
    button.disabled = true;
    say("sending");
    // The default fetch mode: with the page's no-referrer policy, "same-origin" mode would send "Origin: null".
    fetch(form.getAttribute("action"), {
      method: "POST",
      headers: { "Content-Type": "application/json", "Accept": "application/json" },
      body: JSON.stringify(fields)
    })
      .then(function (response) { return response.json(); })
      .then(function (answer) {
        if (!answer.ok) {
          failed(answer.error);
          return;
        }
        form.classList.add("sent");
        say("ok", "ok");
        status.focus();
      })
      .catch(function () { failed(); })
      .then(function () {
        sending = false;
        button.disabled = false;
      });
  });
})();

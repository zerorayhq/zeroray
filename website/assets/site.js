// Progressive enhancement only: every page works without JavaScript.
(function () {
  "use strict";
  var cfg = window.ZERORAY_SITE || {};
  var $ = function (sel, root) { return (root || document).querySelector(sel); };
  var $$ = function (sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); };

  // Menu toggle for narrow screens.
  document.documentElement.classList.add("js");
  var toggle = $(".nav-toggle"), nav = $("#main-nav");
  if (toggle && nav) {
    toggle.hidden = false;
    var setOpen = function (open) { nav.classList.toggle("open", open); toggle.setAttribute("aria-expanded", open ? "true" : "false"); };
    toggle.addEventListener("click", function () { setOpen(!nav.classList.contains("open")); });
    $$("a", nav).forEach(function (a) { a.addEventListener("click", function () { setOpen(false); }); });
    document.addEventListener("keydown", function (e) { if (e.key === "Escape" && nav.classList.contains("open")) { setOpen(false); toggle.focus(); } });
  }

  // E-mail address, when configured.
  if (cfg.contactEmail) {
    $$("[data-contact-address]").forEach(function (el) {
      el.textContent = cfg.contactEmail;
      el.href = "mailto:" + cfg.contactEmail;
    });
    $$("[data-email-block], [data-email-inline]").forEach(function (el) { el.hidden = false; });
    $$("[data-no-email-block]").forEach(function (el) { el.hidden = true; });
  }

  // Copy buttons.
  $$("[data-copy]").forEach(function (btn) {
    btn.hidden = !navigator.clipboard;
    btn.addEventListener("click", function () {
      var target = document.getElementById(btn.getAttribute("data-copy"));
      if (!target) return;
      navigator.clipboard.writeText(target.getAttribute("data-text") || target.textContent.trim()).then(function () {
        var old = btn.textContent;
        btn.textContent = "Copied";
        setTimeout(function () { btn.textContent = old; }, 1600);
      });
    });
  });

  // Respect reduced motion: do not autoplay videos.
  if (window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
    $$("video[autoplay]").forEach(function (video) {
      video.removeAttribute("autoplay");
      video.pause();
      video.setAttribute("controls", "");
    });
  }

  // Contact form.
  var form = $("[data-contact-form]");
  if (!form) return;
  var status = $("#form-status");
  var button = $("button[type=submit]", form);
  var params = new URLSearchParams(location.search);
  var show = function (kind, text) {
    status.hidden = false;
    status.className = "form-status " + kind;
    status.textContent = text;
  };
  if (params.get("topic") && form.topic.querySelector('option[value="' + params.get("topic") + '"]')) {
    form.topic.value = params.get("topic");
  }
  if (params.get("error")) show("error", "Your message could not be sent. Please check the fields and try again.");
  form.t.value = String(Date.now());
  if (!cfg.contactEndpoint) {
    button.disabled = true;
    show("info", "The form goes live together with the website. Until then, please use GitHub Discussions.");
    return;
  }
  form.action = cfg.contactEndpoint;
  form.addEventListener("submit", function (ev) {
    ev.preventDefault();
    if (!form.checkValidity()) {
      form.reportValidity();
      return;
    }
    var data = {};
    new FormData(form).forEach(function (v, k) { data[k] = v; });
    button.disabled = true;
    button.textContent = "Sending…";
    fetch(cfg.contactEndpoint, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(data) })
      .then(function (res) { return res.json().then(function (body) { return { ok: res.ok, body: body }; }); })
      .then(function (r) {
        if (r.ok) {
          location.href = "contact-thanks.html";
          return;
        }
        throw new Error(r.body && r.body.error);
      })
      .catch(function (err) {
        show("error", (err && err.message) || "Your message could not be sent. Please try again later.");
        button.disabled = false;
        button.textContent = "Send";
      });
  });
})();

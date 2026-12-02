// Progressive enhancement only: every page works without JavaScript.
(function () {
  "use strict";
  var cfg = window.ZERORAY_SITE || {};
  var discussions = "https://github.com/zerorayhq/zeroray/discussions";

  // Contact links: a prefilled e-mail when an address is configured, otherwise GitHub Discussions.
  var links = document.querySelectorAll("[data-contact]");
  for (var i = 0; i < links.length; i++) {
    var a = links[i];
    if (cfg.contactEmail) {
      var kind = a.getAttribute("data-contact");
      var subject = kind === "pilot" ? "ZeroRay pilot" : kind === "security" ? "ZeroRay security" : "ZeroRay";
      var body = kind === "pilot"
        ? "Organisation:\nNumber of users:\nWho needs access (staff, suppliers, vendors):\nSystems (web, RDP, SSH, VNC):\nIdentity provider:\nTimeline:\n"
        : "";
      a.href = "mailto:" + cfg.contactEmail + "?subject=" + encodeURIComponent(subject) +
        (body ? "&body=" + encodeURIComponent(body) : "");
    } else if (!a.getAttribute("href") || a.getAttribute("href") === "#contact") {
      a.href = discussions;
    }
  }
  var addr = document.querySelectorAll("[data-contact-address]");
  for (var j = 0; j < addr.length; j++) {
    addr[j].textContent = cfg.contactEmail || "GitHub Discussions";
  }

  // Copy buttons.
  var buttons = document.querySelectorAll("[data-copy]");
  for (var k = 0; k < buttons.length; k++) {
    buttons[k].hidden = !navigator.clipboard;
    buttons[k].addEventListener("click", function (ev) {
      var btn = ev.currentTarget;
      var target = document.getElementById(btn.getAttribute("data-copy"));
      if (!target) return;
      navigator.clipboard.writeText(target.getAttribute("data-text") || target.textContent.trim()).then(function () {
        var old = btn.textContent;
        btn.textContent = "Copied";
        setTimeout(function () { btn.textContent = old; }, 1600);
      });
    });
  }

  // Respect reduced motion: do not autoplay the demo.
  var video = document.querySelector("video[data-demo]");
  if (video && window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
    video.removeAttribute("autoplay");
    video.pause();
    video.setAttribute("controls", "");
  }
})();

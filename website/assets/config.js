// Site settings. Change these values; no build step is needed.
window.ZERORAY_SITE = {
  // Show prices on the pricing section. false shows "Ask for a quote" instead.
  showPrices: true,

  // Address for pilot and sales enquiries. Leave empty until the address exists:
  // contact buttons then point to GitHub Discussions instead.
  contactEmail: "",
};

// Applied before first paint so hidden prices never flash.
if (window.ZERORAY_SITE.showPrices === false) {
  document.documentElement.setAttribute("data-prices", "hide");
}

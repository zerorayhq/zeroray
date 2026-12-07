// Site settings. Change these values; no build step is needed.
window.ZERORAY_SITE = {
  // Show prices on the pricing section. false shows "Ask for a quote" instead.
  showPrices: true,

  // Address for enquiries. Leave empty until the mailbox works: the site then offers only the form.
  contactEmail: "hello@zeroray.io",

  // URL of the contact service (website/backend), printed by setup-gcp.sh, ending in /enquiry.
  // Leave empty until it is deployed: the form then explains that it is not available yet.
  contactEndpoint: "https://zeroray-contact-815972565479.europe-west3.run.app/enquiry",
};

// Applied before first paint so hidden prices never flash.
if (window.ZERORAY_SITE.showPrices === false) {
  document.documentElement.setAttribute("data-prices", "hide");
}

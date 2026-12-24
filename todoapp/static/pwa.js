"use strict";

// Progressive Web App support is optional. The app remains fully functional
// when service workers or secure contexts are unavailable.
(() => {
  if (!("serviceWorker" in navigator)) {
    return;
  }

  window.addEventListener("load", () => {
    navigator.serviceWorker
      .register("/sw.js", { scope: "/" })
      .catch(() => {
        // Registration can fail on plain HTTP LAN origins or in private modes.
        // Do not interrupt the normal app.
      });
  });
})();

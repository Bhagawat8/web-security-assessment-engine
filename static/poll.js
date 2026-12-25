/* Lightweight progressive enhancement for live scan status polling. */
(function () {
  const root = document.getElementById("scan-status-root");
  if (!root) return;

  const status = root.dataset.status;
  const pollUrl = root.dataset.pollUrl;
  if (status !== "running" || !pollUrl) return;

  const statusEl = document.getElementById("scan-status-label");
  const bannerEl = document.getElementById("scan-running-banner");
  let attempts = 0;
  const maxAttempts = 120;

  function showNotice(message) {
    if (bannerEl) {
      bannerEl.textContent = message;
      bannerEl.classList.remove("alert-info");
    }
  }

  async function checkStatus() {
    attempts += 1;
    try {
      const resp = await fetch(pollUrl, { headers: { Accept: "application/json" } });
      if (!resp.ok) {
        showNotice(
          "Unable to refresh scan status (HTTP " +
            resp.status +
            "). Reload this page to check the latest result."
        );
        return;
      }
      const data = await resp.json();
      if (statusEl && typeof data.status === "string") {
        statusEl.textContent = data.status;
      }
      if (data.status !== "running") {
        // Reload server-rendered view so Jinja2 autoescaping renders all findings safely.
        window.location.reload();
        return;
      }
    } catch (_err) {
      // Transient polling errors should not disrupt the page; retry until maxAttempts.
    }
    if (attempts < maxAttempts) {
      window.setTimeout(checkStatus, 500);
    } else {
      showNotice(
        "Live polling timed out after 60 seconds. The scan may still be finishing; reload this page to check status."
      );
    }
  }

  window.setTimeout(checkStatus, 400);
})();

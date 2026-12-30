// Shared by every page: the saved theme and HTML escaping.

// ── Theme Initialization (IIFE — runs immediately) ─────────────────────────
// Apply the saved theme before the page renders to avoid a visual flash.
// The theme is stored in localStorage under the key "amn-theme".
(function () {
  const t = localStorage.getItem("amn-theme");
  if (t) document.body.setAttribute("data-theme", t);
})();

// Use only in HTML text and quoted attributes. Keep data out of inline JavaScript.
function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

// Applied before first paint (external file: the UI's CSP forbids inline scripts).
(function () {
  try {
    var t = localStorage.getItem("privscan-theme");
    if (t === "dark" || (!t && window.matchMedia("(prefers-color-scheme: dark)").matches)) {
      document.documentElement.classList.add("dark");
    }
  } catch (e) { /* storage unavailable: default to light */ }
})();

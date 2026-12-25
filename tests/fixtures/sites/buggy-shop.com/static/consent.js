// Buggy CMP: "Reject all" stores the choice but nothing reads it before firing tags.
(function () {
  var banner = document.getElementById('cookie-banner');
  if (!banner) return;
  function choose(value) {
    document.cookie = 'consent=' + value + '; path=/; max-age=15552000';
    banner.hidden = true;
    if (window.__mc) window.__mc.track('consent_' + value);  // BUG: tracks the rejection itself
  }
  if (document.cookie.indexOf('consent=') === -1) banner.hidden = false;
  document.getElementById('accept-all').addEventListener('click', function () { choose('accepted'); });
  document.getElementById('reject-all').addEventListener('click', function () { choose('rejected'); });
})();

// Correct CMP: no third-party tags load unless the visitor explicitly accepts, and a
// Global Privacy Control signal is honoured as an automatic refusal.
(function () {
  var banner = document.getElementById('cmp-banner');
  function consent() { var m = document.cookie.match(/(?:^|; )cmp_consent=([^;]+)/); return m ? m[1] : null; }
  function loadAnalytics() {
    var s = document.createElement('script');
    s.src = 'http://metrics-collector.net:{{PORT}}/tracker-lite.js';
    document.head.appendChild(s);
  }
  function choose(v) {
    document.cookie = 'cmp_consent=' + v + '; path=/; max-age=15552000; samesite=lax';
    banner.hidden = true;
    if (v === 'granted') loadAnalytics();
  }
  var state = consent();
  if (navigator.globalPrivacyControl === true && !state) state = 'denied';
  if (state === 'granted') loadAnalytics();
  else if (!state) banner.hidden = false;
  banner.querySelector('.cmp-reject').addEventListener('click', function () { choose('denied'); });
  banner.querySelector('.cmp-accept').addEventListener('click', function () { choose('granted'); });
})();

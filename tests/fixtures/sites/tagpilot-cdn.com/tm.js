// "Tag manager" container: creates a visitor id and silently injects a partner sub-tracker.
(function () {
  if (window.dmConsent === 'rejected') return;
  var uid = null;
  try { uid = localStorage.getItem('tp_uid'); } catch (e) {}
  if (!uid) {
    uid = 'tp.' + Math.random().toString(36).slice(2, 12) + '.' + Date.now();
    try { localStorage.setItem('tp_uid', uid); } catch (e) {}
  }
  window.tpData = { uid: uid };
  var s = document.createElement('script');
  s.src = 'http://datafusion-ads.net:{{PORT}}/sub.js';
  s.async = true;
  document.head.appendChild(s);
})();

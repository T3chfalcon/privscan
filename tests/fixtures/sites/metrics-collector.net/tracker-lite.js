// Consent-gated analytics (loaded only after "Accept All"): 12-month first-party id.
(function () {
  var id = null;
  try { id = localStorage.getItem('_mcl_uid'); } catch (e) {}
  if (!id) {
    id = 'xxxxxxxxxxxx4xxxyxxxxxxxxxxxxxxx'.replace(/[xy]/g, function (c) {
      var r = Math.random() * 16 | 0; return (c === 'x' ? r : (r & 0x3 | 0x8)).toString(16);
    });
    try { localStorage.setItem('_mcl_uid', id); } catch (e) {}
  }
  document.cookie = '_mcl_uid=' + id + '; path=/; max-age=31536000; samesite=lax';
  navigator.sendBeacon('http://metrics-collector.net:{{PORT}}/collect', 'uid=' + id + '&ev=pageview&consent=granted');
})();

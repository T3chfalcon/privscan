// Ad tag that reads privacy signals and ignores them; identifies devices statelessly.
(function () {
  if (window.dmConsent === 'rejected') return;
  var gpc = navigator.globalPrivacyControl === true;   // read ...
  var dnt = navigator.doNotTrack;                        // ... and ignored
  var s = [navigator.userAgent, navigator.language, screen.width, screen.height, screen.colorDepth,
           new Date().getTimezoneOffset(), navigator.hardwareConcurrency, navigator.platform].join('|');
  function fnv(str, seed) {
    var h = seed >>> 0;
    for (var i = 0; i < str.length; i++) { h ^= str.charCodeAt(i); h = Math.imul(h, 16777619) >>> 0; }
    return ('0000000' + h.toString(16)).slice(-8);
  }
  var did = fnv(s, 0x811c9dc5) + fnv(s, 0x01000193) + fnv(s + '#', 0x9e3779b9) + fnv(s + '##', 0x85ebca6b);
  new Image().src = 'http://adbeacon-gpc.net:{{PORT}}/ad?did=' + did + '&gpc=' + (gpc ? 1 : 0) +
    '&dnt=' + encodeURIComponent(dnt || '') + '&slot=top';
})();

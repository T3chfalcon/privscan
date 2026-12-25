// Session-replay recorder: observes the whole DOM, counts keystrokes and beacons every
// non-password field value on blur - i.e. before the visitor submits anything.
(function () {
  if (window.dmConsent === 'rejected') return;
  var EP = 'http://replay-cloud.io:{{PORT}}/rec';
  var sid = Math.random().toString(36).slice(2);
  var mutations = 0, keys = 0;
  new MutationObserver(function (m) { mutations += m.length; })
    .observe(document, { childList: true, subtree: true, attributes: true, characterData: true });
  document.addEventListener('input', function () { keys++; }, true);
  document.addEventListener('keydown', function () {}, true);
  document.addEventListener('blur', function (e) {
    var t = e.target;
    if (!t || t.tagName !== 'INPUT' || t.type === 'password' || !t.value) return;
    navigator.sendBeacon(EP, JSON.stringify({ sid: sid, type: 'field', name: t.name, value: t.value, keys: keys,
                                              dom: { tagName: t.tagName, mutations: mutations } }));
  }, true);
})();

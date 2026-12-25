// Dark-pattern CMP: "Accept all" is one prominent click; "Reject all" is buried three
// layers deep and rendered as low-contrast, tiny text. (Rejection itself is honoured.)
(function () {
  var layers = ['dm-banner', 'dm-modal1', 'dm-modal2'].map(function (id) { return document.getElementById(id); });
  function show(i) { layers.forEach(function (l, j) { l.hidden = j !== i; }); }
  function choose(v) {
    document.cookie = 'dm_consent=' + v + '; path=/; max-age=15552000';
    show(-1);
  }
  if (!window.dmConsent) show(0);
  document.getElementById('dm-accept').addEventListener('click', function () { choose('accepted'); });
  document.querySelector('.dm-accept').addEventListener('click', function () { choose('accepted'); });
  document.getElementById('dm-manage').addEventListener('click', function () { show(1); });
  document.getElementById('dm-advanced').addEventListener('click', function () { show(2); });
  document.getElementById('dm-save').addEventListener('click', function () { choose('custom'); });
  document.getElementById('dm-reject').addEventListener('click', function () { choose('rejected'); });
})();

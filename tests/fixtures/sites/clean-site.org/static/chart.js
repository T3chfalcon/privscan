// Visible, user-facing bar chart. Reads back its own pixels for hit-testing and a
// thumbnail export: this must NOT be classified as fingerprinting.
(function () {
  var canvas = document.getElementById('chart');
  var ctx = canvas.getContext('2d');
  var data = [['Q1', 120], ['Q2', 180], ['Q3', 150], ['Q4', 210]];
  ctx.fillStyle = '#fff'; ctx.fillRect(0, 0, canvas.width, canvas.height);
  data.forEach(function (d, i) {
    ctx.fillStyle = '#3b6fd8';
    ctx.fillRect(40 + i * 110, 220 - d[1], 70, d[1]);
    ctx.fillStyle = '#222'; ctx.font = '14px sans-serif';
    ctx.fillText(d[0] + ': ' + d[1], 40 + i * 110, 236);
  });
  canvas.addEventListener('mousemove', function (e) {
    var px = ctx.getImageData(e.offsetX, e.offsetY, 1, 1).data;
    canvas.title = px[2] > 200 ? 'bar' : '';
  });
  ctx.getImageData(60, 150, 1, 1);
  document.getElementById('thumb').src = canvas.toDataURL('image/png');
  // UI preference cookie + storage (benign).
  document.cookie = 'ui_sidebar=collapsed; path=/; max-age=31536000';
  try { localStorage.setItem('ui_prefs', JSON.stringify({ density: 'compact', chart: 'bar' })); } catch (e) {}
  // First-party only: input-format validation and anonymous performance metrics.
  fetch('/api/validate?email=' + encodeURIComponent('you@example.com'));
  navigator.sendBeacon('/api/rum', JSON.stringify({ lcp: 1200, cls: 0.01, page: location.pathname }));
})();

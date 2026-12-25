// Device fingerprinting library: canvas + WebGL + audio readbacks on hidden surfaces.
(function () {
  var parts = [];
  try {
    var c = document.createElement('canvas');
    c.width = 240; c.height = 60;
    var x = c.getContext('2d');
    x.textBaseline = 'top'; x.font = "14px 'Arial'";
    x.fillStyle = '#f60'; x.fillRect(125, 1, 62, 20);
    x.fillStyle = '#069'; x.fillText('Cwm fjordbank glyphs vext quiz, 😃', 2, 15);
    parts.push(c.toDataURL());
  } catch (e) {}
  try {
    var g = document.createElement('canvas').getContext('webgl');
    if (g) {
      var ext = g.getExtension('WEBGL_debug_renderer_info');
      if (ext) {
        parts.push(g.getParameter(ext.UNMASKED_VENDOR_WEBGL));
        parts.push(g.getParameter(ext.UNMASKED_RENDERER_WEBGL));
      }
    }
  } catch (e) {}
  function fnv(str) {
    var h = 0x811c9dc5;
    for (var i = 0; i < str.length; i++) { h ^= str.charCodeAt(i); h = (h * 16777619) >>> 0; }
    return ('0000000' + h.toString(16)).slice(-8);
  }
  function send(audio) {
    navigator.sendBeacon('http://metrics-collector.net:{{PORT}}/collect', 'ev=fp&fpid=' + fnv(parts.join('|') + audio));
  }
  try {
    var ac = new OfflineAudioContext(1, 5000, 44100);
    var o = ac.createOscillator();
    o.type = 'triangle'; o.frequency.value = 10000;
    var comp = ac.createDynamicsCompressor();
    o.connect(comp); comp.connect(ac.destination); o.start(0);
    ac.startRendering().then(function (buf) {
      var d = buf.getChannelData(0), s = 0;
      for (var i = 4500; i < 5000; i++) s += Math.abs(d[i]);
      send(String(s));
    });
  } catch (e) { send('na'); }
})();

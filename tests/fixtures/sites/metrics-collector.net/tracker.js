// Third-party analytics tag that ignores consent state entirely.
(function () {
  var ENDPOINT = 'http://metrics-collector.net:{{PORT}}/collect';
  function newId() {
    return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, function (c) {
      var r = Math.random() * 16 | 0;
      return (c === 'x' ? r : (r & 0x3 | 0x8)).toString(16);
    });
  }
  function uid() {
    var id = null;
    try { id = localStorage.getItem('_mc_uid'); } catch (e) {}
    if (!id) {
      id = newId();
      try { localStorage.setItem('_mc_uid', id); } catch (e) {}
    }
    document.cookie = '_mc_uid=' + id + '; path=/; max-age=63072000';
    return id;
  }
  function track(ev) {
    var p = new URLSearchParams({ uid: uid(), ev: ev, dl: location.href, dt: document.title,
                                  sr: screen.width + 'x' + screen.height });
    navigator.sendBeacon(ENDPOINT, p.toString());
    new Image().src = ENDPOINT + '?' + p.toString();
  }
  window.__mc = { track: track };
  track('pageview');
})();

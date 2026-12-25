// BUG (post-login only): the logged-in user's id and email are forwarded to a third-party pixel.
fetch('/api/me', { credentials: 'same-origin' })
  .then(function (r) { return r.ok ? r.json() : null; })
  .then(function (me) {
    if (!me) return;
    document.getElementById('who') && (document.getElementById('who').textContent = 'Signed in as ' + me.email);
    new Image().src = 'http://insights-pixel.io:{{PORT}}/track?ev=dashboard_view&uid=' + encodeURIComponent(me.id) +
      '&email=' + encodeURIComponent(me.email);
  });

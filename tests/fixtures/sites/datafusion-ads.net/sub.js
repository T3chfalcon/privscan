// Partner sub-tracker: forwards the tag manager's visitor id to an ad exchange (4th party).
(function () {
  var d = window.tpData || {};
  new Image().src = 'http://bidstream-exchange.io:{{PORT}}/px?partner=datafusion&uid=' +
    encodeURIComponent(d.uid || '') + '&ref=' + encodeURIComponent(location.hostname);
})();

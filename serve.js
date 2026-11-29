/* Tiny zero-dependency static server, so the app can run over http://
 * instead of file:// (localStorage is better behaved that way).
 *
 *   node serve.js          -> http://localhost:8099
 *   node serve.js 3000     -> http://localhost:3000
 */
'use strict';
var http = require('http');
var fs = require('fs');
var path = require('path');

var ROOT = __dirname;
var PORT = parseInt(process.argv[2], 10) || 8099;

var TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
  '.md': 'text/plain; charset=utf-8'
};

http.createServer(function (req, res) {
  var url = decodeURIComponent(req.url.split('?')[0]);
  if (url === '/') url = '/index.html';

  var file = path.normalize(path.join(ROOT, url));
  if (file.indexOf(ROOT) !== 0) {           /* no escaping the project dir */
    res.writeHead(403); res.end('forbidden'); return;
  }
  fs.readFile(file, function (err, buf) {
    if (err) { res.writeHead(404, { 'Content-Type': 'text/plain' }); res.end('not found: ' + url); return; }
    res.writeHead(200, {
      'Content-Type': TYPES[path.extname(file).toLowerCase()] || 'application/octet-stream',
      'Cache-Control': 'no-cache'
    });
    res.end(buf);
  });
}).listen(PORT, function () {
  console.log('nmap-master running at http://localhost:' + PORT);
});

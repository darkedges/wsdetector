/*
 * Demo server, loopback only. Open pages on http://localhost:28000; scripts
 * fetched from 127.0.0.1 then count as third party.
 */
'use strict';
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');

const PAGES = path.join(__dirname, 'pages');
const TYPES = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css' };

function handle(request, response) {
  const name = path.basename(new URL(request.url, 'http://localhost').pathname) || 'index.html';
  fs.readFile(path.join(PAGES, name), (error, body) => {
    if (error) {
      response.writeHead(404).end('Not found');
      return;
    }
    response.writeHead(200, { 'content-type': TYPES[path.extname(name)] || 'text/plain' }).end(body);
  });
}

function start(port = 28000) {
  return Promise.all(['127.0.0.1', '::1'].map((host) => new Promise((resolve, reject) => {
    const server = http.createServer(handle);
    server.once('error', (error) =>
      (host === '::1' && error.code !== 'EADDRINUSE' ? resolve(null) : reject(error)));
    server.listen(port, host, () => resolve(server));
  }))).then((servers) => servers.filter(Boolean));
}

module.exports = { start };

if (require.main === module) {
  start().then((servers) => console.log(`Demo pages: http://localhost:${servers[0].address().port}/`));
}

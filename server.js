// VLESS over WebSocket — hardened relay for free-tier PaaS (Layero / blitz.cloud).
//
// Public endpoints (all cheap, no auth):
//   GET /                 -> "layero-proxy ok"      (wake / launch probe)
//   GET /healthz          -> JSON runtime stats     (debug, no secrets)
//   GET /generate_204     -> 204
//   GET /sub              -> Clash/Mihomo YAML subscription (proxy-groups + rules)
//   GET /sub.txt          -> base64 list of vless:// URIs (universal import)
//   GET /sub64            -> same, raw base64 (v2rayN / Shadowrocket style)
//
// VLESS-WS on VLESS_PATH (default /vless). The UUID in the VLESS header is the
// only auth. Listens on 0.0.0.0:$PORT.
//
// Hardening vs. the original template:
//   * UUID must come from env or the process exits (no silent public proxy).
//   * maxPayload / max frame size capped, client tracking on.
//   * real backpressure both directions (send callback + socket pause) so a fast
//     download cannot OOM a 256 MB container.
//   * VLESS header assembled from multiple WS frames when split.
//   * protocol version byte checked, addon length honored.
//   * TCP connect timeout, keepalive ping, half-open cleanup.
//   * subscription includes proxy-groups + rules (bare `proxies:` imports as
//     "no group / all direct" in FlClash and mihomo).
//   * optional shared-secret path prefix (VLESS_PATH) so scanners miss it.
'use strict';

const http = require('http');
const net = require('net');
const crypto = require('crypto');
const { WebSocketServer } = require('ws');

const PORT = parseInt(process.env.PORT || '3000', 10);
const HOST = '0.0.0.0';
const WS_PATH = process.env.VLESS_PATH || '/vless';
const NODE_NAME = process.env.NODE_NAME || '俄罗斯-莫斯科';
const UUID = (process.env.VLESS_UUID || '').trim();

if (!/^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/.test(UUID)) {
  console.error(
    'FATAL: VLESS_UUID missing or malformed.\n' +
    'Generate one: node -e "console.log(crypto.randomUUID())"\n' +
    'Then set it as an env var in the platform panel (never hardcode a shared UUID).'
  );
  process.exit(1);
}
const UUID_BYTES = Buffer.from(UUID.replace(/-/g, ''), 'hex');

// PEERS: 把别的节点并进同一个订阅，格式 "名字|host|uuid|path"，多个用 ; 分隔。
// 例: PEERS="DE-Frankfurt|ygnode.prod.page|bd5bad23-...|/vless"
const UUID_RE_G = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
const PEERS = (process.env.PEERS || '')
  .split(';')
  .map((s) => s.trim())
  .filter(Boolean)
  .map((line) => {
    const [name, host, uuid, path] = line.split('|').map((x) => (x || '').trim());
    if (!name || !host || !UUID_RE_G.test(uuid || '')) return null;
    return { name, host, uuid, path: path && path.startsWith('/') ? path : '/vless' };
  })
  .filter(Boolean);

const MAX_FRAME = 1 << 20;          // 1 MiB per WS frame
const CONNECT_TIMEOUT_MS = 10000;
const KEEPALIVE_MS = 25000;

const started = Date.now();
const stats = { conns: 0, active: 0, rejected: 0, bytesUp: 0, bytesDown: 0 };

function yamlHost(req) {
  const h = String(req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim();
  return h.split(':')[0] || 'localhost';
}

function vlessUri(n) {
  const q = new URLSearchParams({
    encryption: 'none',
    security: 'tls',
    sni: n.host,
    type: 'ws',
    host: n.host,
    path: n.path,
  });
  return `vless://${n.uuid}@${n.host}:443?${q.toString()}#${encodeURIComponent(n.name)}`;
}

function nodeList(host) {
  const self = { name: NODE_NAME, host, uuid: UUID, path: WS_PATH };
  return [self, ...PEERS.filter((p) => p.host !== host)];
}

function clashYaml(host) {
  const nodes = nodeList(host);
  const proxies = nodes
    .map(
      (n) => `  - name: ${n.name}
    type: vless
    server: ${n.host}
    port: 443
    uuid: ${n.uuid}
    udp: false
    tls: true
    servername: ${n.host}
    network: ws
    ws-opts:
      path: ${n.path}
      headers:
        Host: ${n.host}
    client-fingerprint: chrome`
    )
    .join('\n');
  const names = nodes.map((n) => `      - ${n.name}`).join('\n');
  const inline = nodes.map((n) => n.name).join(', ');
  return `mixed-port: 7890
allow-lan: false
mode: rule
log-level: info
unified-delay: true
tcp-concurrent: true
proxies:
${proxies}
proxy-groups:
  - name: AUTO
    type: url-test
    url: https://www.gstatic.com/generate_204
    interval: 300
    tolerance: 50
    proxies: [${inline}]
  - name: PROXY
    type: select
    proxies: [AUTO, ${inline}, DIRECT]
rules:
  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve
  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve
  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
  - DOMAIN-SUFFIX,lan,DIRECT
  - GEOIP,CN,DIRECT
  - MATCH,PROXY
`;
}

const server = http.createServer((req, res) => {
  const url = (req.url || '').split('?')[0];
  const host = yamlHost(req);

  if (url === '/' || url === '/health') {
    res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
    res.end('layero-proxy ok\n');
    return;
  }
  if (url === '/healthz') {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({
      ok: true,
      uptime_s: Math.round((Date.now() - started) / 1000),
      active: stats.active,
      conns: stats.conns,
      rejected: stats.rejected,
      bytes_up: stats.bytesUp,
      bytes_down: stats.bytesDown,
      mem_mb: Math.round(process.memoryUsage().rss / 1048576),
    }));
    return;
  }
  if (url === '/generate_204') {
    res.writeHead(204);
    res.end();
    return;
  }
  if (url === '/sub' || url === '/flclash.yaml') {
    res.writeHead(200, { 'content-type': 'text/yaml; charset=utf-8', 'cache-control': 'no-store' });
    res.end(clashYaml(host));
    return;
  }
  if (url === '/sub.txt' || url === '/sub64') {
    const body = Buffer.from(nodeList(host).map(vlessUri).join('\n') + '\n', 'utf8').toString('base64');
    res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' });
    res.end(body);
    return;
  }
  res.writeHead(404, { 'content-type': 'text/plain' });
  res.end('not found\n');
});

const wss = new WebSocketServer({
  server,
  path: WS_PATH,
  maxPayload: MAX_FRAME,
  perMessageDeflate: false,
  clientTracking: true,
});

wss.on('connection', (ws, req) => {
  stats.conns++;
  stats.active++;
  let closed = false;
  let target = null;
  let buffered = Buffer.alloc(0);
  let handshook = false;
  const peer = (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '?').toString().split(',')[0];

  const kill = () => {
    if (closed) return;
    closed = true;
    stats.active--;
    clearInterval(beat);
    try { ws.terminate(); } catch (e) {}
    if (target) { try { target.destroy(); } catch (e) {} }
  };

  const beat = setInterval(() => {
    if (closed) return;
    try { ws.ping(); } catch (e) { return kill(); }
  }, KEEPALIVE_MS);

  try { ws._socket && ws._socket.setNoDelay(true); } catch (e) {}
  ws.on('pong', () => {});
  ws.on('close', kill);
  ws.on('error', kill);

  const toTarget = (chunk) => {
    if (closed || !target || target.destroyed) return;
    stats.bytesUp += chunk.length;
    if (!target.write(chunk)) {
      try { ws._socket.pause(); } catch (e) {}
      target.once('drain', () => { if (!closed) { try { ws._socket.resume(); } catch (e) {} } });
    }
  };

  // 流控用 ws.bufferedAmount，不依赖 send 回调 ——
  // 某些边缘网关不回调/不刷新缓冲，靠回调驱动会直接卡死在几十 KB。
  const HIGH_WATER = 1024 * 1024;
  const LOW_WATER = 256 * 1024;
  const drainCheck = () => {
    setTimeout(() => {
      if (closed || !target || target.destroyed) return;
      if (ws.bufferedAmount > LOW_WATER) drainCheck();
      else { try { target.resume(); } catch (e) {} }
    }, 20);
  };
  const fromTarget = (chunk) => {
    if (closed || ws.readyState !== ws.OPEN) return;
    stats.bytesDown += chunk.length;
    ws.send(chunk);
    if (ws.bufferedAmount > HIGH_WATER) {
      try { target.pause(); } catch (e) {}
      drainCheck();
    }
  };

  // Try to consume the VLESS request header from `buffered`.
  // Returns the number of bytes consumed, or 0 when more data is needed.
  const parseHeader = () => {
    const b = buffered;
    if (b.length < 18) return 0;
    if (b[0] !== 0x00) throw new Error('bad version');
    const uuid = b.subarray(1, 17);
    if (!uuid.equals(UUID_BYTES)) throw new Error('bad uuid');
    const addonLen = b[17];
    let off = 18 + addonLen;
    if (b.length < off + 4) return 0;
    const cmd = b[off];
    const port = b.readUInt16BE(off + 1);
    const atyp = b[off + 3];
    off += 4;
    let addr;
    if (atyp === 0x01) {
      if (b.length < off + 4) return 0;
      addr = Array.from(b.subarray(off, off + 4)).join('.');
      off += 4;
    } else if (atyp === 0x02) {
      if (b.length < off + 1) return 0;
      const len = b[off];
      if (b.length < off + 1 + len) return 0;
      addr = b.subarray(off + 1, off + 1 + len).toString();
      off += 1 + len;
    } else if (atyp === 0x03) {
      if (b.length < off + 16) return 0;
      const parts = [];
      for (let i = 0; i < 16; i += 2) parts.push(b.readUInt16BE(off + i).toString(16));
      addr = parts.join(':');
      off += 16;
    } else {
      throw new Error('bad atyp');
    }
    if (cmd !== 0x01) throw new Error('only TCP supported');
    if (!port) throw new Error('bad port');

    target = net.connect({ host: addr, port });
    target.setNoDelay(true);
    target.setTimeout(CONNECT_TIMEOUT_MS, () => kill());
    target.once('connect', () => {
      target.setTimeout(0);
      if (closed) return;
      try { ws.send(Buffer.from([0x00, 0x00])); } catch (e) { return kill(); } // version 0, addon len 0
      const rest = buffered.subarray(off);
      if (rest.length) toTarget(rest);
      buffered = Buffer.alloc(0);
    });
    target.on('data', fromTarget);
    target.on('error', kill);
    target.on('close', kill);
    return off;
  };

  ws.on('message', (data, isBinary) => {
    if (closed) return;
    if (!isBinary && typeof data !== 'string') { /* nothing */ }
    const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
    if (handshook) return toTarget(buf);

    buffered = Buffer.concat([buffered, buf]);
    try {
      const consumed = parseHeader();
      if (!consumed) {
        if (buffered.length > 4096) throw new Error('header overflow');
        return;
      }
      handshook = true;
    } catch (e) {
      stats.rejected++;
      kill();
    }
  });
});

server.on('clientError', (err, socket) => { try { socket.destroy(); } catch (e) {} });
server.listen(PORT, HOST, () => {
  console.log(`vless-ws up on ${HOST}:${PORT} path ${WS_PATH} node "${NODE_NAME}" uuid ${UUID.slice(0, 8)}…`);
});

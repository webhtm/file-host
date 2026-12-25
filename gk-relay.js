#!/usr/bin/env node
/*  Googoke relay — a tiny local helper that makes "bypass CORS" real.

    A browser tab (webhtm Host) can only read what the browser allows, so a site that refuses
    cross-site reading still fails there. This script runs outside the browser: it fetches the page
    itself and hands it back with the headers a browser needs. Nothing to install (Node 18+).

        node gk-relay.js            # listens on http://127.0.0.1:8787
        node gk-relay.js 9000       # another port

    Then, in webhtm Host → your drive → Settings → Page loading, set
        Your relay:   http://127.0.0.1:8787/?url={url}
    Googoke's own Settings → Feeds → relay can use the same address.

    It only listens on this computer, and it refuses addresses on private networks, so it cannot be
    used to reach other machines. Set GK_RELAY_HOST=0.0.0.0 only if you know why.

    It also speaks WISP (a way to carry TCP connections over one WebSocket) at ws://127.0.0.1:8787/wisp/
    — that is what gives the Linux terminal in JS Insider (and in a webhtm Host) internet access for
    npm install, pip install, curl. Same rules: private networks are refused (the name is resolved
    once, here, and that address is the one connected to), mail ports are blocked, and the number of
    connections is capped. GK_WISP=0 turns it off; GK_WISP_PORTS=80,443 limits the ports;
    GK_WISP_ORIGINS=https://example.com limits which pages may use it.                      */
'use strict';
const http = require('http'), dns = require('dns').promises, net = require('net');
const PORT = Number(process.argv[2]) || 8787, HOST = process.env.GK_RELAY_HOST || '127.0.0.1';
const MAX = 32 * 1048576, TIMEOUT = 20000;

function privateIp(ip){
  if(net.isIPv4(ip)){
    const [a, b] = ip.split('.').map(Number);
    return a === 10 || a === 127 || a === 0 || a >= 224 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127);
  }
  ip = ip.toLowerCase();
  return ip === '::1' || ip === '::' || /^f[cd]/.test(ip) || /^fe[89ab]/.test(ip) || /^::ffff:/.test(ip);
}
async function checkTarget(u){
  if(u.protocol !== 'http:' && u.protocol !== 'https:') throw new Error('Only http and https addresses');
  const host = u.hostname.replace(/^\[|\]$/g, '');
  const ips = net.isIP(host) ? [host] : (await dns.lookup(host, { all:true })).map(x => x.address);
  if(!ips.length || ips.some(privateIp)) throw new Error('Private-network addresses are not loaded');
}
function cors(res, req){
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', req.headers['access-control-request-headers'] || '*');
  res.setHeader('Access-Control-Allow-Private-Network', 'true');   // a page on the internet calling this computer
  res.setHeader('Access-Control-Expose-Headers', 'Content-Type, X-Final-Url');
}
const server = http.createServer(async (req, res) => {
  cors(res, req);
  if(req.method === 'OPTIONS'){ res.writeHead(204); return res.end(); }
  const send = (code, msg) => { res.writeHead(code, { 'Content-Type':'text/plain; charset=utf-8' }); res.end(msg); };
  if(req.method !== 'GET') return send(405, 'GET only');
  let target;
  try{
    const q = new URL(req.url, 'http://x').searchParams.get('url');
    if(!q) return send(200, 'Googoke relay is running. Use  /?url=https://example.com/');
    target = new URL(q);
    await checkTarget(target);
  }catch(e){ return send(400, e.message || 'Bad address'); }
  const ctl = new AbortController(), kill = setTimeout(() => ctl.abort(), TIMEOUT);
  try{
    // Follow redirects by hand so every hop is checked against the private-network rule.
    let u = target, r;
    for(let hop = 0; hop < 6; hop++){
      r = await fetch(u, { signal:ctl.signal, redirect:'manual', headers:{ 'User-Agent':'Mozilla/5.0 (compatible; GoogokeRelay/1.0)', 'Accept':'text/html,application/xhtml+xml,application/xml,application/json;q=0.9,*/*;q=0.8' } });
      if(r.status >= 300 && r.status < 400 && r.headers.get('location')){ u = new URL(r.headers.get('location'), u); await checkTarget(u); continue; }
      break;
    }
    if(r.status >= 300 && r.status < 400) return send(502, 'Too many redirects');
    const len = Number(r.headers.get('content-length')) || 0;
    if(len > MAX) return send(413, 'Too big');
    const chunks = []; let n = 0;
    for await (const c of r.body){ n += c.length; if(n > MAX){ ctl.abort(); return send(413, 'Too big'); } chunks.push(c); }
    res.writeHead(r.status, { 'Content-Type': r.headers.get('content-type') || 'text/html', 'X-Final-Url': u.href });
    res.end(Buffer.concat(chunks));
  }catch(e){ send(502, ctl.signal.aborted ? 'The site took too long' : 'Could not load it: ' + ((e && e.cause && e.cause.code) || (e && e.message) || 'failed')); }
  finally{ clearTimeout(kill); }
});

/* ── WISP v1 ─────────────────────────────────────────────────────────────────
   Packet = type (1 byte) · stream id (u32 LE) · payload.  1 CONNECT (stream type u8, port u16 LE,
   host), 2 DATA, 3 CONTINUE (u32 LE buffer left), 4 CLOSE (reason u8).  Over WebSocket binary frames.
   Hand-rolled so there is nothing to install. */
const crypto = require('crypto');
const WISP_ON = process.env.GK_WISP !== '0';
const WISP_PORTS = process.env.GK_WISP_PORTS ? new Set(process.env.GK_WISP_PORTS.split(',').map(Number)) : null;
const WISP_ORIGINS = process.env.GK_WISP_ORIGINS ? process.env.GK_WISP_ORIGINS.split(',').map(x => x.trim()) : null;
const BLOCKED_PORTS = new Set([25, 465, 587, 2525]);
const BUF = 128, MAX_STREAMS = 64, MAX_CONNS = 8, MAX_FRAME = 1 << 20, IDLE_MS = 300000;
let wispConns = 0;

function wsFrame(op, payload){
  const n = payload.length;
  const head = n < 126 ? Buffer.from([0x80 | op, n]) : n < 65536 ? Buffer.from([0x80 | op, 126, n >> 8, n & 255]) : (() => { const b = Buffer.alloc(10); b[0] = 0x80 | op; b[1] = 127; b.writeBigUInt64BE(BigInt(n), 2); return b; })();
  return Buffer.concat([head, payload]);
}
function pkt(type, id, payload){
  const h = Buffer.alloc(5); h[0] = type; h.writeUInt32LE(id >>> 0, 1);
  return payload ? Buffer.concat([h, payload]) : h;
}
function wispSession(sock){
  const streams = new Map();
  let buf = Buffer.alloc(0), frag = [], closed = false, idle;
  const write = b => { if(!closed && sock.writable) sock.write(b); };
  const sendPkt = (type, id, payload) => write(wsFrame(2, pkt(type, id, payload)));
  const cont = (id, n) => { const b = Buffer.alloc(4); b.writeUInt32LE(n); sendPkt(3, id, b); };
  const close = (id, reason) => { const b = Buffer.from([reason]); sendPkt(4, id, b); };
  const bump = () => { clearTimeout(idle); idle = setTimeout(() => end(), IDLE_MS); };
  const end = () => {
    if(closed) return; closed = true; clearTimeout(idle); wispConns--;
    for(const st of streams.values()) try{ st.sock.destroy(); }catch{}
    streams.clear(); try{ sock.destroy(); }catch{}
  };
  async function connect(id, type, port, host){
    if(type !== 1 || !port || streams.size >= MAX_STREAMS) return close(id, 0x41);
    if(BLOCKED_PORTS.has(port) || (WISP_PORTS && !WISP_PORTS.has(port))) return close(id, 0x47);
    let ip;
    try{
      const h = host.replace(/^\[|\]$/g, '');
      const addrs = net.isIP(h) ? [h] : (await dns.lookup(h, { all:true })).map(x => x.address);
      if(!addrs.length || addrs.some(privateIp)) return close(id, 0x47);
      ip = addrs[0];
    }catch{ return close(id, 0x42); }
    if(closed) return;
    const c = net.connect({ host:ip, port });
    const st = { sock:c, got:0 };
    streams.set(id, st);
    c.setTimeout(30000, () => { if(!c.connecting) return; c.destroy(); });
    c.on('connect', () => c.setTimeout(0));
    c.on('data', d => { for(let i = 0; i < d.length; i += 16384) sendPkt(2, id, d.subarray(i, i + 16384)); });
    c.on('end', () => { if(streams.delete(id)) close(id, 0x02); });
    c.on('error', e => { if(streams.delete(id)) close(id, e && e.code === 'ECONNREFUSED' ? 0x44 : e && e.code === 'ETIMEDOUT' ? 0x43 : 0x03); c.destroy(); });
    c.on('close', () => { if(streams.delete(id)) close(id, 0x03); });
    cont(id, BUF);
  }
  function onPacket(p){
    if(p.length < 5) return;
    const type = p[0], id = p.readUInt32LE(1), body = p.subarray(5);
    bump();
    if(type === 1){
      if(body.length < 4) return close(id, 0x41);
      connect(id, body[0], body.readUInt16LE(1), body.subarray(3).toString('utf8'));
    }else if(type === 2){
      const st = streams.get(id); if(!st) return;
      st.sock.write(body);
      if(++st.got % 16 === 0) cont(id, BUF);
    }else if(type === 4){
      const st = streams.get(id); if(st){ streams.delete(id); st.sock.destroy(); }
    }
  }
  sock.on('data', chunk => {
    buf = Buffer.concat([buf, chunk]);
    for(;;){
      if(buf.length < 2) return;
      const fin = !!(buf[0] & 0x80), op = buf[0] & 15, masked = !!(buf[1] & 0x80);
      let len = buf[1] & 127, off = 2;
      if(len === 126){ if(buf.length < 4) return; len = buf.readUInt16BE(2); off = 4; }
      else if(len === 127){ if(buf.length < 10) return; len = Number(buf.readBigUInt64BE(2)); off = 10; }
      if(!masked || len > MAX_FRAME) return end();
      if(buf.length < off + 4 + len) return;
      const mask = buf.subarray(off, off + 4), data = Buffer.from(buf.subarray(off + 4, off + 4 + len));
      for(let i = 0; i < data.length; i++) data[i] ^= mask[i & 3];
      buf = buf.subarray(off + 4 + len);
      if(op === 8){ write(wsFrame(8, Buffer.alloc(0))); return end(); }
      if(op === 9){ write(wsFrame(10, data)); continue; }
      if(op === 10) continue;
      if(op === 0 || op === 1 || op === 2){
        frag.push(data);
        if(fin){ const whole = frag.length === 1 ? frag[0] : Buffer.concat(frag); frag = []; onPacket(whole); }
        if(frag.reduce((n, x) => n + x.length, 0) > MAX_FRAME) return end();
      }
    }
  });
  sock.on('close', end); sock.on('error', end);
  bump();
  cont(0, BUF);        // the first CONTINUE (stream 0) is how a WISP server says hello
}
server.on('upgrade', (req, sock) => {
  const u = new URL(req.url, 'http://x');
  if(!WISP_ON || !/^\/wisp(\/|$)/.test(u.pathname) || String(req.headers.upgrade).toLowerCase() !== 'websocket'){ sock.end('HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n'); return; }
  const origin = req.headers.origin;
  if(WISP_ORIGINS && !(origin && WISP_ORIGINS.includes(origin))){ sock.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n'); return; }
  if(wispConns >= MAX_CONNS){ sock.end('HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n'); return; }
  const key = req.headers['sec-websocket-key'];
  if(!key){ sock.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n'); return; }
  const accept = crypto.createHash('sha1').update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
  sock.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ' + accept + '\r\n' + (/wisp-v1/.test(req.headers['sec-websocket-protocol'] || '') ? 'Sec-WebSocket-Protocol: wisp-v1\r\n' : '') + '\r\n');
  sock.setNoDelay(true);
  wispConns++;
  wispSession(sock);
});
server.listen(PORT, HOST, () => console.log('Googoke relay on http://' + HOST + ':' + PORT + '/?url={url}' + (WISP_ON ? '   ·   WISP at ws://' + HOST + ':' + PORT + '/wisp/' : '')));

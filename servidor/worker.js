// Agenda Pessoal — servidor de notificações push (Cloudflare Worker)
// Guarda a lista de lembretes de cada aparelho e, a cada minuto, envia os que venceram.
// Precisa de: KV namespace ligado como AGENDA + Cron Trigger "* * * * *".
// As chaves VAPID são criadas pelo próprio Worker na primeira vez e ficam no KV.

const ORIGINS = ['https://mgcoach.github.io'];
const SUBJECT = 'mailto:contato@matheusgarrido.com.br';
const MAX_DEVICES = 20, MAX_ITEMS = 400;

const enc = new TextEncoder();
const b64u = buf => { let s = ''; const b = new Uint8Array(buf); for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); };
const ub64 = s => { s = s.replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; return Uint8Array.from(atob(s), c => c.charCodeAt(0)); };
const concat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
const json = (d, s = 200) => new Response(JSON.stringify(d), { status: s, headers: { 'Content-Type': 'application/json' } });

function cors(req, res) {
  const o = req.headers.get('Origin') || '';
  const h = new Headers(res.headers);
  if (ORIGINS.includes(o) || o.startsWith('http://localhost')) { h.set('Access-Control-Allow-Origin', o); h.set('Vary', 'Origin'); }
  h.set('Access-Control-Allow-Methods', 'GET,POST,OPTIONS');
  h.set('Access-Control-Allow-Headers', 'Content-Type');
  return new Response(res.body, { status: res.status, headers: h });
}

async function getVapid(env) {
  let v = await env.AGENDA.get('vapid', 'json');
  if (!v) {
    const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    v = { jwk: await crypto.subtle.exportKey('jwk', kp.privateKey), pub: b64u(await crypto.subtle.exportKey('raw', kp.publicKey)) };
    await env.AGENDA.put('vapid', JSON.stringify(v));
  }
  return v;
}

async function vapidAuth(endpoint, v) {
  const head = b64u(enc.encode(JSON.stringify({ typ: 'JWT', alg: 'ES256' })));
  const body = b64u(enc.encode(JSON.stringify({ aud: new URL(endpoint).origin, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: SUBJECT })));
  const key = await crypto.subtle.importKey('jwk', v.jwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, enc.encode(head + '.' + body));
  return `vapid t=${head}.${body}.${b64u(sig)}, k=${v.pub}`;
}

async function hkdf(ikm, salt, info, bits) {
  const k = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, k, bits));
}

// RFC 8291 (aes128gcm)
async function encryptPayload(sub, text) {
  const uaPub = ub64(sub.keys.p256dh), auth = ub64(sub.keys.auth);
  const as = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const asPub = new Uint8Array(await crypto.subtle.exportKey('raw', as.publicKey));
  const uaKey = await crypto.subtle.importKey('raw', uaPub, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: uaKey }, as.privateKey, 256));
  const ikm = await hkdf(shared, auth, concat(enc.encode('WebPush: info\0'), uaPub, asPub), 256);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const cek = await hkdf(ikm, salt, enc.encode('Content-Encoding: aes128gcm\0'), 128);
  const nonce = await hkdf(ikm, salt, enc.encode('Content-Encoding: nonce\0'), 96);
  const key = await crypto.subtle.importKey('raw', cek, 'AES-GCM', false, ['encrypt']);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, key, concat(enc.encode(text), new Uint8Array([2]))));
  return concat(salt, new Uint8Array([0, 0, 16, 0]), new Uint8Array([65]), asPub, ct);
}

async function sendPush(sub, data, v) {
  return fetch(sub.endpoint, {
    method: 'POST',
    headers: { Authorization: await vapidAuth(sub.endpoint, v), 'Content-Encoding': 'aes128gcm', 'Content-Type': 'application/octet-stream', TTL: '3600', Urgency: 'high' },
    body: await encryptPayload(sub, JSON.stringify(data)),
  });
}

const validId = id => typeof id === 'string' && /^[a-z0-9]{6,40}$/i.test(id);

export default {
  async fetch(req, env) {
    if (req.method === 'OPTIONS') return cors(req, new Response(null, { status: 204 }));
    const url = new URL(req.url);
    try {
      if (url.pathname === '/vapid') return cors(req, json({ key: (await getVapid(env)).pub }));

      if (url.pathname === '/sync' && req.method === 'POST') {
        const { id, sub, items } = await req.json();
        if (!validId(id) || !sub || !sub.endpoint || !sub.keys || !Array.isArray(items)) return cors(req, json({ error: 'dados inválidos' }, 400));
        const now = Date.now();
        const clean = items.filter(i => i && typeof i.at === 'number' && i.at > now - 60000)
          .slice(0, MAX_ITEMS)
          .map(i => ({ at: i.at, title: String(i.title || '').slice(0, 120), body: String(i.body || '').slice(0, 300), tag: String(i.tag || '').slice(0, 60) }));
        const rec = JSON.stringify({ sub, items: clean });
        const old = await env.AGENDA.get('dev:' + id);
        if (old !== rec) await env.AGENDA.put('dev:' + id, rec);
        const ids = (await env.AGENDA.get('devices', 'json')) || [];
        if (!ids.includes(id)) { ids.push(id); await env.AGENDA.put('devices', JSON.stringify(ids.slice(-MAX_DEVICES))); }
        return cors(req, json({ ok: true, items: clean.length }));
      }

      if (url.pathname === '/test' && req.method === 'POST') {
        const { id } = await req.json();
        if (!validId(id)) return cors(req, json({ error: 'id inválido' }, 400));
        const d = await env.AGENDA.get('dev:' + id, 'json');
        if (!d || !d.sub) return cors(req, json({ error: 'aparelho não registrado' }, 404));
        const r = await sendPush(d.sub, { title: '🔔 Notificações ativadas', body: 'Pronto! Seus lembretes vão chegar aqui, mesmo com o app fechado.', tag: 'teste' }, await getVapid(env));
        return cors(req, json({ ok: r.ok, status: r.status }));
      }

      return cors(req, new Response('Agenda Pessoal · push ok', { status: 200 }));
    } catch (e) {
      return cors(req, json({ error: String(e && e.message || e) }, 500));
    }
  },

  async scheduled(event, env) {
    const ids = (await env.AGENDA.get('devices', 'json')) || [];
    if (!ids.length) return;
    const now = Date.now();
    let v = null;
    for (const id of ids) {
      const d = await env.AGENDA.get('dev:' + id, 'json');
      if (!d || !d.sub || !d.items || !d.items.length) continue;
      const due = d.items.filter(i => i.at <= now + 30000);
      if (!due.length) continue;
      v = v || await getVapid(env);
      let gone = false;
      for (const i of due.filter(i => i.at > now - 15 * 60000)) {
        const r = await sendPush(d.sub, i, v);
        if (r.status === 404 || r.status === 410) { gone = true; break; }
      }
      d.items = d.items.filter(i => i.at > now + 30000);
      if (gone) d.sub = null;
      await env.AGENDA.put('dev:' + id, JSON.stringify(d));
    }
  },
};

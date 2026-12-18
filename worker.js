
import { handleDartsApi, runDartsScheduled } from './darts-api.js';

const enc = new TextEncoder();

function base64url(bytes) {
  let s = '';
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

async function sign(value, secret) {
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return base64url(await crypto.subtle.sign('HMAC', key, enc.encode(value)));
}

async function sha256Hex(value) {
  const digest = await crypto.subtle.digest('SHA-256', enc.encode(String(value)));
  return Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join('');
}

function normalizeTzPhone(value) {
  let digits = String(value || '').replace(/[^0-9]/g, '');
  if (digits.startsWith('0')) digits = '255' + digits.slice(1);
  if (digits.startsWith('255')) return digits;
  return '';
}


async function verifyFilmDeviceSignature(env,orderCode,request){
 const id=String(request.headers.get('X-NYG-Challenge')||''),sig=String(request.headers.get('X-NYG-Signature')||'');
 if(!/^[a-f0-9-]{36}$/i.test(id)||!/^[A-Za-z0-9_-]{80,100}$/.test(sig))return{ok:false,status:401,error:'Thibitisha kifaa hiki kwanza.'};
 const c=await env.DB.prepare('SELECT nonce,expires_at,used_at FROM nyg_film_device_challenges WHERE challenge_id=? AND order_code=?').bind(id,orderCode).first();
 if(!c||c.used_at||Number(c.expires_at)<=Date.now())return{ok:false,status:401,error:'Uthibitisho wa kifaa umeisha. Jaribu tena.'};
 const d=await env.DB.prepare("SELECT public_key FROM nyg_film_device_access WHERE order_code=? AND status='active'").bind(orderCode).first();
 if(!d?.public_key)return{ok:false,status:401,error:'Kifaa hakijasajiliwa.'};
 try{const key=await crypto.subtle.importKey('jwk',JSON.parse(d.public_key),{name:'ECDSA',namedCurve:'P-256'},false,['verify']);
 const ok=await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},key,base64UrlToBytes(sig),enc.encode(orderCode+':'+c.nonce));
 if(!ok)return{ok:false,status:403,error:'Kifaa hiki hakina ruhusa ya oda hii.'};
 const used=await env.DB.prepare('UPDATE nyg_film_device_challenges SET used_at=? WHERE challenge_id=? AND order_code=? AND used_at IS NULL AND expires_at>?').bind(Date.now(),id,orderCode,Date.now()).run();
 if(Number(used.meta?.changes||0)!==1)return{ok:false,status:409,error:'Uthibitisho tayari umetumika.'};
 await env.DB.prepare("UPDATE nyg_film_device_access SET last_verified_at=datetime('now') WHERE order_code=?").bind(orderCode).run();return{ok:true};
 }catch(e){console.error('Film device verify',e?.name);return{ok:false,status:403,error:'Imeshindikana kuthibitisha kifaa.'};}}
async function ensureFilmDeviceSchema(env) {
  if (!env?.DB) throw new Error('Database haijaunganishwa.');

  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS nyg_film_orders (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      order_code TEXT NOT NULL UNIQUE,
      film_id INTEGER NOT NULL,
      film_title TEXT NOT NULL,
      customer_name TEXT NOT NULL,
      customer_phone TEXT NOT NULL,
      amount_tsh INTEGER NOT NULL,
      payment_status TEXT NOT NULL DEFAULT 'pending',
      premium_link TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      paid_at TEXT
    )
  `).run();

  const orderColumns = await env.DB.prepare('PRAGMA table_info(nyg_film_orders)').all();
  const existingOrderColumns = new Set((orderColumns.results || []).map(column => column.name));
  if (!existingOrderColumns.has('access_expires_at')) {
    await env.DB.prepare('ALTER TABLE nyg_film_orders ADD COLUMN access_expires_at TEXT').run();
  }

  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS nyg_film_device_access (
      order_code TEXT PRIMARY KEY,
      phone TEXT NOT NULL,
      device_hash TEXT NOT NULL,
      verified_at TEXT NOT NULL DEFAULT (datetime('now'))
    )
  `).run();

  const deviceColumns = await env.DB.prepare('PRAGMA table_info(nyg_film_device_access)').all();
  const existingDeviceColumns = new Set((deviceColumns.results || []).map(column => column.name));
  const requiredDeviceColumns = [
    ['public_key', 'TEXT'],
    ['registered_at', 'TEXT'],
    ['last_verified_at', 'TEXT'],
    ['status', "TEXT NOT NULL DEFAULT 'active'"]
  ];
  for (const [column, definition] of requiredDeviceColumns) {
    if (!existingDeviceColumns.has(column)) {
      await env.DB.prepare('ALTER TABLE nyg_film_device_access ADD COLUMN ' + column + ' ' + definition).run();
    }
  }

  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS nyg_film_device_challenges (
      challenge_id TEXT PRIMARY KEY,
      order_code TEXT NOT NULL,
      nonce TEXT NOT NULL,
      expires_at INTEGER NOT NULL,
      used_at INTEGER
    )
  `).run();
}

async function deriveFilmOtpEncryptionKey(env) {
  if (!env.ADMIN_SESSION_SECRET) throw new Error('ADMIN_SESSION_SECRET haijawekwa.');
  const material = await crypto.subtle.digest(
    'SHA-256',
    enc.encode(env.ADMIN_SESSION_SECRET + '|NYG-FILM-OTP-ENCRYPTION-V1')
  );
  return crypto.subtle.importKey('raw', material, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}

function bytesToBase64Url(bytes) {
  let binary = '';
  for (const byte of new Uint8Array(bytes)) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function base64UrlToBytes(value) {
  const base64 = String(value || '').replace(/-/g, '+').replace(/_/g, '/');
  const padded = base64 + '='.repeat((4 - base64.length % 4) % 4);
  const binary = atob(padded);
  return Uint8Array.from(binary, char => char.charCodeAt(0));
}

async function encryptFilmOtp(env, otp) {
  const key = await deriveFilmOtpEncryptionKey(env);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encrypted = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(otp));
  return { iv: bytesToBase64Url(iv), ciphertext: bytesToBase64Url(encrypted) };
}

async function decryptFilmOtp(env, iv, ciphertext) {
  const key = await deriveFilmOtpEncryptionKey(env);
  const decrypted = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: base64UrlToBytes(iv) },
    key,
    base64UrlToBytes(ciphertext)
  );
  return new TextDecoder().decode(decrypted);
}

async function filmOtpHash(orderCode, otp, secret) {
  const key = await crypto.subtle.importKey(
    'raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']
  );
  const digest = await crypto.subtle.sign('HMAC', key, enc.encode(orderCode + ':' + otp));
  return Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, '0')).join('');
}

function safeEqualText(left, right) {
  left = String(left || '');
  right = String(right || '');
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let i = 0; i < left.length; i++) difference |= left.charCodeAt(i) ^ right.charCodeAt(i);
  return difference === 0;
}

async function ehubSmsSend(env, phone, message) {
  if (!env.EHUB_API_KEY || !env.EHUB_API_SECRET) {
    throw new Error('eHUB API credentials hazijawekwa kwenye Cloudflare.');
  }
  const path = '/api/v1/sms/send';
  // eHUB recipient format: E.164 with leading plus (e.g. +255755123456).
  const recipient = '+' + String(phone).replace(/[^0-9]/g, '').replace(/^\+/, '');
  const payload = {
    to: recipient,
    message,
    sender_id: '74d1856d-5dd7-4131-8be1-c5845ba4b147'
  };
  const body = JSON.stringify(payload);
  const timestamp = String(Math.floor(Date.now() / 1000));
  const signingText = timestamp + '\nPOST\n' + path + '\n' + body;
  const key = await crypto.subtle.importKey(
    'raw', enc.encode(env.EHUB_API_SECRET), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']
  );
  const signatureBytes = await crypto.subtle.sign('HMAC', key, enc.encode(signingText));
  const signature = Array.from(new Uint8Array(signatureBytes), byte => byte.toString(16).padStart(2, '0')).join('');
  let response;
  try {
    response = await fetch('https://sms.ehub.co.tz' + path, {
      method: 'POST',
      headers: {
        'Authorization': 'Bearer ' + env.EHUB_API_KEY,
        'X-Timestamp': timestamp,
        'X-Signature': signature,
        'Content-Type': 'application/json',
        'Accept': 'application/json'
      },
      body
    });
  } catch (error) {
    console.error('eHUB SMS network failure:', { errorName: error?.name || 'FetchError' });
    const failure = new Error('Cloudflare imeshindwa kuwasiliana na eHUB. Jaribu tena baadaye.');
    failure.status = 502;
    throw failure;
  }
  const responseText = await response.text();
  let result = {};
  try { result = responseText ? JSON.parse(responseText) : {}; } catch {}
  if (!response.ok || result?.success !== true || !result?.data?.message_id) {
    const providerMessage = typeof result?.message === 'string' ? result.message :
      typeof result?.error === 'string' ? result.error : '';
    console.error('eHUB SMS response failure:', {
      status: response.status,
      statusText: response.statusText,
      providerMessage: providerMessage.slice(0, 300) || null,
      requestId: response.headers.get('x-request-id') || response.headers.get('cf-ray') || null
    });
    const failure = new Error(providerMessage || 'eHUB haijathibitisha kutuma SMS.');
    failure.status = response.status >= 400 ? response.status : 502;
    throw failure;
  }
  return result.data;
}

async function sessionValid(request, env) {
  if (!env.ADMIN_SESSION_SECRET) return false;
  const token = (request.headers.get('Cookie') || '').split(';').map(v => v.trim()).find(v => v.startsWith('nyg_admin='))?.slice(10);
  if (!token) return false;
  const [expires, signature] = token.split('.');
  if (!expires || !signature || !/^\d+$/.test(expires) || Number(expires) < Date.now()) return false;
  const expected = await sign(expires, env.ADMIN_SESSION_SECRET);
  if (signature.length !== expected.length) return false;
  let difference = 0;
  for (let i = 0; i < signature.length; i++) difference |= signature.charCodeAt(i) ^ expected.charCodeAt(i);
  return difference === 0;
}

const reply = (data, status = 200, headers = {}) => new Response(JSON.stringify(data), {
  status,
  headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...headers }
});
async function handleMemberAuth(request, env, url, path, method) {
const signup = path === '/api/members/signup' && method === 'POST';
const signin = path === '/api/members/signin' && method === 'POST';
const me = path === '/api/members/me' && method === 'GET';
const verify = path === '/api/members/verify' && method === 'GET';

if (!signup && !signin && !me && !verify) return null;

  if (!env.MEMBERS_DB) {
    return reply({ error: 'Database ya wanachama haijaunganishwa.' }, 503);
  }
    if (me) {
    if (!env.MEMBER_SESSION_SECRET) {
      return reply({ error: 'Huduma ya kuingia haijaandaliwa.' }, 503);
    }

    const token = (request.headers.get('Cookie') || '')
      .split(';')
      .map(value => value.trim())
      .find(value => value.startsWith('nyg_member='))
      ?.slice('nyg_member='.length);

    if (!token) {
      return reply({ error: 'Tafadhali ingia tena.' }, 401);
    }

    try {
      const [payload, signature, extra] = token.split('.');

      if (!payload || !signature || extra) {
        return reply({ error: 'Tafadhali ingia tena.' }, 401);
      }

      const expected = await sign(payload, env.MEMBER_SESSION_SECRET);

      if (signature.length !== expected.length) {
        return reply({ error: 'Tafadhali ingia tena.' }, 401);
      }

      let difference = 0;
      for (let i = 0; i < signature.length; i++) {
        difference |= signature.charCodeAt(i) ^ expected.charCodeAt(i);
      }

      if (difference !== 0) {
        return reply({ error: 'Tafadhali ingia tena.' }, 401);
      }

      const base64 = payload.replace(/-/g, '+').replace(/_/g, '/');
      const padded = base64 + '='.repeat((4 - base64.length % 4) % 4);
      const binary = atob(padded);
      const bytes = Uint8Array.from(binary, char => char.charCodeAt(0));
      const session = JSON.parse(new TextDecoder().decode(bytes));

      if (
        !session.sub ||
        !Number.isSafeInteger(session.exp) ||
        session.exp <= Math.floor(Date.now() / 1000)
      ) {
        return reply({ error: 'Tafadhali ingia tena.' }, 401);
      }

      const member = await env.MEMBERS_DB.prepare(
        "SELECT member_code, full_name, email FROM members WHERE id = ? AND status = 'active'"
      ).bind(session.sub).first();

      if (!member) {
        return reply({ error: 'Akaunti haijapatikana.' }, 401);
      }

      return reply({ member });
    } catch {
      return reply({ error: 'Tafadhali ingia tena.' }, 401);
    }
  }
  if (signin) {
    if (!sameOrigin(request, url)) {
      return reply({ error: 'Ombi halijaruhusiwa.' }, 403);
    }

    if (!env.MEMBER_SESSION_SECRET) {
      return reply({ error: 'Huduma ya kuingia haijaandaliwa.' }, 503);
    }

    const data = await request.json().catch(() => null);
    const email = typeof data?.email === 'string'
      ? data.email.trim().toLowerCase()
      : '';
    const password = typeof data?.password === 'string'
      ? data.password
      : '';

    if (!email || !password || password.length > 200) {
      return reply({ error: 'Barua pepe au nenosiri si sahihi.' }, 401);
    }

    const member = await env.MEMBERS_DB.prepare(
      'SELECT id, password_hash, status FROM members WHERE email_normalized = ?'
    ).bind(email).first();

    if (!member) {
      return reply({ error: 'Barua pepe au nenosiri si sahihi.' }, 401);
    }

    const parts = String(member.password_hash || '').split('$');

    if (
      parts.length !== 4 ||
      parts[0] !== 'pbkdf2-sha256' ||
      parts[1] !== '100000' ||
      !/^[a-f0-9]{32}$/i.test(parts[2]) ||
      !/^[a-f0-9]{64}$/i.test(parts[3])
    ) {
      return reply({ error: 'Barua pepe au nenosiri si sahihi.' }, 401);
    }

    const salt = new Uint8Array(
      parts[2].match(/.{2}/g).map(byte => parseInt(byte, 16))
    );

    const passwordKey = await crypto.subtle.importKey(
      'raw',
      enc.encode(password),
      'PBKDF2',
      false,
      ['deriveBits']
    );

    const passwordBits = await crypto.subtle.deriveBits(
      { name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' },
      passwordKey,
      256
    );

    const actualHash = Array.from(
      new Uint8Array(passwordBits),
      byte => byte.toString(16).padStart(2, '0')
    ).join('');

    if (actualHash !== parts[3].toLowerCase()) {
      return reply({ error: 'Barua pepe au nenosiri si sahihi.' }, 401);
    }

    if (member.status !== 'active') {
      return reply({
        error: 'Thibitisha kwanza akaunti kupitia kiungo tulichotuma kwenye email yako.'
      }, 403);
    }

    const expires = Math.floor(Date.now() / 1000) + (7 * 24 * 60 * 60);
    const payload = base64url(
      enc.encode(JSON.stringify({ sub: member.id, exp: expires }))
    );
    const signature = await sign(payload, env.MEMBER_SESSION_SECRET);

    return reply(
      { message: 'Umeingia.', redirect: '/nyg-dashboard.html' },
      200,
      {
        'set-cookie':
          'nyg_member=' + payload + '.' + signature +
          '; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=604800'
      }
    );
  }
  if (signup) {
    if (!sameOrigin(request, url)) {
      return reply({ error: 'Ombi halijaruhusiwa.' }, 403);
    }

    if (!env.EMAIL) {
      return reply({ error: 'Huduma ya barua pepe haijaunganishwa.' }, 503);
    }

    const data = await request.json().catch(() => null);
    const fullName = typeof data?.full_name === 'string'
      ? data.full_name.trim()
      : '';
    const email = typeof data?.email === 'string'
      ? data.email.trim()
      : '';
    const password = typeof data?.password === 'string'
      ? data.password
      : '';

    if (fullName.length < 2 || fullName.length > 100) {
      return reply({ error: 'Jina kamili liwe na herufi 2 hadi 100.' }, 400);
    }

    if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return reply({ error: 'Barua pepe si sahihi.' }, 400);
    }

    if (password.length < 8 || password.length > 200) {
      return reply({ error: 'Nenosiri liwe na angalau herufi 8.' }, 400);
    }

    const normalizedEmail = email.toLowerCase();
    const memberId = crypto.randomUUID();
    const memberCode = 'NYG-' +
      crypto.randomUUID().replace(/-/g, '').slice(0, 12).toUpperCase();

    const rawTokenBytes = crypto.getRandomValues(new Uint8Array(32));
    const rawToken = Array.from(
      rawTokenBytes,
      byte => byte.toString(16).padStart(2, '0')
    ).join('');

    const tokenDigest = await crypto.subtle.digest(
      'SHA-256',
      enc.encode(rawToken)
    );
    const tokenHash = Array.from(
      new Uint8Array(tokenDigest),
      byte => byte.toString(16).padStart(2, '0')
    ).join('');

    const salt = crypto.getRandomValues(new Uint8Array(16));
    const passwordKey = await crypto.subtle.importKey(
      'raw',
      enc.encode(password),
      'PBKDF2',
      false,
      ['deriveBits']
    );

    const passwordBits = await crypto.subtle.deriveBits(
      { name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' },
      passwordKey,
      256
    );

    const passwordHash = 'pbkdf2-sha256$100000$' +
      Array.from(salt, byte => byte.toString(16).padStart(2, '0')).join('') +
      '$' +
      Array.from(new Uint8Array(passwordBits),
        byte => byte.toString(16).padStart(2, '0')).join('');

    const now = Math.floor(Date.now() / 1000);
    const expiresAt = now + (24 * 60 * 60);

    try {
      await env.MEMBERS_DB.prepare(
        "INSERT INTO members (id, member_code, full_name, email, email_normalized, password_hash, status) VALUES (?, ?, ?, ?, ?, ?, 'pending_email')"
      ).bind(
        memberId,
        memberCode,
        fullName,
        email,
        normalizedEmail,
        passwordHash
      ).run();

      await env.MEMBERS_DB.prepare(
        'INSERT INTO member_email_verification_tokens (token_hash, member_id, expires_at, used_at, created_at) VALUES (?, ?, ?, NULL, ?)'
      ).bind(tokenHash, memberId, expiresAt, now).run();

      const verifyUrl = new URL('/api/members/verify', url.origin);
      verifyUrl.searchParams.set('token', rawToken);

      await env.EMAIL.send({
        to: email,
        from: 'noreply@mail.nygmusichub.com',
        subject: 'Thibitisha barua pepe yako - NYG Music Hub',
        text: 'Thibitisha akaunti yako kwa kufungua kiungo hiki: ' +
          verifyUrl.toString(),
        html: '<p>Karibu NYG Music Hub.</p><p><a href="' +
          verifyUrl.toString() +
          '">Thibitisha barua pepe yako</a></p><p>Kiungo kitaisha baada ya saa 24.</p>'
      });

      return reply({
        message: 'Akaunti imeundwa. Angalia barua pepe yako ili kuthibitisha.'
      }, 201);
    } catch (error) {
      await env.MEMBERS_DB.prepare(
        'DELETE FROM members WHERE id = ?'
      ).bind(memberId).run().catch(() => {});

      if (/unique|constraint/i.test(String(error?.message || ''))) {
        return reply({ error: 'Barua pepe hii tayari imesajiliwa.' }, 409);
      }

      return reply({
        error: 'Usajili haujakamilika. Jaribu tena baadaye.'
      }, 500);
    }
  }

  const rawToken = url.searchParams.get('token') || '';

  if (!/^[a-f0-9]{64}$/i.test(rawToken)) {
    return reply({ error: 'Kiungo cha uthibitisho si sahihi au kimeisha muda.' }, 400);
  }

  const tokenDigest = await crypto.subtle.digest(
    'SHA-256',
    enc.encode(rawToken)
  );
  const tokenHash = Array.from(
    new Uint8Array(tokenDigest),
    byte => byte.toString(16).padStart(2, '0')
  ).join('');
  const now = Math.floor(Date.now() / 1000);

  try {
    const record = await env.MEMBERS_DB.prepare(
      'SELECT member_id, expires_at, used_at FROM member_email_verification_tokens WHERE token_hash = ?'
    ).bind(tokenHash).first();

    if (!record || record.used_at !== null || Number(record.expires_at) <= now) {
      return reply({
        error: 'Kiungo si sahihi, kimetumika, au muda wake umeisha.'
      }, 400);
    }

    const verifiedAt = new Date().toISOString();

    await env.MEMBERS_DB.batch([
      env.MEMBERS_DB.prepare(
        "UPDATE members SET status = 'active', verified_at = ?, updated_at = ? WHERE id = ? AND status = 'pending_email'"
      ).bind(verifiedAt, verifiedAt, record.member_id),

      env.MEMBERS_DB.prepare(
        'UPDATE member_email_verification_tokens SET used_at = ? WHERE token_hash = ? AND used_at IS NULL'
      ).bind(now, tokenHash)
    ]);

      const expires = Math.floor(Date.now() / 1000) + (7 * 24 * 60 * 60);
const payload = base64url(
  enc.encode(JSON.stringify({ sub: record.member_id, exp: expires }))
);
const signature = await sign(payload, env.MEMBER_SESSION_SECRET);

return new Response(null, {
  status: 302,
  headers: {
    'location': new URL('/nyg-dashboard.html', url.origin).toString(),
    'cache-control': 'no-store',
    'set-cookie':
      'nyg_member=' + payload + '.' + signature +
      '; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=604800'
  }
});
  } catch {
    return reply({
      error: 'Uthibitishaji haujakamilika. Jaribu tena baadaye.'
    }, 500);
  }
}
const allowedVideos = new Set([
  'EwOFoJZerDs', '-lkZ63H_pqs', 'aAxYDrwIdsw', '80v3e5pqBiE', '_pbNPbDjArw'
]);

const videos = {
  'EwOFoJZerDs': 'MAOMBI - AZZO DREY',
  '-lkZ63H_pqs': 'SEMA NENO - NYG WORSHIP',
  'aAxYDrwIdsw': 'TEMBEA NA YESU - NYG WORSHIP',
  '80v3e5pqBiE': 'TWENDE - NUEL HENRY',
  '_pbNPbDjArw': 'JIRANI - AFANDE BRIGHT'
};

function validVisitorId(value) {
  return typeof value === 'string' && /^[a-zA-Z0-9_-]{16,128}$/.test(value);
}

function sameOrigin(request, url) {
  const origin = request.headers.get('Origin');
  if (origin) return origin === url.origin;
  const referer = request.headers.get('Referer');
  if (referer) {
    try {
      return new URL(referer).origin === url.origin;
    } catch {
      return false;
    }
  }
  return false;
}
async function getSignedInQuizMember(request, env) {
  if (!env.MEMBERS_DB || !env.MEMBER_SESSION_SECRET) return null;

  const token = (request.headers.get('Cookie') || '')
    .split(';')
    .map(value => value.trim())
    .find(value => value.startsWith('nyg_member='))
    ?.slice('nyg_member='.length);

  if (!token) return null;

  try {
    const [payload, signature, extra] = token.split('.');
    if (!payload || !signature || extra) return null;

    const expected = await sign(payload, env.MEMBER_SESSION_SECRET);
    if (signature.length !== expected.length) return null;

    let difference = 0;
    for (let i = 0; i < signature.length; i++) {
      difference |= signature.charCodeAt(i) ^ expected.charCodeAt(i);
    }
    if (difference !== 0) return null;

    const base64 = payload.replace(/-/g, '+').replace(/_/g, '/');
    const padded = base64 + '='.repeat((4 - base64.length % 4) % 4);
    const binary = atob(padded);
    const bytes = Uint8Array.from(binary, char => char.charCodeAt(0));
    const session = JSON.parse(new TextDecoder().decode(bytes));

    if (
      !session.sub ||
      !Number.isSafeInteger(session.exp) ||
      session.exp <= Math.floor(Date.now() / 1000)
    ) return null;

    return await env.MEMBERS_DB.prepare(
      "SELECT id, member_code, full_name FROM members WHERE id = ? AND status = 'active'"
    ).bind(session.sub).first();
  } catch {
    return null;
  }
}
const PUZZLE_STAGE_COUNT = 20;

function puzzleWeekStart(timestamp = Date.now()) {
  const localDate = new Date(timestamp + 3 * 60 * 60 * 1000);
  const daysSinceMonday = (localDate.getUTCDay() + 6) % 7;
  localDate.setUTCDate(localDate.getUTCDate() - daysSinceMonday);
  localDate.setUTCHours(0, 0, 0, 0);
  return localDate.toISOString().slice(0, 10);
}

function puzzleDateInTanzania(timestamp = Date.now()) {
  return new Date(timestamp + 3 * 60 * 60 * 1000).toISOString().slice(0, 10);
}

function puzzleTimeInTanzania(timestamp = Date.now()) {
  return new Date(timestamp + 3 * 60 * 60 * 1000).toISOString().slice(11, 16);
}

function addPuzzleDays(dateText, days) {
  const date = new Date(dateText + 'T00:00:00.000Z');
  date.setUTCDate(date.getUTCDate() + days);
  return date.toISOString().slice(0, 10);
}

async function ensurePuzzleCompetitionSettings(env) {
  await env.QUIZ_DB.prepare(`
    CREATE TABLE IF NOT EXISTS nyg_puzzle_competition_settings (
      id INTEGER PRIMARY KEY CHECK(id = 1),
      duration_days INTEGER NOT NULL DEFAULT 7 CHECK(duration_days BETWEEN 1 AND 90),
      prize_1 TEXT NOT NULL DEFAULT '',
      prize_2 TEXT NOT NULL DEFAULT '',
      prize_3 TEXT NOT NULL DEFAULT '',
      competition_start TEXT NOT NULL
    )
  `).run();

  await env.QUIZ_DB.prepare(`
    INSERT OR IGNORE INTO nyg_puzzle_competition_settings
      (id, duration_days, prize_1, prize_2, prize_3, competition_start)
    VALUES (1, 7, '', '', '', ?)
  `).bind(puzzleWeekStart()).run();

  await env.QUIZ_DB.prepare(`
    CREATE TABLE IF NOT EXISTS nyg_puzzle_competition_schedule (
      id INTEGER PRIMARY KEY CHECK(id = 1),
      start_time TEXT NOT NULL DEFAULT '00:00',
      announcement_time TEXT NOT NULL DEFAULT '23:59'
    )
  `).run();
  await env.QUIZ_DB.prepare(`
    INSERT OR IGNORE INTO nyg_puzzle_competition_schedule
      (id, start_time, announcement_time) VALUES (1, '00:00', '23:59')
  `).run();
    await env.QUIZ_DB.prepare(`
    CREATE TABLE IF NOT EXISTS nyg_puzzle_prize_history (
      week_start TEXT PRIMARY KEY,
      prize_1 TEXT NOT NULL DEFAULT '',
      prize_2 TEXT NOT NULL DEFAULT '',
      prize_3 TEXT NOT NULL DEFAULT ''
    )
  `).run();

  await env.QUIZ_DB.prepare(`
    INSERT OR IGNORE INTO nyg_puzzle_prize_history
      (week_start, prize_1, prize_2, prize_3)
    VALUES (?, ?, ?, ?)
  `).bind(
    '2026-11-07',
    'Bundle 5000',
    'Bundle 3000',
    'Bundle 2000'
  ).run();
}

async function getPuzzleCompetition(env, timestamp = Date.now()) {
  await ensurePuzzleCompetitionSettings(env);
  const settings = await env.QUIZ_DB.prepare(`
    SELECT duration_days, prize_1, prize_2, prize_3, competition_start
    FROM nyg_puzzle_competition_settings WHERE id = 1
  `).first();
  const schedule = await env.QUIZ_DB.prepare(`
    SELECT start_time, announcement_time
    FROM nyg_puzzle_competition_schedule WHERE id = 1
  `).first();

    const durationDays = 7;
  const configuredStart = settings?.competition_start || '2026-11-14';
  const startTime = '09:00';
  const announcementTime = '09:00';

  const firstSundayMs = Date.parse('2026-11-22T09:00:00+03:00');
  const durationMs = 7 * 24 * 60 * 60 * 1000;

  const startMs = timestamp < firstSundayMs
    ? Date.parse('2026-11-14T09:00:00+03:00')
    : firstSundayMs + Math.floor((timestamp - firstSundayMs) / durationMs) * durationMs;

  const startDate = puzzleDateInTanzania(startMs);
  const endMs = timestamp < firstSundayMs
    ? firstSundayMs
    : startMs + durationMs;

  const endDate = puzzleDateInTanzania(endMs);

      for (const week of new Set([configuredStart, startDate])) {
    await env.QUIZ_DB.prepare(`
      INSERT OR IGNORE INTO nyg_puzzle_prize_history
        (week_start, prize_1, prize_2, prize_3)
      VALUES (?, ?, ?, ?)
    `).bind(
      week,
      settings?.prize_1 || '',
      settings?.prize_2 || '',
      settings?.prize_3 || ''
    ).run();
  }

  if (startDate !== configuredStart) {
    await env.QUIZ_DB.prepare(`
      UPDATE nyg_puzzle_competition_settings
      SET competition_start = ?
      WHERE id = 1 AND competition_start = ?
    `).bind(startDate, configuredStart).run();
  }

  return {
    start_date: startDate,
    start_time: startTime,
    end_date: endDate,
    announcement_time: announcementTime,
    ends_at: new Date(endMs).toISOString(),
    duration_days: durationDays,
    has_started: timestamp >= startMs,
    is_open: timestamp >= startMs && timestamp < endMs,
    results_announced: timestamp >= endMs,
    prizes: [settings?.prize_1 || '', settings?.prize_2 || '', settings?.prize_3 || '']
  };
}

function previousPuzzleCompetitionStart(startDate, durationDays) {
  if (startDate === '2026-11-22') {
    return '2026-11-14';
  }
  return addPuzzleDays(startDate, -durationDays);
}

async function ensurePuzzleResultsTable(env) {
  await env.QUIZ_DB.prepare(`
    CREATE TABLE IF NOT EXISTS nyg_puzzle_stage_results (
      member_id TEXT NOT NULL,
      week_start TEXT NOT NULL,
      stage_id INTEGER NOT NULL CHECK(stage_id BETWEEN 1 AND 20),
      elapsed_seconds INTEGER NOT NULL CHECK(elapsed_seconds >= 0),
      moves INTEGER NOT NULL CHECK(moves >= 0),
      completed_at TEXT NOT NULL,
      PRIMARY KEY (member_id, week_start, stage_id)
    )
  `).run();
}

async function getPuzzleLeaderboard(env, weekStart) {
  const result = await env.QUIZ_DB.prepare(`
    SELECT member_id,
           COUNT(*) AS stages_completed,
           SUM(elapsed_seconds) AS total_seconds,
           SUM(moves) AS total_moves
    FROM nyg_puzzle_stage_results
    WHERE week_start = ?
    GROUP BY member_id
    ORDER BY stages_completed DESC, total_seconds ASC, total_moves ASC, member_id ASC
    LIMIT 100
  `).bind(weekStart).all();

  const rows = result.results || [];
  if (rows.length === 0) return [];

  const ids = rows.map(row => row.member_id);
  const placeholders = ids.map(() => '?').join(',');
  const membersResult = await env.MEMBERS_DB.prepare(
    `SELECT id, full_name, member_code FROM members WHERE id IN (${placeholders})`
  ).bind(...ids).all();
  const members = new Map(
    (membersResult.results || []).map(member => [member.id, member])
  );

  return rows.map((row, index) => {
    const member = members.get(row.member_id) || {};
    return {
      rank: index + 1,
      full_name: member.full_name || 'Mwanachama',
      member_code: member.member_code || '',
      stages_completed: Number(row.stages_completed || 0),
      total_seconds: Number(row.total_seconds || 0),
      total_moves: Number(row.total_moves || 0)
    };
  });
}
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    // NYG FAITH BANNER — public display and authenticated admin management.
    const faithBannerKey = 'faith/banner/current';
    if (path === '/api/faith/banner' && method === 'GET') {
      if (!env.EVENTS_BUCKET) return reply({ error: 'Hifadhi ya picha haijaunganishwa.' }, 503);
      try {
        const object = await env.EVENTS_BUCKET.head(faithBannerKey);
        return reply({
          success: true,
          exists: Boolean(object),
          image_url: object ? '/api/faith/banner/image' : null,
          updated: object?.uploaded ? object.uploaded.toISOString() : null
        }, 200, { 'Cache-Control': 'no-store' });
      } catch (error) {
        console.error('Faith banner metadata error:', error);
        return reply({ error: 'Imeshindikana kusoma bango.' }, 500);
      }
    }

    if (path === '/api/faith/banner/image' && method === 'GET') {
      if (!env.EVENTS_BUCKET) return reply({ error: 'Hifadhi ya picha haijaunganishwa.' }, 503);
      try {
        const object = await env.EVENTS_BUCKET.get(faithBannerKey);
        if (!object) return reply({ error: 'Bango halijapakiwa.' }, 404);
        const headers = new Headers();
        object.writeHttpMetadata(headers);
        headers.set('Content-Type', object.httpMetadata?.contentType || 'image/jpeg');
        headers.set('Cache-Control', 'no-store, max-age=0');
        headers.set('X-Content-Type-Options', 'nosniff');
        return new Response(object.body, { status: 200, headers });
      } catch (error) {
        console.error('Faith banner image error:', error);
        return reply({ error: 'Imeshindikana kufungua bango.' }, 500);
      }
    }

    if (path === '/api/faith/banner' && method === 'POST') {
      if (!(await sessionValid(request, env))) return reply({ error: 'Tafadhali ingia kama admin.' }, 401);
      if (!sameOrigin(request, url)) return reply({ error: 'Forbidden origin' }, 403);
      if (!env.EVENTS_BUCKET) return reply({ error: 'Hifadhi ya picha haijaunganishwa.' }, 503);
      const length = Number(request.headers.get('content-length') || 0);
      if (length > 6 * 1024 * 1024) return reply({ error: 'Picha isizidi MB 5.' }, 413);
      try {
        const formData = await request.formData();
        const file = formData.get('image');
        const allowed = ['image/jpeg', 'image/png', 'image/webp'];
        if (!file || typeof file === 'string' || !allowed.includes(file.type) || !file.size || file.size > 5 * 1024 * 1024) {
          return reply({ error: 'Chagua picha ya JPG, PNG au WEBP isiyozidi MB 5.' }, 400);
        }
        await env.EVENTS_BUCKET.put(faithBannerKey, await file.arrayBuffer(), {
          httpMetadata: { contentType: file.type, cacheControl: 'no-cache' },
          customMetadata: { originalName: String(file.name || 'faith-banner').slice(0, 120) }
        });
        return reply({ success: true, message: 'Bango limehifadhiwa.' }, 201, { 'Cache-Control': 'no-store' });
      } catch (error) {
        console.error('Faith banner upload error:', error);
        return reply({ error: 'Imeshindikana kuhifadhi bango.' }, 500);
      }
    }

    if (path === '/api/faith/banner' && method === 'DELETE') {
      if (!(await sessionValid(request, env))) return reply({ error: 'Tafadhali ingia kama admin.' }, 401);
      if (!sameOrigin(request, url)) return reply({ error: 'Forbidden origin' }, 403);
      if (!env.EVENTS_BUCKET) return reply({ error: 'Hifadhi ya picha haijaunganishwa.' }, 503);
      try {
        await env.EVENTS_BUCKET.delete(faithBannerKey);
        return reply({ success: true }, 200, { 'Cache-Control': 'no-store' });
      } catch (error) {
        console.error('Faith banner delete error:', error);
        return reply({ error: 'Imeshindikana kuondoa bango.' }, 500);
      }
    }
        const memberAuthResponse =
      await handleMemberAuth(request, env, url, path, method);
    if (memberAuthResponse) return memberAuthResponse;
    const dartsResponse = await handleDartsApi(request, env, url, path, method, {
  reply,
  sameOrigin,
  getMember: getSignedInQuizMember
});
if (dartsResponse) return dartsResponse;
       // NYG QUIZ - MEMBER QUESTIONS AND ANSWERS
        if (path === '/api/quiz/results' && method === 'GET') {
      if (!env.QUIZ_DB || !env.MEMBERS_DB) {
        return reply({ error: 'Database ya quiz haijaunganishwa.' }, 503);
      }

      const member = await getSignedInQuizMember(request, env);
      if (!member) {
        return reply({ error: 'Ingia kwenye akaunti yako kwanza.' }, 401);
      }

      try {
        const result = await env.QUIZ_DB.prepare(`
          WITH scores AS (
            SELECT
              c.id AS competition_id,
              c.title,
              c.ends_at,
              a.member_id,
              COUNT(a.question_id) AS answered_count,
              SUM(CASE WHEN a.is_correct = 1 THEN 1 ELSE 0 END) AS correct_count,
              SUM(COALESCE(a.points_awarded, 0)) AS points
            FROM quiz_competitions c
            LEFT JOIN quiz_days d ON d.competition_id = c.id
LEFT JOIN quiz_questions q ON q.day_id = d.id
LEFT JOIN quiz_answers a ON a.question_id = q.id

WHERE c.starts_at <= ? AND c.ends_at > ?

            GROUP BY c.id, a.member_id
          )
          SELECT *
FROM scores
ORDER BY ends_at DESC, points DESC, correct_count DESC
        
`).bind(new Date().toISOString(), new Date().toISOString()).all();

        const groups = new Map();

        for (const row of result.results || []) {
          if (!groups.has(row.competition_id)) {
            groups.set(row.competition_id, {
              id: row.competition_id,
              title: row.title,
              ends_at: row.ends_at,
              players: []
            });
          }
if (row.member_id) {
          groups.get(row.competition_id).players.push({
            member_id: row.member_id,
            answered_count: Number(row.answered_count || 0),
            correct_count: Number(row.correct_count || 0),
            points: Number(row.points || 0),
            rank: Number(row.rank || 0)
          });
  }
        }

        const neededIds = new Set();

        for (const competition of groups.values()) {
          competition.players.forEach(player =>
  neededIds.add(player.member_id)
);
        }

        const memberInfo = new Map();
        const ids = [...neededIds];

        for (let i = 0; i < ids.length; i += 80) {
          const batch = ids.slice(i, i + 80);
          const marks = batch.map(() => '?').join(',');
          const found = await env.MEMBERS_DB.prepare(
            `SELECT id, full_name, member_code
             FROM members WHERE id IN (${marks})`
          ).bind(...batch).all();

          for (const person of found.results || []) {
            memberInfo.set(person.id, person);
          }
        }

        const competitions = [...groups.values()].map(item => {
  const rankedPlayers = item.players
    .map(player => ({
      ...player,
      full_name: memberInfo.get(player.member_id)?.full_name || 'Mwanachama',
      member_code: memberInfo.get(player.member_id)?.member_code || ''
    }))
    .sort((a, b) =>
      b.points - a.points ||
      a.full_name.localeCompare(b.full_name, 'sw', { sensitivity: 'base' })
    )
    .map((player, index) => ({
      ...player,
      rank: index + 1
    }));

  const own = rankedPlayers.find(
    player => player.member_id === member.id
  );

  return {
    id: item.id,
    title: item.title,
    ends_at: item.ends_at,
    participants_count: rankedPlayers.length,
    leaderboard: rankedPlayers.slice(0, 10),
    my_result: own ? {
      rank: own.rank,
      points: own.points,
      correct_count: own.correct_count,
      answered_count: own.answered_count
    } : null
  };
});

        return reply({ competitions });
      } catch (error) {
        console.error('NYG quiz results error:', error);
        return reply({ error: 'Imeshindikana kupata matokeo.' }, 500);
      }
    }
    if (path === '/api/quiz/today' || path === '/api/quiz/answer') {
      if (!env.QUIZ_DB) {
        return reply({ error: 'Quiz database haijaunganishwa.' }, 503);
      }

      const member = await getSignedInQuizMember(request, env);
      if (!member) {
        return reply({ error: 'Ingia kwenye akaunti yako ya mwanachama kwanza.' }, 401);
      }

      const now = new Date().toISOString();

      if (path === '/api/quiz/today' && method === 'GET') {
        try {
          const day = await env.QUIZ_DB.prepare(`
            SELECT d.id AS day_id, d.day_number,
                   c.id AS competition_id, c.title
            FROM quiz_days d
            JOIN quiz_competitions c ON c.id = d.competition_id
            WHERE c.status IN ('scheduled', 'active')
              AND d.status IN ('scheduled', 'open')
              AND c.starts_at <= ? AND c.ends_at > ?
              AND d.opens_at <= ? AND d.closes_at > ?
            ORDER BY d.day_number
            LIMIT 1
          `).bind(now, now, now, now).first();

          if (!day) {
            return reply({ state: 'closed', questions: [] });
          }
          
          // NYG QUIZ: Automatic daily question allocation.
          // Questions with the fewest previous uses go first.
          // Each day receives 10 different questions.
          
          // NYG QUIZ: gawa maswali 10 mara moja kwa kila siku.
          // INSERT moja yenye kinga ya NOT EXISTS.
          const availableBank = await env.QUIZ_DB.prepare(`
            SELECT COUNT(*) AS total
            FROM quiz_question_bank
            WHERE is_active = 1
          `).first();

          if (Number(availableBank?.total || 0) < 10) {
            return reply({
              state: 'closed',
              questions: [],
              error: 'Benki inahitaji angalau maswali 10.'
            }, 409);
          }

          await env.QUIZ_DB.prepare(`
            INSERT INTO quiz_questions
              (day_id, position, question_type, prompt,
               option_a, option_b, option_c, option_d,
               correct_answer, points, bank_question_id)
            SELECT
              ?,
              ROW_NUMBER() OVER (ORDER BY picked.sort_order),
              picked.question_type,
              picked.prompt,
              picked.option_a,
              picked.option_b,
              picked.option_c,
              picked.option_d,
              picked.correct_answer,
              2,
              picked.id
            FROM (
              SELECT b.*, random() AS sort_order
              FROM quiz_question_bank b
              LEFT JOIN (
                SELECT bank_question_id,
                       COUNT(*) AS times_used
                FROM quiz_questions
                WHERE bank_question_id IS NOT NULL
                GROUP BY bank_question_id
              ) usage ON usage.bank_question_id = b.id
              WHERE b.is_active = 1
              ORDER BY COALESCE(usage.times_used, 0) ASC,
                       sort_order
              LIMIT 10
            ) AS picked
            WHERE NOT EXISTS (
              SELECT 1
              FROM quiz_questions
              WHERE day_id = ?
            )
          `).bind(day.day_id, day.day_id).run();


          
          const dailyQuestionCount = await env.QUIZ_DB.prepare(`
            SELECT COUNT(*) AS total
            FROM quiz_questions
            WHERE day_id = ?
          `).bind(day.day_id).first();

          if (Number(dailyQuestionCount?.total || 0) !== 10) {
            return reply({
              error: 'Maswali 10 ya siku hii hayajakamilika. Jaribu tena.',
              state: 'closed',
              questions: []
            }, 409);
          }




          const result = await env.QUIZ_DB.prepare(`
            SELECT q.id, q.position, q.question_type, q.prompt,
                   q.option_a, q.option_b, q.option_c, q.option_d,
                   CASE WHEN a.id IS NULL THEN 0 ELSE 1 END AS answered
            FROM quiz_questions q
            LEFT JOIN quiz_answers a
              ON a.question_id = q.id AND a.member_id = ?
            WHERE q.day_id = ?
            ORDER BY q.position
          `).bind(member.id, day.day_id).all();

          return reply({
            state: 'open',
            competition_id: day.competition_id,
            title: day.title,
            day_number: day.day_number,
            questions: result.results || []
          });
        } catch (error) {
          console.error('NYG quiz load error:', error);
          return reply({ error: 'Imeshindikana kupata maswali.' }, 500);
        }
      }

      if (path === '/api/quiz/answer' && method === 'POST') {
        if (!sameOrigin(request, url)) {
          return reply({ error: 'Ombi halijaruhusiwa.' }, 403);
        }

        const data = await request.json().catch(() => null);
        const questionId = Number(data?.question_id);
        const answerText = String(data?.answer || '').trim();

        if (!Number.isSafeInteger(questionId) || questionId < 1 ||
            !answerText || answerText.length > 500) {
          return reply({ error: 'Jibu au swali halijakubalika.' }, 400);
        }

        try {
          const question = await env.QUIZ_DB.prepare(`
            SELECT q.question_type, q.correct_answer, q.points
            FROM quiz_questions q
            JOIN quiz_days d ON d.id = q.day_id
            JOIN quiz_competitions c ON c.id = d.competition_id
            WHERE q.id = ?
              AND c.status IN ('scheduled', 'active')
              AND d.status IN ('scheduled', 'open')
              AND c.starts_at <= ? AND c.ends_at > ?
              AND d.opens_at <= ? AND d.closes_at > ?
          `).bind(questionId, now, now, now, now).first();

          if (!question) {
            return reply({ error: 'Swali hili halipo wazi kwa sasa.' }, 409);
          }

          const normalize = value =>
            String(value).trim().toLowerCase().replace(/\s+/g, ' ');

          const submitted = question.question_type === 'choice'
            ? answerText.toUpperCase()
            : normalize(answerText);
          const correct = question.question_type === 'choice'
            ? String(question.correct_answer).trim().toUpperCase()
            : normalize(question.correct_answer);
          const isCorrect = submitted === correct ? 1 : 0;

          const saved = await env.QUIZ_DB.prepare(`
            INSERT INTO quiz_answers
              (question_id, member_id, answer_text, is_correct, points_awarded)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(question_id, member_id) DO NOTHING
          `).bind(
            questionId,
            member.id,
            answerText,
            isCorrect,
            isCorrect ? question.points : 0
          ).run();

          if (!saved.meta?.changes) {
            return reply({ error: 'Jibu la swali hili tayari limetumwa.' }, 409);
          }

          return reply({ saved: true, message: 'Jibu lako limehifadhiwa.' }, 201);
        } catch (error) {
          console.error('NYG quiz answer error:', error);
          return reply({ error: 'Imeshindikana kuhifadhi jibu.' }, 500);
        }
      }

      return reply({ error: 'Njia ya quiz haijapatikana.' }, 404);
    } 
    if (path === '/api/puzzle/admin/settings' && ['GET', 'POST'].includes(method)) {
  if (!env.QUIZ_DB) {
    return reply({ error: 'Database ya mchezo haijaunganishwa.' }, 503);
  }
  if (!(await sessionValid(request, env))) {
    return reply({ error: 'Tafadhali ingia kama admin.' }, 401);
  }

  try {
    await ensurePuzzleCompetitionSettings(env);

    if (method === 'GET') {
      const competition = await getPuzzleCompetition(env);
      return reply({
        duration_days: competition.duration_days,
        prizes: competition.prizes,
        start_date: competition.start_date,
        start_time: competition.start_time,
        end_date: competition.end_date,
        announcement_time: competition.announcement_time,
        ends_at: competition.ends_at
      });
    }

    if (!sameOrigin(request, url)) {
      return reply({ error: 'Forbidden origin' }, 403);
    }
    const data = await request.json();
        const activeCompetition = await getPuzzleCompetition(env);
    const durationDays = 7;
    const prizes = Array.isArray(data.prizes) ? data.prizes : [];
    const startDate = activeCompetition.start_date;
    const startTime = '09:00';
    const announcementTime = '09:00';
    if (!Number.isSafeInteger(durationDays) || durationDays < 1 || durationDays > 90) {
      return reply({ error: 'Weka muda kati ya siku 1 na 90.' }, 400);
    }
    if (!/^\d{4}-\d{2}-\d{2}$/.test(startDate) ||
        !/^([01]\d|2[0-3]):[0-5]\d$/.test(startTime) ||
        !/^([01]\d|2[0-3]):[0-5]\d$/.test(announcementTime)) {
      return reply({ error: 'Weka tarehe na saa sahihi ya kuanza na kutangaza matokeo.' }, 400);
    }
    if (prizes.length !== 3 || prizes.some(value => String(value || '').length > 200)) {
      return reply({ error: 'Weka zawadi za nafasi zote tatu; kila moja isiwe zaidi ya herufi 200.' }, 400);
    }

        await getPuzzleCompetition(env);

    await env.QUIZ_DB.prepare(`
      INSERT INTO nyg_puzzle_prize_history
        (week_start, prize_1, prize_2, prize_3)
      VALUES (?, ?, ?, ?)
      ON CONFLICT(week_start) DO UPDATE SET
        prize_1 = excluded.prize_1,
        prize_2 = excluded.prize_2,
        prize_3 = excluded.prize_3
    `).bind(
      startDate,
      String(prizes[0] || '').trim(),
      String(prizes[1] || '').trim(),
      String(prizes[2] || '').trim()
    ).run();
    await env.QUIZ_DB.prepare(`
      UPDATE nyg_puzzle_competition_settings
      SET duration_days = ?, prize_1 = ?, prize_2 = ?, prize_3 = ?, competition_start = ?
      WHERE id = 1
    `).bind(
      durationDays,
      String(prizes[0] || '').trim(),
      String(prizes[1] || '').trim(),
      String(prizes[2] || '').trim(),
      startDate
    ).run();
    await env.QUIZ_DB.prepare(`
      UPDATE nyg_puzzle_competition_schedule
      SET start_time = ?, announcement_time = ? WHERE id = 1
    `).bind(startTime, announcementTime).run();

    const competition = await getPuzzleCompetition(env);
    return reply({
      saved: true,
      duration_days: competition.duration_days,
      prizes: competition.prizes,
      start_date: competition.start_date,
      start_time: competition.start_time,
      end_date: competition.end_date,
      announcement_time: competition.announcement_time,
      ends_at: competition.ends_at
    });
  } catch (error) {
    console.error('NYG puzzle admin settings error:', error);
    return reply({ error: 'Imeshindikana kuhifadhi mipangilio ya mashindano.' }, 500);
  }
}

    if (path === '/api/puzzle/results' && method === 'GET') {
  if (!env.QUIZ_DB || !env.MEMBERS_DB) {
    return reply({ error: 'Database ya mchezo haijaunganishwa.' }, 503);
  }

  const member = await getSignedInQuizMember(request, env);
  if (!member) return reply({ error: 'Tafadhali ingia kwanza.' }, 401);

  try {
    await ensurePuzzleResultsTable(env);
    const competition = await getPuzzleCompetition(env);
    const weekStart = competition.start_date;
    const previousWeekStart = previousPuzzleCompetitionStart(
      weekStart,
      competition.duration_days
    );
    const ownResult = await env.QUIZ_DB.prepare(`
      SELECT stage_id, elapsed_seconds, moves, completed_at
      FROM nyg_puzzle_stage_results
      WHERE member_id = ? AND week_start = ?
      ORDER BY stage_id ASC
    `).bind(member.id, weekStart).all();
    const myResults = ownResult.results || [];

    let nextStage = 1;
    while (
      nextStage <= PUZZLE_STAGE_COUNT &&
      myResults.some(row => Number(row.stage_id) === nextStage)
    ) {
      nextStage++;
    }

    const leaderboard = await getPuzzleLeaderboard(env, weekStart);
    const previousLeaderboard = await getPuzzleLeaderboard(env, previousWeekStart);
        const previousPrizes = await env.QUIZ_DB.prepare(`
      SELECT prize_1, prize_2, prize_3
      FROM nyg_puzzle_prize_history
      WHERE week_start = ?
    `).bind(previousWeekStart).first();

    return reply({
      week_start: weekStart,
      competition,
      next_stage: nextStage,
      my_results: myResults.map(row => ({
        stage_id: Number(row.stage_id),
        elapsed_seconds: Number(row.elapsed_seconds),
        moves: Number(row.moves),
        completed_at: row.completed_at
      })),
      leaderboard,
      previous_week: {
        week_start: previousWeekStart,
                prizes: [
          previousPrizes?.prize_1 || '',
          previousPrizes?.prize_2 || '',
          previousPrizes?.prize_3 || ''
        ],
        leaderboard: previousLeaderboard
      }
    });
  } catch (error) {
    console.error('NYG puzzle results error:', error);
    return reply({ error: 'Imeshindikana kupata matokeo ya mchezo.' }, 500);
  }
}

if (path === '/api/puzzle/complete' && method === 'POST') {
  if (!env.QUIZ_DB || !env.MEMBERS_DB) {
    return reply({ error: 'Database ya mchezo haijaunganishwa.' }, 503);
  }
  if (!sameOrigin(request, url)) {
    return reply({ error: 'Forbidden origin' }, 403);
  }

  const member = await getSignedInQuizMember(request, env);
  if (!member) return reply({ error: 'Tafadhali ingia kwanza.' }, 401);

  try {
    const data = await request.json();
    const stageId = Number(data.stage_id);
    const elapsedSeconds = Number(data.elapsed_seconds);
    const moves = Number(data.moves);

    if (
      !Number.isSafeInteger(stageId) || stageId < 1 ||
      stageId > PUZZLE_STAGE_COUNT ||
      !Number.isSafeInteger(elapsedSeconds) || elapsedSeconds < 0 ||
      elapsedSeconds > 2147483647 ||
      !Number.isSafeInteger(moves) || moves < 0 ||
      moves > 2147483647
    ) {
      return reply({ error: 'Taarifa za matokeo si sahihi.' }, 400);
    }

    await ensurePuzzleResultsTable(env);
    const competition = await getPuzzleCompetition(env);
    if (!competition.is_open) {
      return reply({ error: 'Mashindano haya yamefungwa.' }, 409);
    }
    const weekStart = competition.start_date;
    const countResult = await env.QUIZ_DB.prepare(`
      SELECT COUNT(*) AS completed_count
      FROM nyg_puzzle_stage_results
      WHERE member_id = ? AND week_start = ?
    `).bind(member.id, weekStart).first();

    const expectedStage = Number(countResult?.completed_count || 0) + 1;
    if (stageId !== expectedStage) {
      return reply({
        error: 'Stage hii haiko kwenye mpangilio unaofuata wa wiki hii.'
      }, 409);
    }

    await env.QUIZ_DB.prepare(`
      INSERT INTO nyg_puzzle_stage_results
        (member_id, week_start, stage_id, elapsed_seconds, moves, completed_at)
      VALUES (?, ?, ?, ?, ?, ?)
    `).bind(
      member.id,
      weekStart,
      stageId,
      elapsedSeconds,
      moves,
      new Date().toISOString()
    ).run();

    const leaderboard = await getPuzzleLeaderboard(env, weekStart);
    return reply({
      saved: true,
      week_start: weekStart,
      stage_id: stageId,
      competition,
      leaderboard
    }, 201);
  } catch (error) {
    console.error('NYG puzzle save error:', error);
    return reply({
      error: 'Imeshindikana kuhifadhi matokeo. Jaribu tena.'
    }, 500);
  }
}
// NYG EVENTS - EDIT NA DELETE
if (
  ['/api/events/admin/update', '/api/events/admin/delete'].includes(path) &&
  method === 'POST'
) {
  if (!(await sessionValid(request, env))) {
    return reply({ error: 'Tafadhali ingia kama admin.' }, 401);
  }

  if (!sameOrigin(request, url)) {
    return reply({ error: 'Forbidden origin' }, 403);
  }

  if (!env.EVENTS_DB) {
    return reply({ error: 'Database haijaunganishwa.' }, 503);
  }

  const multipart = (request.headers.get('content-type') || '')
    .startsWith('multipart/form-data');

  let form = null;

  if (multipart) {
    const length = Number(request.headers.get('content-length'));

    if (!length || length > 55 * 1024 * 1024) {
      return reply({ error: 'Ukubwa wa faili haukubaliki.' }, 413);
    }

    form = await request.formData().catch(() => null);
  }

  const data = multipart
    ? (form ? Object.fromEntries(form.entries()) : null)
    : await request.json().catch(() => null);

  const id = Number(data?.event_id);

  if (!Number.isSafeInteger(id) || id < 1) {
    return reply({ error: 'ID si sahihi.' }, 400);
  }

  try {
    const event = await env.EVENTS_DB.prepare(
      'SELECT image_key, video_key FROM events WHERE id = ?'
    ).bind(id).first();

    if (!event) {
      return reply({ error: 'Tukio halijapatikana.' }, 404);
    }

    // HARIRI TUKIO
    if (path.endsWith('/update')) {
      const title = typeof data.title === 'string'
        ? data.title.trim() : '';

      const description = typeof data.description === 'string'
        ? data.description.trim() : '';

      const date = typeof data.event_date === 'string'
        ? data.event_date.trim() : '';

      const link = typeof data.media_url === 'string'
        ? data.media_url.trim() : '';

      if (!title || title.length > 200 ||
          !description || description.length > 10000) {
        return reply({ error: 'Kagua kichwa na maelezo.' }, 400);
      }

      if (date && !/^\d{4}-\d{2}-\d{2}$/.test(date)) {
        return reply({ error: 'Tarehe si sahihi.' }, 400);
      }

      if (link) {
        try {
          if (
            link.length > 2048 ||
            !['http:', 'https:'].includes(new URL(link).protocol)
          ) {
            throw new Error();
          }
        } catch {
          return reply({ error: 'Link si sahihi.' }, 400);
        }
      }

      const files = [];

      for (const [field, allowed, limit] of [
        [
          'image',
          ['image/jpeg', 'image/png', 'image/webp'],
          5 * 1024 * 1024
        ],
        [
          'video',
          ['video/mp4', 'video/webm', 'video/quicktime'],
          50 * 1024 * 1024
        ]
      ]) {
        const file = form?.get(field);

        if (!file) continue;

        if (
          typeof file === 'string' ||
          !allowed.includes(file.type) ||
          !file.size ||
          file.size > limit
        ) {
          return reply({
            error: 'Faili si sahihi au ni kubwa mno.'
          }, 400);
        }

        files.push({
          field,
          file,
          key: `events/${field}/${crypto.randomUUID()}`
        });
      }

      if (files.length && !env.EVENTS_BUCKET) {
        return reply({
          error: 'Hifadhi ya faili haijaunganishwa.'
        }, 503);
      }

      const uploaded = [];

      try {
        for (const item of files) {
          await env.EVENTS_BUCKET.put(
            item.key,
            await item.file.arrayBuffer(),
            {
              httpMetadata: {
                contentType: item.file.type
              }
            }
          );

          uploaded.push(item.key);
        }

        const image = files.find(item => item.field === 'image');
        const video = files.find(item => item.field === 'video');

        const result = await env.EVENTS_DB.prepare(`
          UPDATE events
          SET title = ?, description = ?, event_date = ?,
              media_url = ?, image_key = ?, video_key = ?,
              updated_at = datetime('now')
          WHERE id = ? AND image_key IS ? AND video_key IS ?
        `).bind(
          title,
          description,
          date || null,
          link || null,
          image?.key || event.image_key,
          video?.key || event.video_key,
          id,
          event.image_key,
          event.video_key
        ).run();

        if (result.meta?.changes !== 1) {
          throw new Error('Tukio limebadilika; jaribu tena.');
        }

      } catch (error) {
        await Promise.allSettled(
          uploaded.map(key => env.EVENTS_BUCKET.delete(key))
        );

        throw error;
      }

      const old = files.map(item =>
        item.field === 'image' ? event.image_key : event.video_key
      ).filter(Boolean);

      const removed = await Promise.allSettled(
        old.map(key => env.EVENTS_BUCKET.delete(key))
      );

      return reply({
        success: true,
        cleanup_pending: removed.some(item => item.status === 'rejected')
      });
    }

    // FUTA TUKIO
    if ((event.image_key || event.video_key) && !env.EVENTS_BUCKET) {
      return reply({ error: 'Hifadhi ya faili haijaunganishwa.' }, 503);
    }

    const result = await env.EVENTS_DB.prepare(
      'DELETE FROM events WHERE id = ?'
    ).bind(id).run();

    if (result.meta?.changes !== 1) {
      return reply({ error: 'Tukio halijapatikana.' }, 404);
    }

    const keys = [event.image_key, event.video_key].filter(Boolean);

    const cleanup = await Promise.allSettled(
      keys.map(key => env.EVENTS_BUCKET.delete(key))
    );

    const failedKeys = keys.filter(
      (key, i) => cleanup[i].status === 'rejected'
    );

    if (failedKeys.length) {
      console.error('Event delete: cleanup failed for keys', failedKeys);

      return reply({
        success: true,
        cleanup_pending: true,
        message: 'Tukio limefutwa; baadhi ya faili zinahitaji kufutwa kwenye hifadhi.'
      });
    }

    return reply({
      success: true,
      cleanup_pending: false
    });

  } catch (error) {
    console.error('Event management error:', error);

    return reply({
      error: 'Imeshindikana kukamilisha ombi.'
    }, 500);
  }
}
    // NYG EVENTS - FUNGUA PICHA AU VIDEO
const eventMedia = path.match(
  /^\/api\/events\/media\/(\d+)\/(image|video)$/
);

if (eventMedia && (method === 'GET' || method === 'HEAD')) {
  if (!env.EVENTS_DB || !env.EVENTS_BUCKET) {
    return reply({ error: 'Hifadhi haijaunganishwa.' }, 503);
  }

  const id = Number(eventMedia[1]);

  if (!Number.isSafeInteger(id) || id < 1) {
    return reply({ error: 'ID si sahihi.' }, 400);
  }

  try {
    const event = await env.EVENTS_DB.prepare(
      'SELECT status, image_key, video_key FROM events WHERE id = ?'
    ).bind(id).first();

    if (!event ||
        (event.status !== 'published' &&
         !(await sessionValid(request, env)))) {
      return reply({ error: 'Faili haijapatikana.' }, 404);
    }

    const key = eventMedia[2] === 'image'
      ? event.image_key
      : event.video_key;

    if (!key) {
      return reply({ error: 'Faili haijapatikana.' }, 404);
    }

    const object = await env.EVENTS_BUCKET.get(key);

    if (!object) {
      return reply({ error: 'Faili haijapatikana.' }, 404);
    }

    const headers = new Headers();
    object.writeHttpMetadata(headers);
    headers.set('Cache-Control', 'private, no-store');
    headers.set('X-Content-Type-Options', 'nosniff');

    return new Response(
      method === 'HEAD' ? null : object.body,
      { headers }
    );

  } catch (error) {
    console.error('Event media error:', error);
    return reply({ error: 'Imeshindikana kufungua faili.' }, 500);
  }
}

// NYG EVENTS - ADMIN PUBLISH
if (path === '/api/events/admin/publish' && method === 'POST') {
  if (!(await sessionValid(request, env))) {
    return reply({ error: 'Tafadhali ingia kama admin.' }, 401);
  }

  if (!sameOrigin(request, url)) {
    return reply({ error: 'Forbidden origin' }, 403);
  }

  if (!env.EVENTS_DB) {
    return reply({ error: 'Database haijaunganishwa.' }, 503);
  }

  const data = await request.json().catch(() => null);
  const id = Number(data?.event_id);

  if (!Number.isSafeInteger(id) || id < 1) {
    return reply({ error: 'ID si sahihi.' }, 400);
  }

  try {
    const result = await env.EVENTS_DB.prepare(
      "UPDATE events SET status = 'published', updated_at = datetime('now') WHERE id = ? AND status = 'draft'"
    ).bind(id).run();

    if (result.meta?.changes !== 1) {
      return reply({ error: 'Draft haijapatikana.' }, 404);
    }

    return reply({
      success: true,
      event_id: id,
      status: 'published'
    });

  } catch (error) {
    console.error('Event publish error:', error);
    return reply({ error: 'Imeshindikana kuchapisha tukio.' }, 500);
  }
}
    // NYG EVENTS - READ EVENTS API
    if (path === '/api/events' && method === 'GET') {
      try {
        if (!env.EVENTS_DB) {
          return reply({ error: 'Events database unavailable' }, 503);
        }

        const isAdmin = await sessionValid(request, env);

        const sql = isAdmin
          ? `SELECT id, title, description, event_date,
                    image_key, video_key, media_url,
                    status, created_at, updated_at
             FROM events
             ORDER BY created_at DESC, id DESC
             LIMIT 100`
          : `SELECT id, title, description, event_date,
                    image_key, video_key, media_url,
                    status, created_at, updated_at
             FROM events
             WHERE status = 'published'
             ORDER BY created_at DESC, id DESC
             LIMIT 100`;

        const result = await env.EVENTS_DB
          .prepare(sql)
          .all();

        return reply({
          success: true,
          events: result.results || []
        }, 200, {
          'Cache-Control': 'no-store'
        });

      } catch (error) {
        return reply({
          error: 'Failed to load events'
        }, 500);
      }
    }


        // NYG EVENTS - ADMIN CREATE DRAFT
if (path === '/api/events/admin/create' && method === 'POST') {
  if (!(await sessionValid(request, env))) {
    return reply({ error: 'Tafadhali ingia kama admin.' }, 401);
  }

  if (!sameOrigin(request, url)) {
    return reply({ error: 'Forbidden origin' }, 403);
  }

  if (!env.EVENTS_DB) {
    return reply({ error: 'Events database unavailable' }, 503);
  }

  const isMultipart = (request.headers.get('content-type') || '')
    .toLowerCase()
    .startsWith('multipart/form-data');

  const maxTotal = 55 * 1024 * 1024;
  let formData = null;
  let data;

  if (isMultipart) {
    const length = Number(request.headers.get('content-length'));

    if (!Number.isFinite(length) || length <= 0 || length > maxTotal) {
      return reply({ error: 'Ukubwa wa faili haukubaliki.' }, 413);
    }

    try {
      formData = await request.formData();
      data = Object.fromEntries(formData.entries());
    } catch {
      return reply({ error: 'Taarifa za faili si sahihi.' }, 400);
    }
  } else {
    data = await request.json().catch(() => null);
  }

  const title = typeof data?.title === 'string'
    ? data.title.trim() : '';

  const description = typeof data?.description === 'string'
    ? data.description.trim() : '';

  const eventDate = typeof data?.event_date === 'string'
    ? data.event_date.trim() : '';

  const mediaUrl = typeof data?.media_url === 'string'
    ? data.media_url.trim() : '';

  if (!title || !description ||
      title.length > 200 || description.length > 10000) {
    return reply({
      error: 'Kagua kichwa na maelezo ya tukio.'
    }, 400);
  }

  if (eventDate && !/^\d{4}-\d{2}-\d{2}$/.test(eventDate)) {
    return reply({ error: 'Tarehe si sahihi.' }, 400);
  }

  if (mediaUrl) {
    if (mediaUrl.length > 2048) {
      return reply({ error: 'Link ni ndefu mno.' }, 400);
    }

    try {
      const link = new URL(mediaUrl);

      if (!['http:', 'https:'].includes(link.protocol)) {
        throw new Error('Invalid protocol');
      }
    } catch {
      return reply({ error: 'Link si sahihi.' }, 400);
    }
  }

  const files = [];

  if (formData) {
    for (const [field, allowed, limit] of [
      [
        'image',
        ['image/jpeg', 'image/png', 'image/webp'],
        5 * 1024 * 1024
      ],
      [
        'video',
        ['video/mp4', 'video/webm', 'video/quicktime'],
        50 * 1024 * 1024
      ]
    ]) {
      const value = formData.get(field);

      if (!value ||
          (typeof value !== 'string' && !value.name && !value.size)) {
        continue;
      }

      if (typeof value === 'string' ||
          !allowed.includes(value.type) ||
          !value.size ||
          value.size > limit) {
        return reply({
          error: `Faili ya ${field} si sahihi au ni kubwa mno.`
        }, 400);
      }

      files.push({
        field,
        value,
        key: `events/${field}/${crypto.randomUUID()}`
      });
    }
  }

  if (files.length && !env.EVENTS_BUCKET) {
    return reply({
      error: 'Hifadhi ya faili haijaunganishwa.'
    }, 503);
  }

  const uploaded = [];

  try {
    for (const file of files) {
      await env.EVENTS_BUCKET.put(
        file.key,
        await file.value.arrayBuffer(),
        {
          httpMetadata: {
            contentType: file.value.type
          }
        }
      );

      uploaded.push(file.key);
    }

    const result = await env.EVENTS_DB.prepare(`
      INSERT INTO events
        (title, description, event_date, media_url,
         image_key, video_key, status)
      VALUES (?, ?, ?, ?, ?, ?, 'draft')
    `).bind(
      title,
      description,
      eventDate || null,
      mediaUrl || null,
      files.find(file => file.field === 'image')?.key || null,
      files.find(file => file.field === 'video')?.key || null
    ).run();

    return reply({
      success: true,
      event_id: result.meta?.last_row_id,
      status: 'draft',
      message: 'Tukio limehifadhiwa kama Draft.'
    }, 201);

  } catch (error) {
    await Promise.allSettled(
      uploaded.map(key => env.EVENTS_BUCKET.delete(key))
    );

    console.error('NYG event create error:', error);

    return reply({
      error: 'Imeshindikana kuhifadhi tukio.'
    }, 500);
  }
}

    // NYG VIDEO HUB - PUBLIC VIDEO APIs
    if (path === '/api/video/views' || path === '/api/video/likes' || path === '/api/video/comments') {
      if (method !== 'GET' && method !== 'POST') {
        return reply({ error: 'Method not allowed' }, 405, { Allow: 'GET, POST' });
      }

      const videoId = url.searchParams.get('video');

      if (!videoId || !allowedVideos.has(videoId)) {
        return reply({ error: 'Invalid video ID' }, 400);
      }

      if (!env.DB) {
        return reply({ error: 'Database haijaunganishwa.' }, 503);
      }

      try {
        // VIDEO VIEWS
        if (path === '/api/video/views') {
          if (method === 'POST') {
            if (!sameOrigin(request, url)) {
              return reply({ error: 'Forbidden origin' }, 403);
            }

            const data = await request.json().catch(() => null);
            const visitorId = data?.visitor_id;

            if (!validVisitorId(visitorId)) {
              return reply({ error: 'Invalid visitor ID' }, 400);
            }

            const result = await env.DB.prepare(`
              INSERT INTO video_views (video_id, visitor_id)
              SELECT ?, ?
              WHERE NOT EXISTS (
                SELECT 1 FROM video_views
                WHERE video_id = ? AND visitor_id = ?
                  AND viewed_at > datetime('now', '-24 hours')
              )
            `).bind(videoId, visitorId, videoId, visitorId).run();

            return reply({
              success: true,
              counted: result.meta?.changes === 1
            });
          }

          const result = await env.DB.prepare(
            'SELECT COUNT(*) AS views FROM video_views WHERE video_id = ?'
          ).bind(videoId).first();

          return reply({
            video_id: videoId,
            views: result?.views ?? 0
          });
        }

        // VIDEO LIKES
        if (path === '/api/video/likes') {
          if (method === 'GET') {
            const result = await env.DB.prepare(
              'SELECT COUNT(*) AS likes FROM video_likes WHERE video_id = ?'
            ).bind(videoId).first();

            return reply({
              video_id: videoId,
              likes: result?.likes ?? 0
            });
          }

          if (!sameOrigin(request, url)) {
            return reply({ error: 'Forbidden origin' }, 403);
          }

          const data = await request.json().catch(() => null);
          const visitorId = data?.visitor_id;

          if (!validVisitorId(visitorId)) {
            return reply({ error: 'Invalid visitor ID' }, 400);
          }

          const result = await env.DB.prepare(
            'INSERT OR IGNORE INTO video_likes (video_id, visitor_id) VALUES (?, ?)'
          ).bind(videoId, visitorId).run();

          const total = await env.DB.prepare(
            'SELECT COUNT(*) AS likes FROM video_likes WHERE video_id = ?'
          ).bind(videoId).first();

          return reply({
            success: true,
            counted: result.meta?.changes === 1,
            likes: total?.likes ?? 0
          });
        }

        // VIDEO COMMENTS
        if (method === 'GET') {
          const rows = await env.DB.prepare(`
            SELECT id, commenter_name, comment_text, created_at
            FROM video_comments
            WHERE video_id = ?
            ORDER BY id DESC
            LIMIT 50
          `).bind(videoId).all();

          return reply({
            video_id: videoId,
            comments: rows.results || []
          });
        }

        if (!sameOrigin(request, url)) {
          return reply({ error: 'Forbidden origin' }, 403);
        }

        const length = Number(request.headers.get('content-length') || 0);

        if (length > 4096) {
          return reply({ error: 'Comment request too large' }, 413);
        }

        const data = await request.json().catch(() => null);
        const name = typeof data?.commenter_name === 'string'
          ? data.commenter_name.trim() : '';
        const comment = typeof data?.comment_text === 'string'
          ? data.comment_text.trim() : '';

        if (name.length < 1 || name.length > 60 || comment.length < 2 || comment.length > 1000) {
          return reply({ error: 'Jina liwe herufi 1–60 na maoni herufi 2–1000.' }, 400);
        }

        if (/[\u0000-\u001f\u007f]/.test(name) ||
            /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(comment)) {
          return reply({ error: 'Invalid characters' }, 400);
        }

      
const visitorId = data?.visitor_id;

if (!validVisitorId(visitorId)) {
  return reply({ error: 'Invalid visitor ID' }, 400);
}

const existingUser = await env.DB.prepare(
  'SELECT commenter_name FROM video_comment_users WHERE visitor_id = ?'
).bind(visitorId).first();

if (existingUser && existingUser.commenter_name !== name) {
  return reply({
    error: 'Tumia jina lako la awali kwenye NYG VIDEO HUB.'
  }, 409);
}

const savedUser = await env.DB.prepare(
  'SELECT commenter_name FROM video_comment_users WHERE visitor_id = ?'
).bind(visitorId).first();

if (savedUser && savedUser.commenter_name !== name) {
  return reply({ error: 'Jina lako tayari limesajiliwa.' }, 409);
}

await env.DB.batch([
  env.DB.prepare(
    'INSERT OR IGNORE INTO video_comment_users (visitor_id, commenter_name) VALUES (?, ?)'
  ).bind(visitorId, name),

  env.DB.prepare(
    `INSERT INTO video_comments
    (video_id, commenter_name, comment_text, visitor_id)
    SELECT ?, commenter_name, ?, visitor_id
    FROM video_comment_users
    WHERE visitor_id = ?`
  ).bind(videoId, comment, visitorId)
]);


        return reply({ success: true }, 201);

      } catch (error) {
        console.error('NYG video API error', error);
        return reply({
          error: 'Video API imeshindwa. Kagua Worker logs na D1 schema.'
        }, 500);
      }
    }

    // NYG VIDEO HUB - ADMIN DELETE COMMENT
    if (path === '/api/video/admin/delete-comment') {
      if (method !== 'POST') {
        return reply({ error: 'Method not allowed' }, 405);
      }

      if (!(await sessionValid(request, env))) {
        return reply({ error: 'Admin pekee anaruhusiwa.' }, 403);
      }

      if (!sameOrigin(request, url)) {
        return reply({ error: 'Forbidden origin' }, 403);
      }

      if (!env.DB) {
        return reply({ error: 'Database haijaunganishwa.' }, 503);
      }

      try {
        const data = await request.json();
        const commentId = Number(data?.comment_id);

        if (!Number.isSafeInteger(commentId) || commentId <= 0) {
          return reply({ error: 'Invalid comment ID' }, 400);
        }

        const result = await env.DB.prepare(
          'DELETE FROM video_comments WHERE id = ?'
        ).bind(commentId).run();

        if (result.meta?.changes !== 1) {
          return reply({ error: 'Comment haijapatikana.' }, 404);
        }

        return reply({ success: true });
      } catch (error) {
        console.error('Video comment delete error:', error);
        return reply({ error: 'Imeshindikana kufuta comment.' }, 500);
      }
    }

    // ADMIN LOGIN
    // NYG SHUHUDA - ADMIN SESSION CHECK
if (path === '/api/testimonies/admin/session' &&
    method === 'GET') {

  const authenticated = await sessionValid(request, env);

  return reply({
    authenticated: authenticated
  });
}
    // NYG SHUHUDA - PUBLIC TESTIMONIES
    if (path === '/api/testimonies' && method === 'GET') {
      if (!env.TESTIMONIES_DB) {
        return reply({ error: 'Testimonies database haijaunganishwa.' }, 503);
      }

      try {
        const result = await env.TESTIMONIES_DB.prepare(`
          SELECT id, testimony_number, witness_name,
                 testimony_text, audio_key, created_at
          FROM nyg_testimonies
          WHERE status = 'approved'
          ORDER BY id DESC
          LIMIT 50
        `).all();

        return reply({ testimonies: result.results || [] });
      } catch (error) {
        console.error('NYG testimonies error', error);
        return reply({ error: 'Shuhuda hazijapatikana.' }, 500);
      }
    }

    // NYG SHUHUDA - PUBLIC COMMENTS
    if (path === '/api/testimonies/comments' && method === 'GET') {
      if (!env.TESTIMONIES_DB) {
        return reply({ error: 'Testimonies database haijaunganishwa.' }, 503);
      }

      
    try {
      const result = await env.TESTIMONIES_DB.prepare(`
        SELECT id, commenter_name, comment_text, created_at
        FROM nyg_testimony_group_comments
        WHERE status = 'approved'
        ORDER BY id DESC
        LIMIT 100
      `).all();


        return reply({ comments: result.results || [] });
      } catch (error) {
        console.error('NYG testimony comments error', error);
        return reply({ error: 'Comments hazijapatikana.' }, 500);
      }
    }
  // NYG SHUHUDA - PUBLIC COMMENT SUBMISSION
if (path === '/api/testimonies/comments' && method === 'POST') {
  if (!sameOrigin(request, url)) {
    return reply({ error: 'Forbidden origin' }, 403);
  }

  if (!env.TESTIMONIES_DB) {
    return reply({ error: 'Database haijaunganishwa.' }, 503);
  }

  const length = Number(request.headers.get('content-length') || 0);
  if (length > 4096) {
    return reply({ error: 'Maoni ni makubwa sana.' }, 413);
  }

  const body = await request.json().catch(() => null);

  const name = typeof body?.commenter_name === 'string'
    ? body.commenter_name.trim() : '';
  const comment = typeof body?.comment_text === 'string'
    ? body.comment_text.trim() : '';
  
if (
  name.length < 2 || name.length > 60 ||
  comment.length < 2 || comment.length > 1000
) {
  return reply({ error: 'Taarifa za comment si sahihi.' }, 400);
}


  if (/[\u0000-\u001f\u007f]/.test(name) ||
      /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(comment)) {
    return reply({ error: 'Maandishi yana alama zisizoruhusiwa.' }, 400);
  }

  
try {
  await env.TESTIMONIES_DB.prepare(`
    INSERT INTO nyg_testimony_group_comments
    (commenter_name, comment_text, status)
    VALUES (?, ?, 'approved')
  `).bind(name, comment).run();

    return reply({
      success: true,
      message: 'Asante! Maoni yako yamechapishwa kwenye NYG SHUHUDA.'
    }, 201);

  } catch (error) {
    console.error('NYG testimony submission error', error);
    return reply({ error: 'Imeshindikana kuhifadhi maoni.' }, 500);
  }
}  
    
    if (path === '/api/admin/login' && method === 'POST') {
      if (!sameOrigin(request, url)) {
        return reply({ error: 'Forbidden origin' }, 403);
      }

      if (!env.ADMIN_ACCESS_CODE || !env.ADMIN_SESSION_SECRET) {
        return reply({ error: 'Admin login bado haijawekwa kwenye server.' }, 503);
      }

      const body = await request.json().catch(() => ({}));

      if (body.code !== env.ADMIN_ACCESS_CODE) {
        return reply({ error: 'Access code si sahihi.' }, 401);
      }

      const expires = String(Date.now() + 8 * 60 * 60 * 1000);
      const token = `${expires}.${await sign(expires, env.ADMIN_SESSION_SECRET)}`;

      return reply({ ok: true }, 200, {
        'set-cookie': `nyg_admin=${token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=28800`
      });
    }

    // ADMIN LOGOUT
    if (path === '/api/admin/logout' && method === 'POST') {
      return reply({ ok: true }, 200, {
        'set-cookie': 'nyg_admin=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0'
      });
    }

    // CLICKPESA STATUS
    if (path === '/api/clickpesa/status' && method === 'GET') {
      return reply({
        connected: Boolean(env.CLICKPESA_CLIENT_ID && env.CLICKPESA_API_KEY)
      });
    }

    // PROTECTED ADMIN APIs
    // NYG SHUHUDA - PUBLIC AUDIO PLAYBACK
if (path.startsWith('/api/testimonies/audio/') &&
    (method === 'GET' || method === 'HEAD')) {

  if (!env.TESTIMONIES_DB || !env.TESTIMONIES_BUCKET) {
    return reply({
      error: 'Audio storage haijaunganishwa.'
    }, 503);
  }

  const testimonyId = Number(
    path.slice('/api/testimonies/audio/'.length)
  );

  if (!Number.isSafeInteger(testimonyId) || testimonyId < 1) {
    return reply({ error: 'Invalid testimony ID' }, 400);
  }

  try {
    const testimony = await env.TESTIMONIES_DB.prepare(`
      SELECT audio_key
      FROM nyg_testimonies
      WHERE id = ? AND status = 'approved'
    `).bind(testimonyId).first();

    if (!testimony?.audio_key) {
      return reply({ error: 'Audio haijapatikana.' }, 404);
    }

    const audio = await env.TESTIMONIES_BUCKET.get(
      testimony.audio_key
    );

    if (!audio) {
      return reply({ error: 'Audio haijapatikana R2.' }, 404);
    }

    const headers = new Headers();
    audio.writeHttpMetadata(headers);
    headers.set('Content-Type',
      headers.get('Content-Type') || 'audio/mpeg');
    headers.set('Cache-Control', 'private, no-store');
    headers.set('Accept-Ranges', 'none');

    return new Response(
      method === 'HEAD' ? null : audio.body,
      { status: 200, headers }
    );

  } catch (error) {
    console.error('NYG testimony audio error:', error);
    return reply({
      error: 'Imeshindikana kufungua audio.'
    }, 500);
  }
}
    // NYG JOBS - PUBLIC JOB LIST
    if (path === '/api/jobs' && method === 'GET') {
      if (!env.JOBS_DB) {
        return reply({ error: 'Jobs database haijaunganishwa.' }, 503);
      }

      try {
        const result = await env.JOBS_DB.prepare(`
          SELECT id, title, company, location,
                 description, requirements,
                 application_link, contact_email,
                 deadline, published_at
          FROM jobs
          WHERE status = 'published'
          ORDER BY published_at DESC, id DESC
          LIMIT 50
        `).all();

        return reply({ jobs: result.results || [] });
      } catch (error) {
        console.error('NYG Jobs list error:', error);
        return reply({ error: 'Imeshindikana kupata kazi.' }, 500);
      }
    }
    
    // NYG JOBS - PUBLIC APPLICATION SUBMISSION
    if (path === '/api/jobs/apply' && method === 'POST') {
      if (!env.JOBS_DB) {
        return reply({ error: 'Database haijaunganishwa.' }, 503);
      }

      if (!sameOrigin(request, url)) {
        return reply({ error: 'Forbidden origin' }, 403);
      }

      const contentType = request.headers.get('Content-Type') || '';
      if (!contentType.toLowerCase().includes('application/json')) {
        return reply({ error: 'Tuma taarifa za JSON.' }, 415);
      }

      const contentLength = Number(request.headers.get('Content-Length') || 0);
      if (contentLength > 12000) {
        return reply({ error: 'Taarifa ni kubwa mno.' }, 413);
      }

      try {
        const raw = await request.text();
        if (raw.length > 12000) {
          return reply({ error: 'Taarifa ni kubwa mno.' }, 413);
        }

        const data = JSON.parse(raw);

        const jobId = Number(data.job_id);
        const fullName = String(data.full_name || '').trim();
        const phone = String(data.phone || '').trim();
        const email = String(data.email || '').trim();
        const education = String(data.education || '').trim();
        const experience = String(data.experience || '').trim();

        if (!Number.isSafeInteger(jobId) || jobId <= 0) {
          return reply({ error: 'Chagua nafasi halali ya kazi.' }, 400);
        }

        if (fullName.length < 2 || fullName.length > 120 ||
            phone.length < 7 || phone.length > 25 ||
            !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
            email.length > 254 ||
            education.length > 1500 ||
            experience.length > 2000) {
          return reply({ error: 'Kagua taarifa ulizojaza.' }, 400);
        }

        const job = await env.JOBS_DB.prepare(
          "SELECT id FROM jobs WHERE id = ? AND status = 'published' AND (deadline IS NULL OR deadline = '' OR deadline >= date('now'))"
        ).bind(jobId).first();

        if (!job) {
          return reply({ error: 'Nafasi hii haipatikani kwa maombi.' }, 404);
        }

        const result = await env.JOBS_DB.prepare(
          `INSERT INTO job_applications
           (job_id, full_name, phone, email, education, experience)
           VALUES (?, ?, ?, ?, ?, ?)`
        ).bind(
          jobId, fullName, phone, email, education, experience
        ).run();

        return reply({
          success: true,
          application_id: result.meta.last_row_id,
          message: 'Ombi lako limepokelewa.'
        }, 201);

      } catch (error) {
        console.error('NYG job application error:', error);
        return reply({
          error: 'Imeshindikana kupokea ombi. Jaribu tena.'
        }, 500);
      }
    }


    if (path.startsWith('/api/')) {
      // NYG FILM public catalog is intentionally public; only admin APIs require a session.
      const isPublicFilmCatalog = ['/api/films/public','/api/films/shorts'].includes(path) && method === 'GET';
      const isCustomerFilmPlayback = path === '/api/films/watch' && method === 'GET';
      const isPublicFilmDevice = ['/api/films/device/register','/api/films/device/challenge'].includes(path) && method === 'POST';
      if (!isPublicFilmCatalog && !isCustomerFilmPlayback && !isPublicFilmDevice && !await sessionValid(request, env)) {
        return reply({ error: 'Tafadhali ingia kama admin.' }, 401);
      }

      if (method === 'POST' && !sameOrigin(request, url)) {
        return reply({ error: 'Forbidden origin' }, 403);
      }

      // NYG QUIZ - ADMIN SETUP

      
if (path === '/api/quiz/admin/prizes' && method === 'POST') {
  if (!env.QUIZ_DB) {
    return reply({ error: 'Quiz database haijaunganishwa.' }, 503);
  }

  try {
    const data = await request.json();
    const competitionId = String(data.competition_id || '').trim();
    const prizes = [data.prize_1, data.prize_2, data.prize_3]
      .map(value => String(value || '').trim());

    if (!competitionId || prizes.some(p => p.length > 200)) {
      return reply({ error: 'Kagua taarifa za zawadi.' }, 400);
    }

    await env.QUIZ_DB.prepare(`
      CREATE TABLE IF NOT EXISTS nyg_quiz_prizes (
        competition_id TEXT PRIMARY KEY,
        prize_1 TEXT NOT NULL DEFAULT '',
        prize_2 TEXT NOT NULL DEFAULT '',
        prize_3 TEXT NOT NULL DEFAULT ''
      )
    `).run();

    await env.QUIZ_DB.prepare(`
      INSERT INTO nyg_quiz_prizes
        (competition_id, prize_1, prize_2, prize_3)
      VALUES (?, ?, ?, ?)
      ON CONFLICT(competition_id) DO UPDATE SET
        prize_1 = excluded.prize_1,
        prize_2 = excluded.prize_2,
        prize_3 = excluded.prize_3
    `).bind(competitionId, ...prizes).run();

    return reply({ saved: true, message: 'Zawadi zimehifadhiwa.' });
  } catch (error) {
    console.error('Quiz prizes error:', error);
    return reply({ error: 'Imeshindikana kuhifadhi zawadi.' }, 500);
  }
}

if (path === '/api/quiz/admin/prizes' && method === 'GET') {
  if (!env.QUIZ_DB) {
    return reply({
      error: 'Quiz database haijaunganishwa.'
    }, 503);
  }

  try {
    const competitionId = String(
      url.searchParams.get('competition_id') || ''
    ).trim();

    if (!competitionId) {
      return reply({
        error: 'Competition ID inahitajika.'
      }, 400);
    }

    await env.QUIZ_DB.prepare(`
      CREATE TABLE IF NOT EXISTS nyg_quiz_prizes (
        competition_id TEXT PRIMARY KEY,
        prize_1 TEXT NOT NULL DEFAULT '',
        prize_2 TEXT NOT NULL DEFAULT '',
        prize_3 TEXT NOT NULL DEFAULT ''
      )
    `).run();

    const prizes = await env.QUIZ_DB.prepare(`
      SELECT prize_1, prize_2, prize_3
      FROM nyg_quiz_prizes
      WHERE competition_id = ?
    `).bind(competitionId).first();

    return reply({
      competition_id: competitionId,
      prize_1: prizes?.prize_1 || '',
      prize_2: prizes?.prize_2 || '',
      prize_3: prizes?.prize_3 || ''
    });

  } catch (error) {
    console.error('Quiz prizes GET error:', error);
    return reply({
      error: 'Imeshindikana kusoma zawadi.'
    }, 500);
  }
}

      
if (path === '/api/quiz/admin/bank-summary' && method === 'GET') {
  if (!env.QUIZ_DB) {
    return reply({ error: 'Quiz database haijaunganishwa.' }, 503);
  }

  try {
    const result = await env.QUIZ_DB.prepare(`
      SELECT
        COUNT(*) AS total,
        COALESCE(SUM(CASE WHEN EXISTS (
          SELECT 1 FROM quiz_questions q
          WHERE q.bank_question_id = b.id
        ) THEN 1 ELSE 0 END), 0) AS used
      FROM quiz_question_bank b
      WHERE b.is_active = 1
    `).first();

    const total = Number(result?.total || 0);
    const used = Number(result?.used || 0);

    return reply({
      total,
      used,
      remaining: total - used
    });
  } catch (error) {
    console.error('Quiz bank summary error:', error);
    return reply({ error: 'Imeshindikana kusoma benki ya maswali.' }, 500);
  }
}

          if (path === '/api/quiz/admin/question-bank' && method === 'POST') {
      if (!env.QUIZ_DB) {
        return reply({ error: 'Quiz database haijaunganishwa.' }, 503);
      }

      try {
        const data = await request.json();
        const questions = data.questions;

        if (!Array.isArray(questions) || questions.length < 1 || questions.length > 100) {
          return reply({
            error: 'Tuma maswali kati ya 1 na 100 kwa kila kundi.'
          }, 400);
        }

        const statements = [];

        for (const item of questions) {
          const questionType = String(item.question_type || '').trim();
          const prompt = String(item.prompt || '').trim();
          const optionA = String(item.option_a || '').trim();
          const optionB = String(item.option_b || '').trim();
          const optionC = String(item.option_c || '').trim();
          const optionD = String(item.option_d || '').trim();
          const rawAnswer = String(item.correct_answer || '').trim();

          if (
            !['choice', 'short'].includes(questionType) ||
            prompt.length < 3 || prompt.length > 1000 ||
            !rawAnswer || rawAnswer.length > 500
          ) {
            return reply({ error: 'Kagua aina, swali na jibu sahihi.' }, 400);
          }

          if (
            questionType === 'choice' &&
            (!optionA || !optionB || !optionC || !optionD ||
             !['A', 'B', 'C', 'D'].includes(rawAnswer.toUpperCase()))
          ) {
            return reply({
              error: 'Swali la kuchagua linahitaji chaguo A-D na jibu sahihi A, B, C au D.'
            }, 400);
          }

          statements.push(env.QUIZ_DB.prepare(`
            INSERT INTO quiz_question_bank
              (question_type, prompt, option_a, option_b, option_c, option_d,
               correct_answer, points, is_active)
            VALUES (?, ?, ?, ?, ?, ?, ?, 2, 1)
          `).bind(
            questionType,
            prompt,
            questionType === 'choice' ? optionA : null,
            questionType === 'choice' ? optionB : null,
            questionType === 'choice' ? optionC : null,
            questionType === 'choice' ? optionD : null,
            questionType === 'choice' ? rawAnswer.toUpperCase() : rawAnswer
          ));
        }

        await env.QUIZ_DB.batch(statements);

        return reply({
          saved: questions.length,
          message: 'Maswali yameongezwa kwenye benki.'
        }, 201);
      } catch (error) {
        console.error('NYG quiz question bank error:', error);
        return reply({ error: 'Imeshindikana kuhifadhi maswali ya benki.' }, 500);
      }
    }
    if (path === '/api/quiz/admin/competitions' && method === 'GET') {
      if (!env.QUIZ_DB) {
        return reply({ error: 'Quiz database haijaunganishwa.' }, 503);
      }

      const result = await env.QUIZ_DB.prepare(`
        SELECT id, title, status, starts_at, ends_at,
               questions_per_day, points_per_question
        FROM quiz_competitions
        ORDER BY created_at DESC
        LIMIT 50
      `).all();

      return reply({ competitions: result.results || [] });
    }


    if (path === '/api/quiz/admin/competition' && method === 'POST') {
      if (!env.QUIZ_DB) {
        return reply({ error: 'Quiz database haijaunganishwa.' }, 503);
      }

      try {
        const data = await request.json();
        const title = String(data.title || '').trim();
        const startMs = Date.parse(data.starts_at);
        const endMs = Date.parse(data.ends_at);

        if (
          title.length < 2 || title.length > 120 ||
          !Number.isFinite(startMs) ||
          !Number.isFinite(endMs) ||
          endMs <= startMs
        ) {
          return reply({
            error: 'Kagua jina na muda wa mashindano.'
          }, 400);
        }

        // Tanzania: UTC +03:00
        const HOUR = 60 * 60 * 1000;
        const DAY = 24 * HOUR;
        const EAT_OFFSET = 3 * HOUR;

        const firstDate = Math.floor((startMs + EAT_OFFSET) / DAY);
        const lastDate = Math.floor((endMs - 1 + EAT_OFFSET) / DAY);
        const numberOfDays = lastDate - firstDate + 1;

        if (numberOfDays < 1 || numberOfDays > 31) {
          return reply({
            error: 'Mashindano yawe na siku 1 hadi 31.'
          }, 400);
        }

        const id = crypto.randomUUID();
        const statements = [];

        statements.push(
          env.QUIZ_DB.prepare(`
            INSERT INTO quiz_competitions
              (id, title, status, starts_at, ends_at,
               questions_per_day, points_per_question)
            VALUES (?, ?, 'scheduled', ?, ?, 10, 2)
          `).bind(
            id,
            title,
            new Date(startMs).toISOString(),
            new Date(endMs).toISOString()
          )
        );

        for (let i = 0; i < numberOfDays; i++) {
          const dateIndex = firstDate + i;
          const midnightStart = dateIndex * DAY - EAT_OFFSET;
          const midnightEnd = (dateIndex + 1) * DAY - EAT_OFFSET;

          const opensAt = Math.max(startMs, midnightStart);
          const closesAt = Math.min(endMs, midnightEnd);

          statements.push(
            env.QUIZ_DB.prepare(`
              INSERT INTO quiz_days
                (competition_id, day_number,
                 opens_at, closes_at, status)
              VALUES (?, ?, ?, ?, 'scheduled')
            `).bind(
              id,
              i + 1,
              new Date(opensAt).toISOString(),
              new Date(closesAt).toISOString()
            )
          );
        }

        // D1 batch: all statements succeed or roll back.
        await env.QUIZ_DB.batch(statements);

        return reply({
          id,
          days_created: numberOfDays,
          questions_per_day: 10,
          message: 'Mashindano na ratiba ya siku zote vimehifadhiwa.'
        }, 201);

      } catch (error) {
        console.error('NYG quiz competition create error:', error);
        return reply({
          error: 'Imeshindikana kuunda mashindano.'
        }, 500);
      }
    }


    if (path === '/api/quiz/admin/day' && method === 'POST') {
      if (!env.QUIZ_DB) {
        return reply({ error: 'Quiz database haijaunganishwa.' }, 503);
      }

      let createdDayId = null;

      try {
        const data = await request.json();
        const competitionId = String(data.competition_id || '');
        const dayNumber = Number(data.day_number);
        const openMs = Date.parse(data.opens_at);
        const closeMs = Date.parse(data.closes_at);

        if (!competitionId || !Number.isSafeInteger(dayNumber) ||
            dayNumber < 1 || dayNumber > 31 ||
            !Number.isFinite(openMs) || !Number.isFinite(closeMs) ||
            closeMs <= openMs) {
          return reply({ error: 'Kagua mashindano, siku na muda.' }, 400);
        }

        const competition = await env.QUIZ_DB.prepare(
          'SELECT starts_at, ends_at FROM quiz_competitions WHERE id = ?'
        ).bind(competitionId).first();

        if (!competition ||
            openMs < Date.parse(competition.starts_at) ||
            closeMs > Date.parse(competition.ends_at)) {
          return reply({
            error: 'Siku lazima iwe ndani ya muda wa mashindano.'
          }, 400);
        }

        const available = await env.QUIZ_DB.prepare(`
          SELECT COUNT(*) AS total
          FROM quiz_question_bank b
          WHERE b.is_active = 1
            AND NOT EXISTS (
              SELECT 1
              FROM quiz_questions used_q
              JOIN quiz_days used_day ON used_day.id = used_q.day_id
              WHERE used_day.competition_id = ?
                AND used_q.bank_question_id = b.id
            )
        `).bind(competitionId).first();

        if (!available || Number(available.total) < 10) {
          return reply({
            error: 'Benki haina maswali 10 ambayo hayajatumika kwenye mashindano haya. Ongeza maswali zaidi kwanza.'
          }, 400);
        }

        const savedDay = await env.QUIZ_DB.prepare(`
          INSERT INTO quiz_days
            (competition_id, day_number, opens_at, closes_at, status)
          VALUES (?, ?, ?, ?, 'scheduled')
        `).bind(
          competitionId,
          dayNumber,
          new Date(openMs).toISOString(),
          new Date(closeMs).toISOString()
        ).run();

        createdDayId = savedDay.meta.last_row_id;

        const assigned = await env.QUIZ_DB.prepare(`
          INSERT INTO quiz_questions
            (day_id, position, question_type, prompt,
             option_a, option_b, option_c, option_d,
             correct_answer, points, bank_question_id)
          SELECT
            ?,
            ROW_NUMBER() OVER (ORDER BY picked.random_order),
            picked.question_type,
            picked.prompt,
            picked.option_a,
            picked.option_b,
            picked.option_c,
            picked.option_d,
            picked.correct_answer,
            2,
            picked.id
          FROM (
            SELECT b.*, random() AS random_order
            FROM quiz_question_bank b
            WHERE b.is_active = 1
              AND NOT EXISTS (
                SELECT 1
                FROM quiz_questions used_q
                JOIN quiz_days used_day ON used_day.id = used_q.day_id
                WHERE used_day.competition_id = ?
                  AND used_q.bank_question_id = b.id
              )
            ORDER BY random_order
            LIMIT 10
          ) AS picked
        `).bind(createdDayId, competitionId).run();

        if (Number(assigned.meta?.changes) !== 10) {
          await env.QUIZ_DB.prepare(
            'DELETE FROM quiz_days WHERE id = ?'
          ).bind(createdDayId).run();

          return reply({
            error: 'Maswali 10 hayakuweza kugawiwa. Hakikisha benki ina maswali ya kutosha kisha jaribu tena.'
          }, 409);
        }

        return reply({
          id: createdDayId,
          questions_assigned: 10,
          message: 'Siku imehifadhiwa na maswali 10 yamepangwa moja kwa moja.'
        }, 201);
      } catch (error) {
        if (createdDayId !== null) {
          await env.QUIZ_DB.prepare(
            'DELETE FROM quiz_days WHERE id = ?'
          ).bind(createdDayId).run().catch(() => {});
        }

        console.error('NYG quiz day create error:', error);
        return reply({
          error: 'Imeshindikana kuhifadhi siku na kupanga maswali.'
        }, 500);
      }
    }
    if (path === '/api/quiz/admin/question' && method === 'POST') {
      if (!env.QUIZ_DB) {
        return reply({ error: 'Quiz database haijaunganishwa.' }, 503);
      }

      try {
        const data = await request.json();
        const dayId = Number(data.day_id);
        const position = Number(data.position);
        const questionType = String(data.question_type || '');
        const prompt = String(data.prompt || '').trim();
        const optionA = String(data.option_a || '').trim();
        const optionB = String(data.option_b || '').trim();
        const optionC = String(data.option_c || '').trim();
        const optionD = String(data.option_d || '').trim();
        const correctAnswer = String(data.correct_answer || '').trim();

        if (!Number.isSafeInteger(dayId) || dayId < 1 ||
            !Number.isSafeInteger(position) || position < 1 || position > 10 ||
            !['choice', 'short'].includes(questionType) ||
            prompt.length < 3 || prompt.length > 1000 ||
            !correctAnswer || correctAnswer.length > 500) {
          return reply({ error: 'Kagua taarifa za swali.' }, 400);
        }

        if (questionType === 'choice' &&
            (!optionA || !optionB || !optionC || !optionD ||
             !['A', 'B', 'C', 'D'].includes(correctAnswer.toUpperCase()))) {
          return reply({
            error: 'Swali la kuchagua linahitaji machaguo A-D na jibu sahihi A, B, C au D.'
          }, 400);
        }

        const day = await env.QUIZ_DB.prepare(
          'SELECT id FROM quiz_days WHERE id = ?'
        ).bind(dayId).first();

        if (!day) {
          return reply({ error: 'Siku ya quiz haijapatikana.' }, 404);
        }

        const saved = await env.QUIZ_DB.prepare(`
          INSERT INTO quiz_questions
            (day_id, position, question_type, prompt,
             option_a, option_b, option_c, option_d,
             correct_answer, points)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 2)
        `).bind(
          dayId,
          position,
          questionType,
          prompt,
                    questionType === 'choice' ? optionA : null,
          questionType === 'choice' ? optionB : null,
          questionType === 'choice' ? optionC : null,
          questionType === 'choice' ? optionD : null,
          questionType === 'choice' ? correctAnswer.toUpperCase() : correctAnswer
        ).run();

        return reply({
          id: saved.meta.last_row_id,
          message: 'Swali limehifadhiwa kwa alama 2.'
        }, 201);
      } catch (error) {
        console.error('NYG quiz question create error:', error);
        return reply({
          error: 'Imeshindikana kuhifadhi swali. Hakikisha nafasi hiyo haijatumika.'
        }, 500);
      }
    }  
      

    // NYG FILM - PUBLIC CATALOG / SINGLE FILM DETAIL (never expose full-film ID)
    if (path === '/api/films/public' && method === 'GET') {
      if (!env.DB) return reply({ success: true, films: [] });
      try {
        await env.DB.prepare(`CREATE TABLE IF NOT EXISTS nyg_film_seasons (
          film_id INTEGER PRIMARY KEY,
          release_status TEXT NOT NULL DEFAULT 'in_production',
          updated_at TEXT NOT NULL DEFAULT (datetime('now'))
        )`).run();
        await env.DB.prepare(`CREATE TABLE IF NOT EXISTS nyg_film_episodes (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          film_id INTEGER NOT NULL,
          episode_number INTEGER NOT NULL,
          title TEXT NOT NULL,
          video_id TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'published',
          created_at TEXT NOT NULL DEFAULT (datetime('now')),
          updated_at TEXT NOT NULL DEFAULT (datetime('now')),
          UNIQUE(film_id, episode_number)
        )`).run();
        await env.DB.prepare(`INSERT OR IGNORE INTO nyg_film_seasons (film_id) SELECT id FROM nyg_films`).run();
        await env.DB.prepare(`INSERT OR IGNORE INTO nyg_film_episodes
          (film_id, episode_number, title, video_id, status)
          SELECT id, 1, 'EPISODE 01', full_video_url, 'published'
          FROM nyg_films WHERE length(full_video_url) = 32`).run();
        const requestedId = url.searchParams.get('id');
        let result;
        if (requestedId !== null) {
          const id = Number(requestedId);
          if (!Number.isSafeInteger(id) || id < 1) {
            return reply({ error: 'Namba ya filamu si sahihi.' }, 400);
          }
          const film = await env.DB.prepare(`
            SELECT f.id, f.title, f.description, f.cover_url,
                   f.preview_1_url, f.preview_2_url, f.preview_3_url, f.price_tsh,
                   COALESCE(s.release_status, 'in_production') AS release_status
            FROM nyg_films f
            LEFT JOIN nyg_film_seasons s ON s.film_id = f.id
            WHERE f.id = ? AND f.status = 'published'
          `).bind(id).first();
          result = { results: film ? [film] : [] };
        } else {
          result = await env.DB.prepare(`
            SELECT f.id, f.title, f.description, f.cover_url, f.price_tsh,
                   COALESCE(s.release_status, 'in_production') AS release_status
            FROM nyg_films f
            LEFT JOIN nyg_film_seasons s ON s.film_id = f.id
            WHERE f.status = 'published'
            ORDER BY f.id DESC
            LIMIT 100
          `).all();
        }
        return reply({ success: true, films: result.results || [] });
      } catch (error) {
        console.error('NYG FILM public catalog error:', error);
        return reply({ error: 'Imeshindikana kupakia filamu kwa sasa.' }, 500);
      }
    }



    // NYG SHORT FILMS — FREE PUBLIC CATALOG
    if (path === '/api/films/shorts' && method === 'GET') {
      if (!env.DB) return reply({ success: true, films: [] });
      try {
        await env.DB.prepare(`CREATE TABLE IF NOT EXISTS nyg_film_short_films (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          title TEXT NOT NULL,
          description TEXT NOT NULL DEFAULT '',
          cover_url TEXT NOT NULL,
          video_id TEXT NOT NULL,
          category TEXT NOT NULL DEFAULT 'serious',
          status TEXT NOT NULL DEFAULT 'draft',
          created_at TEXT NOT NULL DEFAULT (datetime('now')),
          updated_at TEXT NOT NULL DEFAULT (datetime('now'))
        )`).run();
        const rows = await env.DB.prepare("SELECT id,title,description,cover_url,video_id,category FROM nyg_film_short_films WHERE status='published' ORDER BY id DESC LIMIT 100").all();
        return reply({ success: true, films: rows.results || [] });
      } catch (error) {
        console.error('NYG short films public catalog:', error);
        return reply({ error: 'Imeshindikana kupakia NYG Short Films.' }, 500);
      }
    }

    // NYG SHORT FILMS — CENTRAL ADMIN CRUD
    const shortFilmAdminPaths = ['/api/films/shorts/admin/list','/api/films/shorts/admin/save','/api/films/shorts/admin/status','/api/films/shorts/admin/delete'];
    if (shortFilmAdminPaths.includes(path)) {
      if (!(await sessionValid(request, env))) return reply({ error: 'Tafadhali ingia kama admin.' }, 401);
      if (!env.DB) return reply({ error: 'Database haijaunganishwa.' }, 503);
      try {
        await env.DB.prepare(`CREATE TABLE IF NOT EXISTS nyg_film_short_films (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          title TEXT NOT NULL,
          description TEXT NOT NULL DEFAULT '',
          cover_url TEXT NOT NULL,
          video_id TEXT NOT NULL,
          category TEXT NOT NULL DEFAULT 'serious',
          status TEXT NOT NULL DEFAULT 'draft',
          created_at TEXT NOT NULL DEFAULT (datetime('now')),
          updated_at TEXT NOT NULL DEFAULT (datetime('now'))
        )`).run();
        if (path.endsWith('/list') && method === 'GET') {
          const rows = await env.DB.prepare('SELECT id,title,description,cover_url,video_id,category,status,created_at FROM nyg_film_short_films ORDER BY id DESC LIMIT 300').all();
          return reply({ success: true, films: rows.results || [] });
        }
        const body = await request.json().catch(() => null);
        if (!body) return reply({ error: 'Taarifa hazijasomeka.' }, 400);
        if (path.endsWith('/save') && method === 'POST') {
          const id = Number(body.id || 0), title = String(body.title || '').trim(), description = String(body.description || '').trim();
          const cover = String(body.cover_url || '').trim(), video = String(body.video_id || '').trim(), category = String(body.category || 'serious');
          let validCover = false; try { validCover = new URL(cover).protocol === 'https:'; } catch {}
          if (title.length < 2 || title.length > 160 || description.length > 2000 || !validCover || !/^[a-f0-9]{32}$/i.test(video) || !['comedy','serious'].includes(category)) return reply({ error: 'Kagua jina, maelezo, cover ya HTTPS, Stream Video ID na aina ya filamu.' }, 400);
          if (id) {
            const result = await env.DB.prepare("UPDATE nyg_film_short_films SET title=?,description=?,cover_url=?,video_id=?,category=?,updated_at=datetime('now') WHERE id=?").bind(title,description,cover,video,category,id).run();
            if (!result.meta.changes) return reply({ error: 'Short film haijapatikana.' }, 404);
          } else {
            await env.DB.prepare('INSERT INTO nyg_film_short_films(title,description,cover_url,video_id,category) VALUES(?,?,?,?,?)').bind(title,description,cover,video,category).run();
          }
          return reply({ success: true });
        }
        if (path.endsWith('/status') && method === 'POST') {
          const id=Number(body.id), status=String(body.status||'');
          if (!Number.isSafeInteger(id)||id<1||!['draft','published'].includes(status)) return reply({error:'Hali ya filamu si sahihi.'},400);
          const result=await env.DB.prepare("UPDATE nyg_film_short_films SET status=?,updated_at=datetime('now') WHERE id=?").bind(status,id).run();
          if(!result.meta.changes)return reply({error:'Short film haijapatikana.'},404);
          return reply({success:true});
        }
        if (path.endsWith('/delete') && method === 'POST') {
          const id=Number(body.id); if(!Number.isSafeInteger(id)||id<1)return reply({error:'Namba si sahihi.'},400);
          const result=await env.DB.prepare('DELETE FROM nyg_film_short_films WHERE id=?').bind(id).run();
          if(!result.meta.changes)return reply({error:'Short film haijapatikana.'},404);
          return reply({success:true});
        }
        return reply({error:'Njia haijaruhusiwa.'},405);
      } catch (error) { console.error('NYG short films admin:',error); return reply({error:'Hitilafu kwenye NYG Short Films.'},500); }
    }

    // NYG FILM - ADMIN API
    const filmAdminPaths = [
      '/api/films/admin/list',
      '/api/films/admin/create',
      '/api/films/admin/update',
      '/api/films/admin/status',
      '/api/films/admin/delete',
      '/api/films/admin/episodes',
      '/api/films/admin/season-status'
    ];
    if (filmAdminPaths.includes(path)) {
      if (!(await sessionValid(request, env))) {
        return reply({ error: 'Tafadhali ingia kama admin.' }, 401);
      }
      if (!env.DB) {
        return reply({ error: 'NYG FILM database haijaunganishwa.' }, 503);
      }

      try {
        await env.DB.prepare(`CREATE TABLE IF NOT EXISTS nyg_film_seasons (
          film_id INTEGER PRIMARY KEY,
          release_status TEXT NOT NULL DEFAULT 'in_production',
          updated_at TEXT NOT NULL DEFAULT (datetime('now'))
        )`).run();
        await env.DB.prepare(`CREATE TABLE IF NOT EXISTS nyg_film_episodes (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          film_id INTEGER NOT NULL,
          episode_number INTEGER NOT NULL,
          title TEXT NOT NULL,
          video_id TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'published',
          created_at TEXT NOT NULL DEFAULT (datetime('now')),
          updated_at TEXT NOT NULL DEFAULT (datetime('now')),
          UNIQUE(film_id, episode_number)
        )`).run();
        await env.DB.prepare(`INSERT OR IGNORE INTO nyg_film_seasons (film_id) SELECT id FROM nyg_films`).run();
        await env.DB.prepare(`INSERT OR IGNORE INTO nyg_film_episodes
          (film_id, episode_number, title, video_id, status)
          SELECT id, 1, 'EPISODE 01', full_video_url, 'published'
          FROM nyg_films WHERE length(full_video_url) = 32`).run();
        await env.DB.prepare(`
          CREATE TABLE IF NOT EXISTS nyg_films (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            description TEXT NOT NULL,
            cover_url TEXT NOT NULL,
            preview_1_url TEXT NOT NULL,
            preview_2_url TEXT NOT NULL,
            preview_3_url TEXT NOT NULL,
            price_tsh INTEGER NOT NULL,
            full_video_url TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'draft',
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            updated_at TEXT NOT NULL DEFAULT (datetime('now'))
          )
        `).run();

        if (path === '/api/films/admin/episodes' && ['GET', 'POST'].includes(method)) {
          if (method === 'GET') {
            const filmId = Number(url.searchParams.get('film_id'));
            if (!Number.isSafeInteger(filmId) || filmId < 1) return reply({ error: 'Filamu haijachaguliwa.' }, 400);
            const result = await env.DB.prepare(`
              SELECT id, film_id, episode_number, title, video_id, status
              FROM nyg_film_episodes WHERE film_id = ? ORDER BY episode_number ASC
            `).bind(filmId).all();
            return reply({ success: true, episodes: result.results || [] });
          }
          if (!sameOrigin(request, url)) return reply({ error: 'Forbidden origin' }, 403);
          const data = await request.json().catch(() => null);
          const editEpisodeId = Number(data?.episode_id);
          const editTitle = String(data?.title || '').trim();
          if (Number.isSafeInteger(editEpisodeId) && editEpisodeId > 0) {
            if (!editTitle || editTitle.length > 200) return reply({ error: 'Weka title sahihi ya episode.' }, 400);
            const updated = await env.DB.prepare(
              "UPDATE nyg_film_episodes SET title = ?, updated_at = datetime('now') WHERE id = ?"
            ).bind(editTitle, editEpisodeId).run();
            if (!updated.meta.changes) return reply({ error: 'Episode haijapatikana.' }, 404);
            return reply({ success: true, episode_id: editEpisodeId });
          }
          const filmId = Number(data?.film_id), episodeNumber = Number(data?.episode_number);
          const title = String(data?.title || '').trim(), videoId = String(data?.video_id || '').trim();
          if (!Number.isSafeInteger(filmId) || filmId < 1 ||
              !Number.isSafeInteger(episodeNumber) || episodeNumber < 1 || episodeNumber > 500 ||
              !title || title.length > 200 || !/^[a-f0-9]{32}$/i.test(videoId)) {
            return reply({ error: 'Weka namba ya episode, title na Cloudflare Stream Video ID sahihi.' }, 400);
          }
          const film = await env.DB.prepare('SELECT id FROM nyg_films WHERE id = ?').bind(filmId).first();
          if (!film) return reply({ error: 'Filamu haijapatikana.' }, 404);
          try {
            const saved = await env.DB.prepare(`
              INSERT INTO nyg_film_episodes (film_id, episode_number, title, video_id, status)
              VALUES (?, ?, ?, ?, 'published')
            `).bind(filmId, episodeNumber, title, videoId).run();
            return reply({ success: true, episode_id: saved.meta.last_row_id });
          } catch {
            return reply({ error: 'Namba hiyo ya episode tayari ipo. Tumia namba nyingine.' }, 409);
          }
        }

        if (path === '/api/films/admin/season-status' && method === 'POST') {
          if (!sameOrigin(request, url)) return reply({ error: 'Forbidden origin' }, 403);
          const data = await request.json().catch(() => null);
          const filmId = Number(data?.film_id), status = String(data?.release_status || '');
          if (!Number.isSafeInteger(filmId) || filmId < 1 ||
              !['in_production', 'completed', 'released'].includes(status)) return reply({ error: 'Hali ya Season si sahihi.' }, 400);
          const current = await env.DB.prepare('SELECT release_status FROM nyg_film_seasons WHERE film_id = ?').bind(filmId).first();
          if (!current) return reply({ error: 'Taarifa za Season hazijapatikana.' }, 404);
          if (status === 'released' && current.release_status !== 'completed') {
            return reply({ error: 'Kamilisha Season kwanza kabla ya kuifungua kwa malipo.' }, 409);
          }
          await env.DB.prepare(`UPDATE nyg_film_seasons SET release_status = ?, updated_at = datetime('now') WHERE film_id = ?`).bind(status, filmId).run();
          return reply({ success: true, release_status: status });
        }

        if (path === '/api/films/admin/list' && method === 'GET') {
          const result = await env.DB.prepare(`
            SELECT f.id, f.title, f.description, f.cover_url,
                   f.preview_1_url, f.preview_2_url, f.preview_3_url,
                   f.price_tsh, f.full_video_url, f.status, f.created_at, f.updated_at,
                   COALESCE(s.release_status, 'in_production') AS release_status
            FROM nyg_films f
            LEFT JOIN nyg_film_seasons s ON s.film_id = f.id
            ORDER BY f.id DESC
            LIMIT 200
          `).all();
          return reply({ success: true, films: result.results || [] });
        }

        if (path === '/api/films/admin/create' && method === 'POST') {
          if (!sameOrigin(request, url)) return reply({ error: 'Forbidden origin' }, 403);
          const data = await request.json().catch(() => null);
          const title = String(data?.title || '').trim();
          const description = String(data?.description || '').trim();
          const coverUrl = String(data?.cover_url || '').trim();
          const preview1 = String(data?.preview_1_url || '').trim();
          const preview2 = String(data?.preview_2_url || '').trim();
          const preview3 = String(data?.preview_3_url || '').trim();
          const price = Number(data?.price_tsh);
          const fullVideoUrl = String(data?.full_video_url || '').trim();
          const validHttps = value => {
            try { return new URL(value).protocol === 'https:'; }
            catch { return false; }
          };
          const validStreamId = value => /^[a-f0-9]{32}$/i.test(value);
          if (!title || title.length > 200 || !description || description.length > 5000 ||
              !Number.isSafeInteger(price) || price < 1 || price > 100000000 ||
              !validHttps(coverUrl) || !validStreamId(preview1) ||
              !validStreamId(preview2) || !validStreamId(preview3) ||
              (fullVideoUrl && !validStreamId(fullVideoUrl))) {
            return reply({ error: 'Kagua jina, maelezo, bei na taarifa za video. Poster lazima iwe HTTPS URL; video ziwe Cloudflare Stream IDs za herufi/namba 32.' }, 400);
          }
          const saved = await env.DB.prepare(`
            INSERT INTO nyg_films
              (title, description, cover_url, preview_1_url, preview_2_url,
               preview_3_url, price_tsh, full_video_url, status)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'draft')
          `).bind(title, description, coverUrl, preview1, preview2, preview3, price, fullVideoUrl).run();
          return reply({ success: true, film_id: saved.meta.last_row_id }, 201);
        }

        if (path === '/api/films/admin/update' && method === 'POST') {
          if (!sameOrigin(request, url)) return reply({ error: 'Forbidden origin' }, 403);
          const data = await request.json().catch(() => null);
          const id = Number(data?.id);
          const title = String(data?.title || '').trim();
          const description = String(data?.description || '').trim();
          const coverUrl = String(data?.cover_url || '').trim();
          const preview1 = String(data?.preview_1_url || '').trim();
          const preview2 = String(data?.preview_2_url || '').trim();
          const preview3 = String(data?.preview_3_url || '').trim();
          const price = Number(data?.price_tsh);
          const fullVideoUrl = String(data?.full_video_url || '').trim();
          const validHttps = value => {
            try { return new URL(value).protocol === 'https:'; }
            catch { return false; }
          };
          const validStreamId = value => /^[a-f0-9]{32}$/i.test(value);
          if (!Number.isSafeInteger(id) || id < 1 || !title || title.length > 200 ||
              !description || description.length > 5000 ||
              !Number.isSafeInteger(price) || price < 1 || price > 100000000 ||
              !validHttps(coverUrl) || !validStreamId(preview1) ||
              !validStreamId(preview2) || !validStreamId(preview3) ||
              (fullVideoUrl && !validStreamId(fullVideoUrl))) {
            return reply({ error: 'Kagua taarifa za filamu. Poster lazima iwe HTTPS URL; video ziwe Cloudflare Stream IDs za herufi/namba 32.' }, 400);
          }
          const updated = await env.DB.prepare(`
            UPDATE nyg_films
            SET title = ?, description = ?, cover_url = ?,
                preview_1_url = ?, preview_2_url = ?, preview_3_url = ?,
                price_tsh = ?, full_video_url = ?, updated_at = datetime('now')
            WHERE id = ?
          `).bind(title, description, coverUrl, preview1, preview2, preview3, price, fullVideoUrl, id).run();
          if (!updated.meta.changes) return reply({ error: 'Filamu haijapatikana.' }, 404);
          return reply({ success: true, film_id: id });
        }

        if (path === '/api/films/admin/status' && method === 'POST') {
          if (!sameOrigin(request, url)) return reply({ error: 'Forbidden origin' }, 403);
          const data = await request.json().catch(() => null);
          const id = Number(data?.id);
          const status = String(data?.status || '');
          if (!Number.isSafeInteger(id) || id < 1 || !['draft', 'published'].includes(status)) {
            return reply({ error: 'Taarifa za hali ya filamu si sahihi.' }, 400);
          }
          if (status === 'published') {
            const film = await env.DB.prepare(`
              SELECT id, cover_url, preview_1_url, preview_2_url, preview_3_url,
                     price_tsh, full_video_url
              FROM nyg_films WHERE id = ?
            `).bind(id).first();
            if (!film) return reply({ error: 'Filamu haijapatikana.' }, 404);
            if (!film.cover_url || !film.preview_1_url || !film.preview_2_url ||
                !film.preview_3_url || !/^[a-f0-9]{32}$/i.test(film.full_video_url || '') ||
                Number(film.price_tsh) < 1) {
              return reply({ error: 'Kabla ya kuchapisha, jaza poster, Video IDs zote 3, bei na Video ID ya filamu kamili.' }, 400);
            }
          }
          const changed = await env.DB.prepare(`
            UPDATE nyg_films SET status = ?, updated_at = datetime('now')
            WHERE id = ?
          `).bind(status, id).run();
          if (!changed.meta.changes) return reply({ error: 'Filamu haijapatikana.' }, 404);
          return reply({ success: true, status });
        }

        if (path === '/api/films/admin/delete' && method === 'POST') {
          if (!sameOrigin(request, url)) return reply({ error: 'Forbidden origin' }, 403);
          const data = await request.json().catch(() => null);
          const id = Number(data?.id);
          if (!Number.isSafeInteger(id) || id < 1) return reply({ error: 'Namba ya filamu si sahihi.' }, 400);
          const deleted = await env.DB.prepare('DELETE FROM nyg_films WHERE id = ?').bind(id).run();
          if (!deleted.meta.changes) return reply({ error: 'Filamu haijapatikana.' }, 404);
          return reply({ success: true, film_id: id });
        }
      } catch (error) {
        console.error('NYG FILM admin API error:', error);
        return reply({ error: 'Hitilafu imetokea kwenye usimamizi wa NYG FILM.' }, 500);
      }
    }

    if (['/api/films/device/register','/api/films/device/challenge'].includes(path) && method==='POST') {
      if(!sameOrigin(request,url))return reply({error:'Ombi halijaruhusiwa.'},403);
      if(!env.DB)return reply({error:'Database haijaunganishwa.'},503);
      try{
       await ensureFilmDeviceSchema(env);
       const b=await request.json().catch(()=>null),code=String(b?.code||'').trim().toUpperCase();
       if(!/^NYG-[A-Z0-9]+-[A-Z0-9]{6}$/.test(code))return reply({error:'Namba ya oda si sahihi.'},400);
       const o=await env.DB.prepare('SELECT customer_phone,payment_status,paid_at,access_expires_at FROM nyg_film_orders WHERE order_code=?').bind(code).first();
       if(!o||o.payment_status!=='paid'||!o.paid_at)return reply({error:'Oda hii bado haijalipiwa.'},403);
       const paid=Date.parse(String(o.paid_at).replace(' ','T')+'Z'),end=o.access_expires_at?Date.parse(String(o.access_expires_at).replace(' ','T')+(String(o.access_expires_at).includes('Z')?'':'Z')):paid+10*86400000;
       if(!Number.isFinite(end)||Date.now()>end)return reply({error:'Muda wa kutazama umeisha. Wasiliana na NYG FILM kuongeza muda.'},410);
       if(path.endsWith('/register')){
        const j=b?.public_key;if(!j||j.kty!=='EC'||j.crv!=='P-256'||!j.x||!j.y||j.d)return reply({error:'Ufunguo wa kifaa si sahihi.'},400);
        const pub=JSON.stringify({kty:'EC',crv:'P-256',x:j.x,y:j.y,ext:true,key_ops:['verify']}),hash=await sha256Hex(pub);
        await env.DB.prepare(`INSERT INTO nyg_film_device_access(order_code,phone,device_hash,public_key,registered_at,last_verified_at,status) VALUES(?,?,?,?,datetime('now'),datetime('now'),'active')
        ON CONFLICT(order_code) DO UPDATE SET phone=excluded.phone,device_hash=excluded.device_hash,public_key=excluded.public_key,registered_at=datetime('now'),last_verified_at=datetime('now'),status='active'
        WHERE nyg_film_device_access.public_key IS NULL OR nyg_film_device_access.status!='active'`).bind(code,normalizeTzPhone(o.customer_phone)||'unknown',hash,pub).run();
        const lock=await env.DB.prepare('SELECT device_hash,status FROM nyg_film_device_access WHERE order_code=?').bind(code).first();
        if(!lock||lock.status!=='active'||lock.device_hash!==hash)return reply({error:'Oda hii tayari imefungwa kwenye simu nyingine. Wasiliana na NYG FILM kufanya Device Reset.'},409);
        return reply({success:true,registered:true});
       }
       const lock=await env.DB.prepare("SELECT status FROM nyg_film_device_access WHERE order_code=?").bind(code).first();
       if(!lock||lock.status!=='active')return reply({error:'Kifaa hakijasajiliwa.'},401);
       const now=Date.now();
       await env.DB.prepare('DELETE FROM nyg_film_device_challenges WHERE order_code=? AND (used_at IS NOT NULL OR expires_at<=?)').bind(code,now).run();
       const pending=await env.DB.prepare('SELECT COUNT(*) AS total FROM nyg_film_device_challenges WHERE order_code=? AND used_at IS NULL AND expires_at>?').bind(code,now).first();
       if(Number(pending?.total||0)>=5)return reply({error:'Kuna majaribio mengi ya uthibitisho. Subiri dakika mbili kisha jaribu tena.'},429);
       const id=crypto.randomUUID(),nonce=bytesToBase64Url(crypto.getRandomValues(new Uint8Array(32)));
       await env.DB.prepare('INSERT INTO nyg_film_device_challenges VALUES(?,?,?,?,NULL)').bind(id,code,nonce,now+120000).run();
       return reply({success:true,challenge_id:id,nonce});
      }catch(e){console.error('NYG Film device route',e);return reply({error:'Imeshindikana kusajili/kuthibitisha kifaa.'},500);}
    }
    // Legacy OTP endpoints retained for rollback only; new viewing flow does not use them.
    // NYG FILM - CUSTOMER OTP AND ONE-DEVICE ACCESS (NYG-generated OTP via eHUB SMS)
    if ((path === '/api/films/otp/send' || path === '/api/films/otp/verify') && method === 'POST') {
      if (!sameOrigin(request, url)) return reply({ error: 'Ombi halijaruhusiwa.' }, 403);
      if (!env.DB) return reply({ error: 'Database haijaunganishwa.' }, 503);
      if (!env.ADMIN_SESSION_SECRET) return reply({ error: 'Huduma ya OTP haijaandaliwa.' }, 503);
      try {
        await env.DB.prepare(`
          CREATE TABLE IF NOT EXISTS nyg_film_otp_challenges (
            order_code TEXT PRIMARY KEY,
            otp_id TEXT NOT NULL UNIQUE,
            phone TEXT NOT NULL,
            device_hash TEXT NOT NULL,
            otp_hash TEXT,
            otp_ciphertext TEXT,
            otp_iv TEXT,
            expires_at INTEGER NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0,
            locked INTEGER NOT NULL DEFAULT 0,
            created_at INTEGER NOT NULL
          )
        `).run();
        await env.DB.prepare(`
          CREATE TABLE IF NOT EXISTS nyg_film_device_access (
            order_code TEXT PRIMARY KEY,
            phone TEXT NOT NULL,
            device_hash TEXT NOT NULL,
            verified_at TEXT NOT NULL DEFAULT (datetime('now'))
          )
        `).run();

        const data = await request.json().catch(() => null);
        const orderCode = String(data?.code || '').trim().toUpperCase();
        const deviceId = String(data?.device_id || '').trim();
        if (!/^NYG-[A-Z0-9]+-[A-Z0-9]{6}$/.test(orderCode) ||
            !/^[a-f0-9-]{36}$/i.test(deviceId)) {
          return reply({ error: 'Link au utambulisho wa kifaa si sahihi.' }, 400);
        }
        const deviceHash = await sha256Hex(deviceId);
        const order = await env.DB.prepare(`
          SELECT order_code, customer_phone, payment_status, paid_at
          FROM nyg_film_orders WHERE order_code = ? LIMIT 1
        `).bind(orderCode).first();
        if (!order || order.payment_status !== 'paid' || !order.paid_at) {
          return reply({ error: 'Oda hii bado haijalipiwa au haijathibitishwa.' }, 403);
        }
        const paidAt = Date.parse(String(order.paid_at).replace(' ', 'T') + 'Z');
        if (!Number.isFinite(paidAt) || Date.now() > paidAt + 10 * 24 * 60 * 60 * 1000) {
          return reply({ error: 'Muda wa siku 10 wa kutazama filamu hii umeisha.' }, 410);
        }
        const savedPhone = normalizeTzPhone(order.customer_phone);
        if (!savedPhone) return reply({ error: 'Namba ya simu ya oda si sahihi. Wasiliana na NYG FILM.' }, 400);

        const existingDevice = await env.DB.prepare(
          'SELECT device_hash FROM nyg_film_device_access WHERE order_code = ?'
        ).bind(orderCode).first();

        if (path === '/api/films/otp/send') {
          const submittedPhone = normalizeTzPhone(data?.phone);
          if (!submittedPhone || submittedPhone !== savedPhone) {
            return reply({ error: 'Tumia namba ileile ya simu uliyoweka wakati wa kuagiza filamu.' }, 403);
          }
          if (existingDevice && existingDevice.device_hash !== deviceHash) {
            return reply({ error: 'Oda hii tayari imesajiliwa kwenye kifaa kingine. Wasiliana na NYG FILM kubadilisha kifaa.' }, 409);
          }

          const now = Date.now();
          const current = await env.DB.prepare(
            'SELECT locked, expires_at FROM nyg_film_otp_challenges WHERE order_code = ?'
          ).bind(orderCode).first();
          if (current?.locked && Number(current.expires_at) > now) {
            return reply({ error: 'OTP imefungwa baada ya majaribio matano yasiyofanikiwa. Wasiliana na NYG FILM.' }, 423);
          }

          const otp = String(crypto.getRandomValues(new Uint32Array(1))[0] % 1000000).padStart(6, '0');
          const otpId = crypto.randomUUID();
          const expiresAt = now + 5 * 60 * 1000;
          const encrypted = await encryptFilmOtp(env, otp);
          const otpHash = await filmOtpHash(orderCode, otp, env.ADMIN_SESSION_SECRET);

          await env.DB.prepare(`
            INSERT INTO nyg_film_otp_challenges
              (order_code, otp_id, phone, device_hash, otp_hash, otp_ciphertext, otp_iv,
               expires_at, attempts, locked, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?)
            ON CONFLICT(order_code) DO UPDATE SET
              otp_id = excluded.otp_id,
              phone = excluded.phone,
              device_hash = excluded.device_hash,
              otp_hash = excluded.otp_hash,
              otp_ciphertext = excluded.otp_ciphertext,
              otp_iv = excluded.otp_iv,
              expires_at = excluded.expires_at,
              attempts = 0,
              locked = 0,
              created_at = excluded.created_at
          `).bind(
            orderCode, otpId, savedPhone, deviceHash, otpHash,
            encrypted.ciphertext, encrypted.iv, expiresAt, now
          ).run();

          try {
            await ehubSmsSend(
              env,
              savedPhone,
              'NYG FILM: Nambari yako ya uthibitisho ni ' + otp +
                '. Itumie ndani ya dakika 5. Usiishirikishe na mtu.'
            );
          } catch (smsError) {
            await env.DB.prepare(
              'DELETE FROM nyg_film_otp_challenges WHERE order_code = ? AND otp_id = ?'
            ).bind(orderCode, otpId).run();
            throw smsError;
          }

          return reply({
            success: true,
            otp_id: otpId,
            expires_in: 300,
            message: 'OTP imetumwa kwa SMS kwenye namba ya oda.'
          });
        }

        const otpId = String(data?.otp_id || '').trim();
        const otpCode = String(data?.otp || '').trim();
        if (!/^[a-f0-9-]{36}$/i.test(otpId) || !/^\\d{6}$/.test(otpCode)) {
          return reply({ error: 'Weka OTP sahihi ya tarakimu sita uliyopokea kwa SMS.' }, 400);
        }

        const challenge = await env.DB.prepare(`
          SELECT otp_id, phone, device_hash, otp_hash, expires_at, attempts, locked
          FROM nyg_film_otp_challenges WHERE order_code = ?
        `).bind(orderCode).first();
        if (!challenge || challenge.otp_id !== otpId || challenge.device_hash !== deviceHash) {
          return reply({ error: 'Ombi la OTP halijapatikana. Omba nambari mpya.' }, 404);
        }
        if (challenge.locked) {
          return reply({ error: 'OTP imefungwa baada ya majaribio matano yasiyofanikiwa. Wasiliana na NYG FILM.' }, 423);
        }
        if (Number(challenge.expires_at) <= Date.now()) {
          await env.DB.prepare(
            'DELETE FROM nyg_film_otp_challenges WHERE order_code = ?'
          ).bind(orderCode).run();
          return reply({ error: 'Muda wa OTP umeisha. Omba nambari mpya.' }, 410);
        }

        const submittedHash = await filmOtpHash(orderCode, otpCode, env.ADMIN_SESSION_SECRET);
        if (!safeEqualText(submittedHash, challenge.otp_hash)) {
          const attempts = Number(challenge.attempts || 0) + 1;
          const locked = attempts >= 5 ? 1 : 0;
          await env.DB.prepare(`
            UPDATE nyg_film_otp_challenges
            SET attempts = ?, locked = ?,
                otp_hash = CASE WHEN ? = 1 THEN NULL ELSE otp_hash END,
                otp_ciphertext = CASE WHEN ? = 1 THEN NULL ELSE otp_ciphertext END,
                otp_iv = CASE WHEN ? = 1 THEN NULL ELSE otp_iv END
            WHERE order_code = ? AND otp_id = ?
          `).bind(attempts, locked, locked, locked, locked, orderCode, otpId).run();
          if (locked) {
            return reply({ error: 'Umeingiza OTP isiyo sahihi mara tano. Uthibitishaji umefungwa; wasiliana na NYG FILM.' }, 423);
          }
          return reply({
            error: 'OTP si sahihi. Umebakiza majaribio ' + (5 - attempts) + '.'
          }, 422);
        }

        const currentDevice = await env.DB.prepare(
          'SELECT device_hash FROM nyg_film_device_access WHERE order_code = ?'
        ).bind(orderCode).first();
        if (currentDevice && currentDevice.device_hash !== deviceHash) {
          return reply({ error: 'Oda hii tayari imesajiliwa kwenye kifaa kingine. Wasiliana na NYG FILM.' }, 409);
        }
        await env.DB.prepare(`
          INSERT INTO nyg_film_device_access (order_code, phone, device_hash)
          VALUES (?, ?, ?)
          ON CONFLICT(order_code) DO NOTHING
        `).bind(orderCode, savedPhone, deviceHash).run();
        const lockedDevice = await env.DB.prepare(
          'SELECT device_hash FROM nyg_film_device_access WHERE order_code = ?'
        ).bind(orderCode).first();
        if (!lockedDevice || lockedDevice.device_hash !== deviceHash) {
          return reply({ error: 'Oda hii imesajiliwa kwenye kifaa kingine.' }, 409);
        }
        await env.DB.prepare(
          'DELETE FROM nyg_film_otp_challenges WHERE order_code = ?'
        ).bind(orderCode).run();
        return reply({
          success: true,
          verified: true,
          message: 'Namba imethibitishwa. Kifaa hiki kimesajiliwa.'
        });
      } catch (error) {
        console.error('NYG Film OTP error:', error);
        return reply({ error: error.message || 'Imeshindikana kuthibitisha namba. Jaribu tena.' }, error.status || 500);
      }
    }

    // NYG FILM - CUSTOMER ORDERS (manual payment confirmation)
    if (path === '/api/films/orders' && method === 'POST') {
      if (!sameOrigin(request, url)) return reply({ error: 'Ombi halijakubaliwa.' }, 403);
      if (!env.DB) return reply({ error: 'Database haijaunganishwa.' }, 503);
      try {
        await env.DB.prepare(`
          CREATE TABLE IF NOT EXISTS nyg_film_orders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            order_code TEXT NOT NULL UNIQUE,
            film_id INTEGER NOT NULL,
            film_title TEXT NOT NULL,
            customer_name TEXT NOT NULL,
            customer_phone TEXT NOT NULL,
            amount_tsh INTEGER NOT NULL,
            payment_status TEXT NOT NULL DEFAULT 'pending',
            premium_link TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            paid_at TEXT
          )
        `).run();
        const data = await request.json().catch(() => null);
        const filmId = Number(data?.film_id);
        const customerName = String(data?.customer_name || '').trim();
        const customerPhone = String(data?.customer_phone || '').trim();
        if (!Number.isSafeInteger(filmId) || filmId < 1 ||
            customerName.length < 2 || customerName.length > 120 ||
            !/^\+?[0-9\s()-]{9,20}$/.test(customerPhone)) {
          return reply({ error: 'Jaza jina na namba sahihi ya simu.' }, 400);
        }
        await env.DB.prepare(`CREATE TABLE IF NOT EXISTS nyg_film_seasons (
          film_id INTEGER PRIMARY KEY,
          release_status TEXT NOT NULL DEFAULT 'in_production',
          updated_at TEXT NOT NULL DEFAULT (datetime('now'))
        )`).run();
        const film = await env.DB.prepare(`
          SELECT f.id, f.title, f.price_tsh, COALESCE(s.release_status, 'in_production') AS release_status
          FROM nyg_films f
          LEFT JOIN nyg_film_seasons s ON s.film_id = f.id
          WHERE f.id = ? AND f.status = 'published'
        `).bind(filmId).first();
        if (!film) return reply({ error: 'Filamu haipatikani kwa sasa.' }, 404);
        const orderCode = 'NYG-' + Date.now().toString(36).toUpperCase() +
          '-' + crypto.randomUUID().slice(0, 6).toUpperCase();
        const saved = await env.DB.prepare(`
          INSERT INTO nyg_film_orders
            (order_code, film_id, film_title, customer_name, customer_phone, amount_tsh)
          VALUES (?, ?, ?, ?, ?, ?)
        `).bind(orderCode, film.id, film.title, customerName, customerPhone, film.price_tsh).run();
        return reply({
          success: true,
          order_id: saved.meta.last_row_id,
          order_code: orderCode,
          film_title: film.title,
          amount_tsh: film.price_tsh,
          whatsapp_url: 'https://wa.me/255622436677?text=' +
            encodeURIComponent('Habari NYG FILM, nimeweka oda ' + orderCode +
              ' ya filamu ' + film.title + '. Jina: ' + customerName +
              '. Namba yangu: ' + customerPhone + '. Naomba maelekezo ya malipo.')
        }, 201);
      } catch (error) {
        console.error('NYG Film order create error:', error);
        return reply({ error: 'Oda haikuweza kuhifadhiwa. Jaribu tena.' }, 500);
      }
    }

    // NYG FILM - CUSTOMER PLAYBACK: season episode list and private per-episode playback
    if (path === '/api/films/watch' && method === 'GET') {
      if (!env.DB) return reply({ error: 'Database haijaunganishwa.' }, 503);
      const orderCode = String(url.searchParams.get('code') || '').trim().toUpperCase();
      if (!/^NYG-[A-Z0-9]+-[A-Z0-9]{6}$/.test(orderCode)) {
        return reply({ error: 'Link ya kutazama si sahihi.' }, 400);
      }
      try {
        await env.DB.prepare(`CREATE TABLE IF NOT EXISTS nyg_film_episodes (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          film_id INTEGER NOT NULL,
          episode_number INTEGER NOT NULL,
          title TEXT NOT NULL,
          video_id TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'published',
          created_at TEXT NOT NULL DEFAULT (datetime('now')),
          updated_at TEXT NOT NULL DEFAULT (datetime('now')),
          UNIQUE(film_id, episode_number)
        )`).run();
        await ensureFilmDeviceSchema(env);
        const order = await env.DB.prepare(`
          SELECT o.order_code, o.film_id, o.payment_status, o.paid_at, o.access_expires_at,
                 f.full_video_url, f.title
          FROM nyg_film_orders o
          JOIN nyg_films f ON f.id = o.film_id
          WHERE o.order_code = ?
          LIMIT 1
        `).bind(orderCode).first();
        if (!order || order.payment_status !== 'paid' || !order.paid_at) {
          return reply({ error: 'Oda hii bado haijalipiwa au haijathibitishwa.' }, 403);
        }
        const paidAt = Date.parse(String(order.paid_at).replace(' ', 'T') + 'Z');
        const accessEndsAt = order.access_expires_at ? Date.parse(String(order.access_expires_at).replace(' ', 'T') + (String(order.access_expires_at).includes('Z') ? '' : 'Z')) : paidAt + 10 * 24 * 60 * 60 * 1000;
        if (!Number.isFinite(paidAt) || !Number.isFinite(accessEndsAt) || Date.now() > accessEndsAt) {
          return reply({ error: 'Muda wa kutazama filamu hii umeisha. Wasiliana na NYG FILM kuongeza muda.' }, 410);
        }
        await env.DB.prepare(`CREATE TABLE IF NOT EXISTS nyg_film_device_access (
          order_code TEXT PRIMARY KEY,
          phone TEXT NOT NULL,
          device_hash TEXT NOT NULL,
          verified_at TEXT NOT NULL DEFAULT (datetime('now'))
        )`).run();
        const deviceAccess = await env.DB.prepare("SELECT public_key,status FROM nyg_film_device_access WHERE order_code=?").bind(orderCode).first();
        if(!deviceAccess||deviceAccess.status!=='active'||!deviceAccess.public_key)return reply({error:'Sajili kifaa hiki ili kuanza kutazama.',device_registration_required:true},401);
        const proof=await verifyFilmDeviceSignature(env,orderCode,request);
        if(!proof.ok)return reply({error:proof.error,device_auth_required:true},proof.status);
        await env.DB.prepare(`INSERT OR IGNORE INTO nyg_film_episodes
          (film_id, episode_number, title, video_id, status)
          SELECT id, 1, 'EPISODE 01', full_video_url, 'published'
          FROM nyg_films WHERE id = ? AND length(full_video_url) = 32`).bind(order.film_id).run();

        const episodeId = url.searchParams.get('episode_id');
        if (!episodeId) {
          const result = await env.DB.prepare(`
            SELECT id, episode_number, title,
                   'https://customer-lp8uxmrb4fg8a1qi.cloudflarestream.com/' ||
                   video_id || '/thumbnails/thumbnail.jpg' AS thumbnail_url
            FROM nyg_film_episodes
            WHERE film_id = ? AND status = 'published'
            ORDER BY episode_number ASC
          `).bind(order.film_id).all();
          return reply({
            success: true,
            title: order.title,
            episodes: result.results || [],
            access_expires_at: new Date(accessEndsAt).toISOString()
          });
        }

        const selectedEpisodeId = Number(episodeId);
        if (!Number.isSafeInteger(selectedEpisodeId) || selectedEpisodeId < 1) {
          return reply({ error: 'Episode haijachaguliwa vizuri.' }, 400);
        }
        const episode = await env.DB.prepare(`
          SELECT id, title, video_id FROM nyg_film_episodes
          WHERE id = ? AND film_id = ? AND status = 'published'
        `).bind(selectedEpisodeId, order.film_id).first();
        if (!episode) return reply({ error: 'Episode hii haipatikani.' }, 404);
        const videoId = String(episode.video_id || '').trim();
        if (!/^[a-f0-9]{32}$/i.test(videoId)) {
          return reply({ error: 'Video ID ya episode hii si sahihi.' }, 503);
        }
        const cfAccountId = env.CF_ACCOUNT_ID || 'a474a3c4720e5c245ddd46716d42e679';
        const cfStreamToken = env.NYG_FILM_STREAM_TOKEN || env.CF_STREAM_API_TOKEN;
        if (!cfStreamToken) {
          return reply({ error: 'Huduma ya playback haijakamilishwa. Wasiliana na NYG FILM.' }, 503);
        }
        const tokenResponse = await fetch(
          'https://api.cloudflare.com/client/v4/accounts/' +
            encodeURIComponent(cfAccountId) + '/stream/' +
            encodeURIComponent(videoId) + '/token',
          {
            method: 'POST',
            headers: {
              'Authorization': 'Bearer ' + cfStreamToken,
              'Content-Type': 'application/json'
            },
            body: JSON.stringify({
              exp: Math.min(Math.floor(Date.now() / 1000) + 15 * 60,
                Math.floor(accessEndsAt / 1000)),
              downloadable: false
            })
          }
        );
        const tokenData = await tokenResponse.json().catch(() => ({}));
        const playbackToken = tokenData?.result?.token;
        if (!tokenResponse.ok || tokenData.success !== true || !playbackToken) {
          console.error('NYG Film Stream token error:', tokenData?.errors || tokenResponse.status);
          return reply({ error: 'Imeshindikana kuanzisha video. Jaribu tena baadaye.' }, 502);
        }
        return reply({
          success: true,
          title: episode.title,
          iframe_url: 'https://customer-lp8uxmrb4fg8a1qi.cloudflarestream.com/' +
            encodeURIComponent(playbackToken) + '/iframe',
          access_expires_at: new Date(accessEndsAt).toISOString()
        });
      } catch (error) {
        console.error('NYG Film playback error:', error);
        return reply({ error: 'Imeshindikana kufungua filamu.' }, 500);
      }
    }

    const filmOrderAdminPaths = [
      '/api/films/admin/orders',
      '/api/films/admin/order-status',
      '/api/films/admin/manual-order',
      '/api/films/admin/extend-access',
      '/api/films/admin/device-reset'
    ];
    if (filmOrderAdminPaths.includes(path)) {
      if (!(await sessionValid(request, env))) {
        return reply({ error: 'Tafadhali ingia kama admin.' }, 401);
      }
      if (!env.DB) return reply({ error: 'Database haijaunganishwa.' }, 503);
      try {
        await env.DB.prepare(`
          CREATE TABLE IF NOT EXISTS nyg_film_orders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            order_code TEXT NOT NULL UNIQUE,
            film_id INTEGER NOT NULL,
            film_title TEXT NOT NULL,
            customer_name TEXT NOT NULL,
            customer_phone TEXT NOT NULL,
            amount_tsh INTEGER NOT NULL,
            payment_status TEXT NOT NULL DEFAULT 'pending',
            premium_link TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            paid_at TEXT
          )
        `).run();
        await ensureFilmDeviceSchema(env);
        const orderColumns = await env.DB.prepare('PRAGMA table_info(nyg_film_orders)').all();
        const existingOrderColumns = new Set((orderColumns.results || []).map(column => column.name));
        for (const [column, definition] of [
          ['source', "TEXT NOT NULL DEFAULT 'website'"],
          ['payment_reference', 'TEXT'],
          ['created_by', 'TEXT']
        ]) {
          if (!existingOrderColumns.has(column)) {
            await env.DB.prepare('ALTER TABLE nyg_film_orders ADD COLUMN ' + column + ' ' + definition).run();
          }
        }
        await env.DB.prepare("CREATE TABLE IF NOT EXISTS nyg_film_device_reset_log(id INTEGER PRIMARY KEY AUTOINCREMENT,order_code TEXT NOT NULL,action TEXT NOT NULL,admin_note TEXT,created_at TEXT NOT NULL DEFAULT (datetime('now')))").run();
        if (path === '/api/films/admin/orders' && method === 'GET') {
          const q=String(url.searchParams.get('q')||'').trim().slice(0,120);
          const view=String(url.searchParams.get('view')||'recent');
          const searchLike='%'+q+'%';
          let where='1=1';
          if(view==='expired') where="o.payment_status='paid' AND COALESCE(o.access_expires_at, datetime(o.paid_at, '+10 days')) <= datetime('now')";
          else if(view==='pending') where="o.payment_status='pending'";
          else if(view==='archive') where="(o.created_at <= datetime('now','-30 days') OR (o.payment_status='paid' AND COALESCE(o.access_expires_at, datetime(o.paid_at, '+10 days')) <= datetime('now')))";
          else if(view==='recent') where="o.created_at > datetime('now','-30 days')";
          const result = await env.DB.prepare(`
            SELECT o.id, o.order_code, o.film_id, o.film_title, o.customer_name,
                   o.customer_phone, o.amount_tsh, o.payment_status, o.premium_link,
                   o.created_at, o.paid_at, o.access_expires_at, o.source, o.payment_reference, f.full_video_url
            FROM nyg_film_orders o
            LEFT JOIN nyg_films f ON f.id = o.film_id
            WHERE ${where}
              AND (?='' OR o.order_code LIKE ? OR o.customer_name LIKE ? OR o.customer_phone LIKE ?)
            ORDER BY o.id DESC LIMIT 500
          `).bind(q,searchLike,searchLike,searchLike).all();
          const orders=result.results||[];
          const devices=await env.DB.prepare('SELECT order_code,registered_at,last_verified_at,status FROM nyg_film_device_access').all().catch(()=>({results:[]}));
          const byCode=new Map((devices.results||[]).map(x=>[x.order_code,x]));
          for(const o of orders){const d=byCode.get(o.order_code);o.device_status=d?.status==='active'&&d?.registered_at?'locked':'not_registered';o.device_registered_at=d?.registered_at||null;o.device_last_verified_at=d?.last_verified_at||null;o.access_expires_at=o.access_expires_at||(o.paid_at?new Date(Date.parse(String(o.paid_at).replace(' ','T')+'Z')+10*86400000).toISOString():null);o.access_state=o.payment_status!=='paid'?'pending':(o.access_expires_at&&Date.parse(o.access_expires_at)<=Date.now()?'expired':'active');}
          return reply({ success: true, orders, view, query:q, limit:500 });
        }
        if(path==='/api/films/admin/manual-order'&&method==='POST'){
          if(!sameOrigin(request,url))return reply({error:'Ombi halijaruhusiwa.'},403);
          const b=await request.json().catch(()=>null),filmId=Number(b?.film_id),name=String(b?.customer_name||'').trim(),phone=String(b?.customer_phone||'').trim(),amount=Number(b?.amount_tsh),source=String(b?.source||''),reference=String(b?.payment_reference||'').trim(),days=Number(b?.access_days||10);
          if(!Number.isSafeInteger(filmId)||filmId<1||name.length<2||name.length>120||!/^\+?[0-9\s()-]{9,20}$/.test(phone)||!Number.isSafeInteger(amount)||amount<1||!['whatsapp','facebook','direct'].includes(source)||reference.length>120||!Number.isInteger(days)||days<1||days>90)return reply({error:'Kagua taarifa zote za oda.'},400);
          const film=await env.DB.prepare("SELECT id,title,full_video_url FROM nyg_films WHERE id=? AND status='published'").bind(filmId).first();
          if(!film||!/^[a-f0-9]{32}$/i.test(String(film.full_video_url||'')))return reply({error:'Filamu haijachapishwa au video yake haijawekwa.'},400);
          const code='NYG-'+Date.now().toString(36).toUpperCase()+'-'+crypto.randomUUID().slice(0,6).toUpperCase(),expires=new Date(Date.now()+days*86400000).toISOString();
          await env.DB.prepare("INSERT INTO nyg_film_orders(order_code,film_id,film_title,customer_name,customer_phone,amount_tsh,payment_status,created_at,paid_at,access_expires_at,source,payment_reference,created_by) VALUES(?,?,?,?,?,?,'paid',datetime('now'),datetime('now'),?,?,?,'CENTRAL_ADMIN')").bind(code,film.id,film.title,name,phone,amount,expires,source,reference||null).run();
          const link='https://nygmusichub.com/nyg-film-watch.html?code='+encodeURIComponent(code),digits=phone.replace(/[^0-9]/g,''),wa=digits.startsWith('0')?'255'+digits.slice(1):digits;
          return reply({success:true,order_code:code,watch_url:link,access_expires_at:expires,whatsapp_url:'https://wa.me/'+wa+'?text='+encodeURIComponent('Habari '+name+', malipo yako ya '+film.title+' yamethibitishwa. Tazama filamu ndani ya siku '+days+' kupitia link hii: '+link)},201);
        }
        if(path==='/api/films/admin/extend-access'&&method==='POST'){
          if(!sameOrigin(request,url))return reply({error:'Ombi halijaruhusiwa.'},403);
          const b=await request.json().catch(()=>null),id=Number(b?.id),days=Number(b?.days),note=String(b?.note||'').trim();
          if(!Number.isSafeInteger(id)||id<1||!Number.isInteger(days)||days<1||days>90||note.length>300)return reply({error:'Kagua oda na siku za kuongeza.'},400);
          const o=await env.DB.prepare('SELECT order_code,paid_at,access_expires_at,payment_status FROM nyg_film_orders WHERE id=?').bind(id).first();
          if(!o||o.payment_status!=='paid')return reply({error:'Oda haijathibitishwa kuwa imelipwa.'},404);
          const prev=o.access_expires_at?Date.parse(String(o.access_expires_at).replace(' ','T')+(String(o.access_expires_at).includes('Z')?'':'Z')):Date.parse(String(o.paid_at).replace(' ','T')+'Z')+10*86400000;
          const next=new Date(Math.max(Date.now(),Number.isFinite(prev)?prev:Date.now())+days*86400000).toISOString();
          await env.DB.prepare('UPDATE nyg_film_orders SET access_expires_at=? WHERE id=?').bind(next,id).run();
          await env.DB.prepare("INSERT INTO nyg_film_device_reset_log(order_code,action,admin_note) VALUES(?,'access_extended',?)").bind(o.order_code,note||('Extension '+days+' days')).run();
          return reply({success:true,access_expires_at:next});
        }
        if(path==='/api/films/admin/device-reset'&&method==='POST'){
          if(!sameOrigin(request,url))return reply({error:'Ombi halijaruhusiwa.'},403);
          const b=await request.json().catch(()=>null),id=Number(b?.id),note=String(b?.note||'').trim();
          if(!Number.isSafeInteger(id)||id<1||note.length<3||note.length>300)return reply({error:'Weka oda na sababu ya Device Reset.'},400);
          const o=await env.DB.prepare('SELECT order_code FROM nyg_film_orders WHERE id=?').bind(id).first();if(!o)return reply({error:'Oda haijapatikana.'},404);
          await env.DB.prepare('DELETE FROM nyg_film_device_access WHERE order_code=?').bind(o.order_code).run();
          await env.DB.prepare('DELETE FROM nyg_film_device_challenges WHERE order_code=?').bind(o.order_code).run().catch(()=>{});
          await env.DB.prepare("INSERT INTO nyg_film_device_reset_log(order_code,action,admin_note) VALUES(?,'device_reset',?)").bind(o.order_code,note).run();
          return reply({success:true});
        }
        if (path === '/api/films/admin/order-status' && method === 'POST') {
          if (!sameOrigin(request, url)) return reply({ error: 'Forbidden origin' }, 403);
          const data = await request.json().catch(() => null);
          const id = Number(data?.id);
          const status = String(data?.payment_status || '');
          if (!Number.isSafeInteger(id) || id < 1 ||
              !['pending', 'paid'].includes(status)) {
            return reply({ error: 'Taarifa za oda si sahihi.' }, 400);
          }
          await env.DB.prepare(`CREATE TABLE IF NOT EXISTS nyg_film_seasons (
            film_id INTEGER PRIMARY KEY,
            release_status TEXT NOT NULL DEFAULT 'in_production',
            updated_at TEXT NOT NULL DEFAULT (datetime('now'))
          )`).run();
          const order = await env.DB.prepare(`
            SELECT o.id, o.order_code, o.film_title, o.customer_name,
                   o.customer_phone, o.payment_status, f.full_video_url,
                   COALESCE(s.release_status, 'in_production') AS release_status
            FROM nyg_film_orders o
            LEFT JOIN nyg_films f ON f.id = o.film_id
            LEFT JOIN nyg_film_seasons s ON s.film_id = o.film_id
            WHERE o.id = ?
          `).bind(id).first();
          if (!order) return reply({ error: 'Oda haijapatikana.' }, 404);
          let watchUrl = null;
          if (status === 'paid') {
            if (!/^[a-f0-9]{32}$/i.test(String(order.full_video_url || ''))) {
              return reply({ error: 'Video ID ya filamu hii haijawekwa. Rekebisha filamu kwanza.' }, 400);
            }
            watchUrl = 'https://nygmusichub.com/nyg-film-watch.html?code=' +
              encodeURIComponent(order.order_code);
          }
          const changed = await env.DB.prepare(`
            UPDATE nyg_film_orders
            SET payment_status = ?,
                premium_link = CASE WHEN ? = 'paid' THEN ? ELSE NULL END,
                paid_at = CASE WHEN ? = 'paid' THEN datetime('now') ELSE NULL END,
                access_expires_at = CASE WHEN ? = 'paid' THEN datetime('now', '+10 days') ELSE NULL END
            WHERE id = ?
          `).bind(status, status, watchUrl, status, status, id).run();
          if (!changed.meta.changes) return reply({ error: 'Oda haijapatikana.' }, 404);
          const phone = String(order.customer_phone || '').replace(/[^0-9]/g, '');
          const waPhone = phone.startsWith('0') ? '255' + phone.slice(1) : phone;
          const message = 'Habari ' + order.customer_name + ', malipo ya oda ' +
            order.order_code + ' ya filamu ' + order.film_title +
            ' yamethibitishwa. Unaweza kutazama filamu yako ndani ya siku 10 kupitia link hii: ' + watchUrl;
          return reply({
            success: true,
            payment_status: status,
            watch_url: watchUrl,
            whatsapp_url: status === 'paid'
              ? 'https://wa.me/' + waPhone + '?text=' + encodeURIComponent(message)
              : null
          });
        }
      } catch (error) {
        console.error('NYG Film orders admin error:', error);
        return reply({ error: 'Imeshindikana kusoma au kusasisha oda.' }, 500);
      }
    }

    // NYG JOBS - ADMIN LIST
    if (path === '/api/jobs/admin/list' && method === 'GET') {
      if (!env.JOBS_DB) {
        return reply({ error: 'Jobs database haijaunganishwa.' }, 503);
      }

      try {
        const result = await env.JOBS_DB.prepare(`
          SELECT id, title, company, location, description,
                 requirements, application_link, contact_email,
                 deadline, status, created_at, updated_at
          FROM jobs
          ORDER BY id DESC
          LIMIT 100
        `).all();

        return reply({
          success: true,
          jobs: result.results || []
        });
      } catch (error) {
        console.error('NYG Jobs admin list error:', error);
        return reply({
          error: 'Imeshindikana kusoma orodha ya matangazo.'
        }, 500);
      }
    }

    // NYG JOBS - ADMIN CREATE JOB
    if (path === '/api/jobs/admin/create' && method === 'POST') {
      if (!env.JOBS_DB) {
        return reply({ error: 'Jobs database haijaunganishwa.' }, 503);
      }

      try {
        const data = await request.json();

        const title = String(data.title || '').trim();
        const company = String(data.company || '').trim();
        const location = String(data.location || '').trim();
        const description = String(data.description || '').trim();
        const requirements = String(data.requirements || '').trim();
        const applicationLink = String(data.application_link || '').trim();
        const contactEmail = String(data.contact_email || '').trim();
        const deadline = String(data.deadline || '').trim();

        if (!title || !company || !description) {
          return reply({
            error: 'Jina la kazi, kampuni na maelezo vinahitajika.'
          }, 400);
        }

        if (title.length > 200 || company.length > 200 ||
            description.length > 10000) {
          return reply({ error: 'Maandishi yamezidi kiwango.' }, 400);
        }

        if (applicationLink) {
          try {
            const link = new URL(applicationLink);
            if (!['https:', 'http:'].includes(link.protocol)) {
              throw new Error('Invalid protocol');
            }
          } catch {
            return reply({ error: 'Link ya maombi si sahihi.' }, 400);
          }
        }

        if (contactEmail &&
            !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(contactEmail)) {
          return reply({ error: 'Email si sahihi.' }, 400);
        }

        const result = await env.JOBS_DB.prepare(`
          INSERT INTO jobs (
            title, company, location, description,
            requirements, application_link, contact_email,
            deadline, status, created_at, updated_at
          )
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'draft',
                  datetime('now'), datetime('now'))
        `).bind(
          title, company, location || null, description,
          requirements || null, applicationLink || null,
          contactEmail || null, deadline || null
        ).run();

        return reply({
          success: true,
          job_id: result.meta.last_row_id,
          message: 'Tangazo limehifadhiwa kama draft.'
        }, 201);

      } catch (error) {
        console.error('NYG Jobs create error:', error);
        return reply({
          error: 'Imeshindikana kuhifadhi tangazo.'
        }, 500);
      }
    }

     
    // NYG JOBS - ADMIN UPDATE JOB
    if (path === '/api/jobs/admin/update' && method === 'POST') {
      if (!env.JOBS_DB) {
        return reply({ error: 'Jobs database haijaunganishwa.' }, 503);
      }

      try {
        const data = await request.json();
        const id = Number(data.id);
        const title = String(data.title || '').trim();
        const company = String(data.company || '').trim();
        const location = String(data.location || '').trim();
        const description = String(data.description || '').trim();
        const requirements = String(data.requirements || '').trim();
        const applicationLink = String(data.application_link || '').trim();
        const contactEmail = String(data.contact_email || '').trim();
        const deadline = String(data.deadline || '').trim();

        if (!Number.isSafeInteger(id) || id < 1) {
          return reply({ error: 'Namba ya tangazo si sahihi.' }, 400);
        }

        if (!title || !company || !description) {
          return reply({ error: 'Jina la kazi, kampuni na maelezo vinahitajika.' }, 400);
        }

        if (title.length > 200 || company.length > 200 ||
            description.length > 10000) {
          return reply({ error: 'Maandishi yamezidi kiwango.' }, 400);
        }

        if (applicationLink) {
          try {
            const link = new URL(applicationLink);
            if (!['https:', 'http:'].includes(link.protocol)) {
              throw new Error('Invalid protocol');
            }
          } catch {
            return reply({ error: 'Link ya maombi si sahihi.' }, 400);
          }
        }

        if (contactEmail &&
            !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(contactEmail)) {
          return reply({ error: 'Email si sahihi.' }, 400);
        }

        const existing = await env.JOBS_DB.prepare(
          'SELECT id FROM jobs WHERE id = ?'
        ).bind(id).first();

        if (!existing) {
          return reply({ error: 'Tangazo halijapatikana.' }, 404);
        }

        await env.JOBS_DB.prepare(`
          UPDATE jobs SET
            title = ?,
            company = ?,
            location = ?,
            description = ?,
            requirements = ?,
            application_link = ?,
            contact_email = ?,
            deadline = ?,
            updated_at = datetime('now')
          WHERE id = ?
        `).bind(
          title, company, location || null, description,
          requirements || null, applicationLink || null,
          contactEmail || null, deadline || null, id
        ).run();

        return reply({
          success: true,
          job_id: id,
          message: 'Tangazo limehaririwa kwa mafanikio.'
        });

      } catch (error) {
        console.error('NYG Jobs update error:', error);
        return reply({ error: 'Imeshindikana kuhariri tangazo.' }, 500);
      }
    }
 

    // NYG JOBS - ADMIN DELETE JOB
    if (path === '/api/jobs/admin/delete' && method === 'POST') {
      if (!env.JOBS_DB) {
        return reply({ error: 'Jobs database haijaunganishwa.' }, 503);
      }

      try {
        const data = await request.json();
        const id = Number(data.id);

        if (!Number.isSafeInteger(id) || id < 1) {
          return reply({ error: 'Namba ya tangazo si sahihi.' }, 400);
        }

        const existing = await env.JOBS_DB.prepare(
          'SELECT id FROM jobs WHERE id = ?'
        ).bind(id).first();

        if (!existing) {
          return reply({ error: 'Tangazo halijapatikana.' }, 404);
        }

        await env.JOBS_DB.prepare(
          'DELETE FROM jobs WHERE id = ?'
        ).bind(id).run();

        return reply({
          success: true,
          job_id: id,
          message: 'Tangazo limefutwa kwa mafanikio.'
        });

      } catch (error) {
        console.error('NYG Jobs delete error:', error);
        return reply({
          error: 'Imeshindikana kufuta tangazo.'
        }, 500);
      }
    }

    // NYG JOBS - ADMIN PUBLISH / UNPUBLISH
    if (path === '/api/jobs/admin/status' && method === 'POST') {
      if (!env.JOBS_DB) {
        return reply({ error: 'Jobs database haijaunganishwa.' }, 503);
      }

      try {
        const data = await request.json();
        const id = Number(data.id);
        const status = String(data.status || '').trim();

        if (!Number.isSafeInteger(id) || id < 1) {
          return reply({ error: 'Namba ya tangazo si sahihi.' }, 400);
        }

        if (!['draft', 'published'].includes(status)) {
          return reply({ error: 'Hali ya tangazo si sahihi.' }, 400);
        }

        const existing = await env.JOBS_DB.prepare(
          'SELECT id FROM jobs WHERE id = ?'
        ).bind(id).first();

        if (!existing) {
          return reply({ error: 'Tangazo halijapatikana.' }, 404);
        }

        await env.JOBS_DB.prepare(`
          UPDATE jobs
          SET status = ?,
              published_at = CASE
                WHEN ? = 'published' THEN datetime('now')
                ELSE NULL
              END,
              updated_at = datetime('now')
          WHERE id = ?
        `).bind(status, status, id).run();

        return reply({
          success: true,
          job_id: id,
          status,
          message: status === 'published'
            ? 'Tangazo limechapishwa kwa mafanikio.'
            : 'Tangazo limerudishwa kwenye Draft.'
        });

      } catch (error) {
        console.error('NYG Jobs status error:', error);
        return reply({
          error: 'Imeshindikana kubadilisha hali ya tangazo.'
        }, 500);
      }
    }

  // NYG SHUHUDA - ADMIN AUDIO UPLOAD
if (path === '/api/testimonies/admin/upload' &&
    method === 'POST') {

  if (!env.TESTIMONIES_DB || !env.TESTIMONIES_BUCKET) {
    return reply({
      error: 'Database au Audio Storage haijaunganishwa.'
    }, 503);
  }

  const maxSize = 25 * 1024 * 1024;
  const length = Number(
    request.headers.get('content-length') || 0
  );

  if (length > maxSize + 10000) {
    return reply({ error: 'Audio imezidi MB 25.' }, 413);
  }

  const form = await request.formData().catch(() => null);

  if (!form) {
    return reply({ error: 'Fomu si sahihi.' }, 400);
  }

  const name = String(form.get('witness_name') || '').trim();
  const description = String(
    form.get('testimony_text') || ''
  ).trim();

  const file = form.get('audio');

  if (!name || name.length > 100 ||
      !description || description.length > 1000 ||
      !file || typeof file.arrayBuffer !== 'function') {
    return reply({
      error: 'Weka jina, maelezo na audio ya shuhuda.'
    }, 400);
  }

  const formats = {
    'audio/mpeg': 'mp3',
    'audio/mp4': 'm4a',
    'audio/wav': 'wav',
    'audio/x-wav': 'wav',
    'audio/ogg': 'ogg',
    'audio/webm': 'webm'
  };

  const type = file.type.toLowerCase();
  const extension = formats[type];

  if (!extension) {
    return reply({
      error: 'Tumia MP3, M4A, WAV, OGG au WebM.'
    }, 415);
  }

  if (file.size === 0 || file.size > maxSize) {
    return reply({
      error: 'Audio iwe na ukubwa usiozidi MB 25.'
    }, 413);
  }

  const audio = await file.arrayBuffer();

  if (audio.byteLength > maxSize) {
    return reply({ error: 'Audio imezidi MB 25.' }, 413);
  }

  const key = `testimonies/${crypto.randomUUID()}.${extension}`;

  try {
    await env.TESTIMONIES_BUCKET.put(key, audio, {
      httpMetadata: { contentType: type }
    });

    const result = await env.TESTIMONIES_DB.prepare(`
      INSERT INTO nyg_testimonies
      (witness_name, testimony_text, audio_key, status)
      VALUES (?, ?, ?, 'approved')
    `).bind(name, description, key).run();

    return reply({
      success: true,
      id: result.meta?.last_row_id,
      message: 'Audio ya shuhuda imehifadhiwa.'
    }, 201);

  } catch (error) {
    console.error('NYG testimony upload:', error);

    await env.TESTIMONIES_BUCKET.delete(key).catch(
      cleanupError => console.error(
        'Audio cleanup failed:', cleanupError
      )
    );

    return reply({
      error: 'Imeshindikana kuhifadhi shuhuda.'
    }, 500);
  }
}    
// NYG SHUHUDA - ADMIN DELETE COMMENT  
if (path === '/api/testimonies/admin/delete-comment' &&
    method === 'POST') {

  if (!sameOrigin(request, url)) {
    return reply({ error: 'Forbidden origin' }, 403);
  }

  if (!env.TESTIMONIES_DB) {
    return reply({ error: 'Database haijaunganishwa.' }, 503);
  }

  const body = await request.json().catch(() => null);
  const commentId = body?.comment_id;

  if (!Number.isSafeInteger(commentId) || commentId < 1) {
    return reply({ error: 'Comment ID si sahihi.' }, 400);
  }

  try {
    const result = await env.TESTIMONIES_DB.prepare(
      'DELETE FROM nyg_testimony_group_comments WHERE id = ?'
    ).bind(commentId).run();

    if (result.meta?.changes !== 1) {
      return reply({ error: 'Comment haijapatikana.' }, 404);
    }

    return reply({
      success: true,
      message: 'Comment imefutwa.'
    });

  } catch (error) {
    console.error('NYG testimony delete error', error);
    return reply({ error: 'Imeshindikana kufuta comment.' }, 500);
  }
}
      
    
      // CLICKPESA TEST
      if (path === '/api/clickpesa/test' && method === 'POST') {
        try {
          const response = await fetch(
            'https://api.clickpesa.com/third-parties/generate-token',
            {
              method: 'POST',
              headers: {
                'api-key': env.CLICKPESA_API_KEY,
                'client-id': env.CLICKPESA_CLIENT_ID
              }
            }
          );

          return reply({
            authenticated: response.ok,
            status: response.status
          });

        } catch (error) {
          return reply({
            authenticated: false,
            error: 'ClickPesa haijafikiwa'
          }, 502);
        }
      }

      // ADMIN STATUS
      if (path === '/api/admin/status' && method === 'GET') {
        return reply({
          aiConfigured: Boolean(env.ELEVENLABS_API_KEY)
        });
      }

      // MUSIC HISTORY
      if (path === '/api/music/history' && method === 'GET') {
        const listed = await env.MUSIC_BUCKET.list({
          prefix: 'generated/',
          limit: 50
        });

        const items = listed.objects
          .sort((a, b) => new Date(b.uploaded) - new Date(a.uploaded))
          .map(object => ({
            key: object.key,
            id: object.key.replace(/^generated\//, '').replace(/\.mp3$/i, ''),
            created: object.uploaded,
            size: object.size,
            url: `/music/${encodeURIComponent(object.key)}`
          }));

        return reply({ items });
      }

      // HUMMING UPLOAD
      if (path === '/api/humming/upload' && method === 'POST') {
        const type = (request.headers.get('content-type') || '')
          .split(';')[0].toLowerCase();

        const allowed = new Map([
          ['audio/webm', 'webm'],
          ['audio/ogg', 'ogg'],
          ['audio/mp4', 'm4a'],
          ['audio/mpeg', 'mp3'],
          ['audio/wav', 'wav'],
          ['audio/x-wav', 'wav']
        ]);

        if (!allowed.has(type)) {
          return reply({ error: 'Tuma audio ya WebM, OGG, M4A, MP3 au WAV.' }, 415);
        }

        const length = Number(request.headers.get('content-length') || 0);

        if (length > 15 * 1024 * 1024) {
          return reply({ error: 'Recording imezidi MB 15.' }, 413);
        }

        const audio = await request.arrayBuffer();

        if (audio.byteLength > 15 * 1024 * 1024) {
          return reply({ error: 'Recording imezidi MB 15.' }, 413);
        }

        const id = crypto.randomUUID();
        const key = `references/${id}.${allowed.get(type)}`;

        await env.MUSIC_BUCKET.put(key, audio, {
          httpMetadata: { contentType: type }
        });

        return reply({
          id,
          url: `/music/${encodeURIComponent(key)}`
        });
      }

      // AI MUSIC GENERATION
      if (path === '/api/music/generate' && method === 'POST') {
        if (!env.ELEVENLABS_API_KEY) {
          return reply({ error: 'AI engine bado haijaunganishwa.' }, 503);
        }

        const b = await request.json().catch(() => ({}));
        const duration = Math.min(180, Math.max(30, Number(b.duration) || 30));
        const bpm = Math.min(180, Math.max(50, Number(b.bpm) || 96));

        const prompt = `${String(b.prompt || '').slice(0, 1800)}. ${b.genre} style, ${b.mood} mood, ${b.key}, ${bpm} BPM. Instruments: ${String(b.instruments || 'piano, bass and drums').slice(0, 300)}. Instrumental only, no lead vocals.`;

        if (prompt.length < 40) {
          return reply({ error: 'Andika maelezo ya muziki kwanza.' }, 400);
        }

        const ai = await fetch(
          'https://api.elevenlabs.io/v1/music?output_format=mp3_44100_192',
          {
            method: 'POST',
            headers: {
              'content-type': 'application/json',
              'xi-api-key': env.ELEVENLABS_API_KEY
            },
            body: JSON.stringify({
              prompt,
              music_length_ms: duration * 1000,
              model_id: 'music_v2'
            })
          }
        );

        if (!ai.ok) {
          return reply({
            error: `AI generation imeshindwa (${ai.status}). Credits hazitakatwa tena bila kukagua.`
          }, 502);
        }

        const id = crypto.randomUUID();
        const key = `generated/${id}.mp3`;

        await env.MUSIC_BUCKET.put(key, ai.body, {
          httpMetadata: {
            contentType: 'audio/mpeg',
            contentDisposition: `attachment; filename="nyg-ai-${id}.mp3"`
          }
        });

        return reply({
          id,
          url: `/music/${key}`
        });
      }

      return reply({ error: 'API route haijapatikana.' }, 404);
    }

    // MUSIC FILE DELIVERY
    if (path.startsWith('/music/')) {
      if (!await sessionValid(request, env)) {
        return new Response('Unauthorized', { status: 401 });
      }

      const key = decodeURIComponent(path.slice(7));
      const object = await env.MUSIC_BUCKET.get(key);

      if (!object) {
        return new Response('Audio haijapatikana.', { status: 404 });
      }

      const headers = new Headers();
      object.writeHttpMetadata(headers);
      headers.set('etag', object.httpEtag);

      return new Response(object.body, { headers });
    }

    // NYG ARTIST BIOGRAPHY - DEDICATED PAGE & SOCIAL SHARING
    if (path === '/artist/nyg-worship' ||
        path === '/artist/nyg-worship/') {

      if (method !== 'GET' && method !== 'HEAD') {
        return new Response('Method not allowed', {
          status: 405,
          headers: { Allow: 'GET, HEAD' }
        });
      }

      const pageUrl = new URL('/index.html', request.url);
      const assetResponse = await env.ASSETS.fetch(
        new Request(pageUrl, request)
      );

      if (!assetResponse.ok) return assetResponse;

      const title = 'NYG WORSHIP | Artist Biography';
      const description =
        'Fahamu historia, huduma, nyimbo na mafanikio ya NYG WORSHIP kutoka Songea, Tanzania.';

      const imageUrl =
        'https://nygmusichub.com/nyg-worship-team-management.jpg';

      const shareUrl =
        'https://nygmusichub.com/artist/nyg-worship';

      const tags = {
        'og:title': title,
        'og:description': description,
        'og:image': imageUrl,
        'og:url': shareUrl,
        'og:type': 'article',
        'twitter:card': 'summary_large_image',
        'twitter:title': title,
        'twitter:description': description,
        'twitter:image': imageUrl
      };

      const rewriter = new HTMLRewriter();

      for (const [property, content] of Object.entries(tags)) {
        const attribute = property.startsWith('twitter:')
          ? 'name'
          : 'property';

        rewriter.on(`meta[${attribute}="${property}"]`, {
          element(element) {
            element.setAttribute('content', content);
          }
        });
      }

      // Ongeza tags zinazokosekana kwenye HTML.
      rewriter.on('head', {
        element(element) {
          const meta = Object.entries(tags).map(([key, value]) => {
            const attribute = key.startsWith('twitter:')
              ? 'name'
              : 'property';

            const escaped = value.replace(/&/g, '&amp;')
              .replace(/"/g, '&quot;')
              .replace(/</g, '&lt;');

            return `<meta ${attribute}="${key}" content="${escaped}">`;
          }).join('');

          element.append(meta, { html: true });
        }
      });

      const response = rewriter.transform(assetResponse);
      const headers = new Headers(response.headers);
      headers.set('Cache-Control', 'public, max-age=0, must-revalidate');

      return new Response(response.body, {
        status: response.status,
        statusText: response.statusText,
        headers
      });
    }


    // NYG SHORT FILMS — SOCIAL SHARING: server-rendered Open Graph metadata
    if (path === '/nyg-film.html' && url.searchParams.has('short')) {
      const assetResponse = await env.ASSETS.fetch(new Request(new URL('/nyg-film.html', request.url), request));
      const shortId = Number(url.searchParams.get('short'));
      if (!assetResponse.ok || !env.DB || !Number.isSafeInteger(shortId) || shortId < 1) return assetResponse;
      try {
        const film = await env.DB.prepare(
          "SELECT id,title,description,cover_url,video_id,category FROM nyg_film_short_films WHERE id=? AND status='published'"
        ).bind(shortId).first();
        if (!film) return assetResponse;

        const title = String(film.title || 'NYG SHORT FILM').trim();
        const description = String(film.description || 'Tazama filamu fupi ya bure kupitia NYG FILM.').trim();
        const streamThumbnail = film.video_id
          ? 'https://customer-lp8uxmrb4fg8a1qi.cloudflarestream.com/' +
            encodeURIComponent(String(film.video_id)) + '/thumbnails/thumbnail.jpg'
          : '';
        let imageUrl = '';
        try {
          const candidate = new URL(String(film.cover_url || ''), 'https://nygmusichub.com');
          if (candidate.protocol === 'https:') imageUrl = candidate.href;
        } catch {}
        if (!imageUrl) imageUrl = streamThumbnail;
        if (!imageUrl) return assetResponse;

        // Keep a version query in the canonical share URL so messaging apps
        // fetch fresh Open Graph data after a thumbnail/metadata correction.
        const shareUrl = new URL('/nyg-film.html?short=' + encodeURIComponent(shortId), request.url);
        shareUrl.searchParams.set('share', '2');
        const tags = {
          'og:site_name': 'NYG FILM',
          'og:locale': 'sw_TZ',
          'og:title': title + ' | NYG SHORT FILMS',
          'og:description': description,
          'og:image': imageUrl,
          'og:image:secure_url': imageUrl,
          'og:image:type': 'image/jpeg',
          'og:image:width': '1280',
          'og:image:height': '720',
          'og:image:alt': title,
          'og:type': 'website',
          'og:url': shareUrl.href,
          'twitter:card': 'summary_large_image',
          'twitter:title': title + ' | NYG SHORT FILMS',
          'twitter:description': description,
          'twitter:image': imageUrl
        };
        const escapeHtml = value => String(value).replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;');
        const rewriter = new HTMLRewriter();
        rewriter.on('meta[property^="og:"]', { element(element) { element.remove(); } });
        rewriter.on('meta[name^="twitter:"]', { element(element) { element.remove(); } });
        rewriter.on('title', { element(element) { element.setInnerContent(title + ' | NYG SHORT FILMS'); } });
        rewriter.on('head', {
          element(element) {
            const meta = Object.entries(tags).map(([key, value]) => {
              const attribute = key.startsWith('twitter:') ? 'name' : 'property';
              return '<meta ' + attribute + '="' + key + '" content="' + escapeHtml(value) + '">';
            }).join('\n');
            element.append(meta, { html: true });
          }
        });
        const response = rewriter.transform(assetResponse);
        const headers = new Headers(response.headers);
        headers.set('Cache-Control', 'public, max-age=0, must-revalidate');
        headers.set('X-Content-Type-Options', 'nosniff');
        return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
      } catch (error) {
        console.error('NYG short film social metadata error:', error);
        return assetResponse;
      }
    }

    // NYG FILM - SOCIAL SHARING: server-rendered metadata for WhatsApp previews
    if (path === '/nyg-film.html' && url.searchParams.has('id') && url.searchParams.has('clip')) {
      const assetResponse = await env.ASSETS.fetch(new Request(new URL('/nyg-film.html', request.url), request));
      const filmId = Number(url.searchParams.get('id'));
      const clipNumber = Number(url.searchParams.get('clip'));
      if (!assetResponse.ok || !env.DB ||
          !Number.isSafeInteger(filmId) || filmId < 1 ||
          ![1, 2, 3].includes(clipNumber)) {
        return assetResponse;
      }

      try {
        const film = await env.DB.prepare(`
          SELECT id, title, description, preview_1_url, preview_2_url, preview_3_url
          FROM nyg_films
          WHERE id = ? AND status = 'published'
        `).bind(filmId).first();

        if (!film) return assetResponse;
        const streamId = film['preview_' + clipNumber + '_url'];
        if (!streamId) return assetResponse;

        const title = String(film.title || 'NYG FILM');
        const clipTitle = title + ' — KIPANDE CHA BURE ' + clipNumber;
        const imageUrl = 'https://customer-lp8uxmrb4fg8a1qi.cloudflarestream.com/' +
          encodeURIComponent(streamId) + '/thumbnails/thumbnail.jpg';
        const shareUrl = 'https://nygmusichub.com/nyg-film.html?id=' +
          encodeURIComponent(filmId) + '&clip=' + clipNumber;
        const description = 'Tazama kipande cha bure ' + clipNumber + ' cha filamu ' + title + ' kupitia NYG FILM.';

        const tags = {
          'og:title': clipTitle + ' | NYG FILM',
          'og:description': description,
          'og:image': imageUrl,
          'og:image:secure_url': imageUrl,
          'og:image:width': '1280',
          'og:image:height': '720',
          'og:url': shareUrl,
          'og:type': 'website',
          'twitter:card': 'summary_large_image',
          'twitter:title': clipTitle + ' | NYG FILM',
          'twitter:description': description,
          'twitter:image': imageUrl
        };
        const escapeHtml = value => String(value)
          .replace(/&/g, '&amp;')
          .replace(/"/g, '&quot;')
          .replace(/</g, '&lt;');

        const rewriter = new HTMLRewriter();
        rewriter.on('meta[property^="og:"]', { element(element) { element.remove(); } });
        rewriter.on('meta[name^="twitter:"]', { element(element) { element.remove(); } });
        rewriter.on('title', {
          element(element) {
            element.setInnerContent(clipTitle + ' | NYG FILM');
          }
        });
        rewriter.on('head', {
          element(element) {
            const meta = Object.entries(tags).map(([key, value]) => {
              const attribute = key.startsWith('twitter:') ? 'name' : 'property';
              return '<meta ' + attribute + '="' + key + '" content="' + escapeHtml(value) + '">';
            }).join('\n');
            element.append(meta, { html: true });
          }
        });

        const response = rewriter.transform(assetResponse);
        const headers = new Headers(response.headers);
        headers.set('Cache-Control', 'no-store');
        return new Response(response.body, {
          status: response.status,
          statusText: response.statusText,
          headers
        });
      } catch (error) {
        console.error('NYG FILM social metadata error:', error);
        return assetResponse;
      }
    }

    // NYG VIDEO HUB - SOCIAL SHARING
    if (path === '/') {
      const newUrl = new URL('/index.html', request.url);
      const assetResponse = await env.ASSETS.fetch(
        new Request(newUrl, request)
      );

      const videoId = url.searchParams.get('video');

      // Homepage ibaki na metadata yake ya kawaida.
      if (!videoId ||
          !Object.prototype.hasOwnProperty.call(videos, videoId) ||
          !assetResponse.ok) {
        return assetResponse;
      }

      const title = videos[videoId];
      const imageUrl = videoId === 'EwOFoJZerDs'
        ? 'https://www.nygmusichub.com/Azzo%20maombi%20cover.jpg'
        : `https://img.youtube.com/vi/${videoId}/hqdefault.jpg`;

      const shareUrl =
        `https://www.nygmusichub.com/?video=${encodeURIComponent(videoId)}`;

      const tags = {
        'og:title': title + ' | NYG VIDEO HUB',
        'og:description': 'Tazama ' + title + ' kupitia NYG VIDEO HUB.',
        'og:image': imageUrl,
        'og:url': shareUrl,
        'og:type': 'video.other',
        'twitter:card': 'summary_large_image',
        'twitter:title': title + ' | NYG VIDEO HUB',
        'twitter:description': 'Tazama ' + title + ' kupitia NYG VIDEO HUB.',
        'twitter:image': imageUrl
      };

      const escapeHtml = value => String(value)
        .replace(/&/g, '&amp;')
        .replace(/"/g, '&quot;')
        .replace(/</g, '&lt;');

      const rewriter = new HTMLRewriter();

      // Ondoa metadata za zamani ili zisishindane.
      rewriter.on('meta[property^="og:"]', {
        element(element) {
          element.remove();
        }
      });

      rewriter.on('meta[name^="twitter:"]', {
        element(element) {
          element.remove();
        }
      });

      // Weka metadata moja sahihi kwa kila video.
      rewriter.on('head', {
        element(element) {
          const meta = Object.entries(tags)
            .map(([key, value]) => {
              const attribute = key.startsWith('twitter:')
                ? 'name'
                : 'property';

              return `<meta ${attribute}="${key}" content="${escapeHtml(value)}">`;
            })
            .join('\n');

          element.append(meta, { html: true });
        }
      });

      const response = rewriter.transform(assetResponse);
      const headers = new Headers(response.headers);
      headers.set('Cache-Control', 'no-store');

      return new Response(response.body, {
        status: response.status,
        statusText: response.statusText,
        headers
      });
    }

    // FALLBACK: serve remaining public static pages from the ASSETS binding.
    return env.ASSETS.fetch(request);
  },

  async scheduled(event, env, ctx) {
    ctx.waitUntil(runDartsScheduled(env));
        if (env.QUIZ_DB) {
      ctx.waitUntil(getPuzzleCompetition(env));
    }
  }
};



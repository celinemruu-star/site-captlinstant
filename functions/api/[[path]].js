// Capt Studio : petit serveur (Cloudflare Pages Functions) relié à Stripe.
// Variables d'environnement (Cloudflare > projet Pages > Paramètres > Variables) :
//   STRIPE_KEY      clé secrète Stripe (rk_live_… en lecture + portail client)
//   SESSION_SECRET  longue phrase aléatoire, sert à signer les connexions
//   RESEND_KEY      clé API Resend, pour envoyer le lien de connexion par e-mail
//   MAIL_FROM       expéditeur, ex. "Capt Studio <studio@captlinstant.fr>"
//   SITE_URL        ex. https://captlinstant.fr
// Liaison (Cloudflare > projet Pages > Paramètres > Liaisons) :
//   USERS           espace KV qui garde les comptes (prénom, nom, mot de passe chiffré)

const enc = new TextEncoder();
const J = (data, status = 200) => new Response(JSON.stringify(data), {
  status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' }
});
const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const b64uStr = (s) => b64u(enc.encode(s));
const unb64u = (s) => decodeURIComponent(escape(atob(s.replace(/-/g, '+').replace(/_/g, '/'))));

async function hmac(secret, msg) {
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return b64u(await crypto.subtle.sign('HMAC', key, enc.encode(msg)));
}
async function sign(env, payload) {
  const body = b64uStr(JSON.stringify(payload));
  return body + '.' + await hmac(env.SESSION_SECRET, body);
}
async function verify(env, token, kind) {
  if (!token || typeof token !== 'string' || token.indexOf('.') < 0) return null;
  const [body, sig] = token.split('.');
  const good = await hmac(env.SESSION_SECRET, body);
  if (good.length !== sig.length) return null;
  let diff = 0; for (let i = 0; i < good.length; i++) diff |= good.charCodeAt(i) ^ sig.charCodeAt(i);
  if (diff) return null;
  let p; try { p = JSON.parse(unb64u(body)); } catch (_) { return null; }
  if (!p || p.k !== kind || !p.exp || p.exp < Date.now()) return null;
  return p;
}

async function stripe(env, path, params, method = 'GET') {
  let url = 'https://api.stripe.com/v1/' + path, body;
  const form = new URLSearchParams();
  const add = (k, v) => { if (v === undefined || v === null) return; if (typeof v === 'object') { for (const kk in v) add(k + '[' + kk + ']', v[kk]); } else form.append(k, String(v)); };
  if (params) for (const k in params) { const v = params[k]; if (Array.isArray(v)) v.forEach((x) => form.append(k + '[]', x)); else add(k, v); }
  if (method === 'GET') { const q = form.toString(); if (q) url += '?' + q; } else body = form.toString();
  const r = await fetch(url, { method, body, headers: { authorization: 'Bearer ' + env.STRIPE_KEY, 'content-type': 'application/x-www-form-urlencoded' } });
  const d = await r.json();
  if (!r.ok) throw new Error((d.error && d.error.message) || 'Stripe ' + r.status);
  return d;
}

// Le meilleur abonnement d'une personne (toutes ses fiches client avec cet e-mail).
async function findAccount(env, email) {
  const cs = await stripe(env, 'customers', { email, limit: 10 });
  let best = null;
  for (const c of cs.data) {
    const subs = await stripe(env, 'subscriptions', { customer: c.id, status: 'all', limit: 10 });
    for (const s of subs.data) {
      const rank = { active: 5, trialing: 5, past_due: 4, unpaid: 3, incomplete: 2, canceled: 1 }[s.status] || 0;
      const pr = isPremPrice(s) ? 1 : 0, bp = best && best.sub && isPremPrice(best.sub) ? 1 : 0;
      if (!best || !best.sub || rank > best.rank || (rank === best.rank && (pr > bp || (pr === bp && s.created > best.sub.created)))) best = { rank, sub: s, cus: c };
    }
    if (!best) best = { rank: 0, sub: null, cus: c };
  }
  return best;
}
const isOn = (s) => !!s && ['active', 'trialing', 'past_due'].includes(s.status);
// Formule Premium (19 €/mois) : reconnue au prix de l'abonnement.
const isPremPrice = (s) => !!s && !!s.items && (s.items.data || []).some((it) => it.price && it.price.unit_amount >= 1900);
const isPrem = (s) => isOn(s) && isPremPrice(s);

// ---------- Comptes avec mot de passe (stockés dans le KV USERS) ----------
const EMAIL_RE = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;
const normEmail = (e) => String(e || '').trim().toLowerCase();
async function getUser(env, email) { if (!env.USERS) return null; const v = await env.USERS.get('user:' + email); return v ? JSON.parse(v) : null; }
async function putUser(env, email, u) { await env.USERS.put('user:' + email, JSON.stringify(u)); }
async function pwHash(password, saltB64) {
  const salt = saltB64 ? Uint8Array.from(atob(saltB64), (c) => c.charCodeAt(0)) : crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 100000 }, key, 256);
  return { salt: btoa(String.fromCharCode(...salt)), hash: btoa(String.fromCharCode(...new Uint8Array(bits))) };
}
function sameStr(a, b) { if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i); return d === 0; }
const pwOk = (pw) => typeof pw === 'string' && pw.length >= 8 && pw.length <= 200;
function splitName(n) { n = String(n || '').trim(); if (!n) return ['', '']; const i = n.indexOf(' '); return i < 0 ? [n, ''] : [n.slice(0, i), n.slice(i + 1)]; }
async function sendMail(env, to, subject, html, replyTo) {
  if (!env.RESEND_KEY) return false;
  const r = await fetch('https://api.resend.com/emails', { method: 'POST', headers: { authorization: 'Bearer ' + env.RESEND_KEY, 'content-type': 'application/json' },
    body: JSON.stringify(Object.assign({ from: env.MAIL_FROM || 'Capt Studio <studio@captlinstant.fr>', to: [to], subject, html }, replyTo ? { reply_to: replyTo } : {})) });
  return r.ok;
}
async function sessionFor(env, email) {
  let cid = null; try { const acc = await findAccount(env, email); if (acc && acc.cus) cid = acc.cus.id; } catch (_) {}
  return sign(env, { k: 'session', cid, email, exp: Date.now() + 60 * 24 * 3600e3 });
}

async function sessionFrom(req, env) {
  const h = req.headers.get('authorization') || '';
  return verify(env, h.replace(/^Bearer\s+/i, ''), 'session');
}
async function newSession(env, cus) {
  return sign(env, { k: 'session', cid: cus.id, email: cus.email, exp: Date.now() + 60 * 24 * 3600e3 });
}

export async function onRequest(ctx) {
  const { request: req, env, params } = ctx;
  const path = '/' + [].concat(params.path || []).join('/');
  const site = env.SITE_URL || new URL(req.url).origin;
  if (!env.STRIPE_KEY || !env.SESSION_SECRET) return J({ error: 'Serveur pas encore configuré.' }, 503);
  let body = {};
  if (req.method === 'POST') { try { body = await req.json(); } catch (_) { body = {}; } }

  // Couverture publique d'un Reel Instagram (image d'aperçu du lien) pour copier ses couleurs
  if (path === '/igcover' && req.method === 'GET') {
    const raw = new URL(req.url).searchParams.get('u') || '';
    const m = raw.match(/^https?:\/\/(?:www\.|m\.)?instagram\.com\/(?:[A-Za-z0-9_.]+\/)?(reels?|p|tv)\/([A-Za-z0-9_-]{5,40})/);
    if (!m) return J({ error: 'lien' }, 400);
    const code = m[2], kind = m[1] === 'p' ? 'p' : 'reel';
    const okImg = u => { try { const h = new URL(u).hostname; return /(^|\.)cdninstagram\.com$|(^|\.)fbcdn\.net$/.test(h); } catch (_) { return false; } };
    const BS = String.fromCharCode(92), dec = s => s.split('&amp;').join('&').split(BS + 'u0026').join('&').split(BS + '/').join('/');
    const tries = [
      ['https://www.instagram.com/' + kind + '/' + code + '/', 'facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)'],
      ['https://www.instagram.com/' + kind + '/' + code + '/embed/captioned/', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15'],
      ['https://www.instagram.com/p/' + code + '/embed/', 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1']
    ];
    let img = null;
    for (const [u, ua] of tries) {
      try {
        const r = await fetch(u, { headers: { 'user-agent': ua, 'accept-language': 'fr-FR,fr;q=0.9' }, redirect: 'follow' });
        if (!r.ok) continue;
        const h = (await r.text()).slice(0, 600000);
        const c = [];
        let x = h.match(/<meta[^>]+property=["']og:image["'][^>]+content=["']([^"']+)/i) || h.match(/<meta[^>]+content=["']([^"']+)["'][^>]+property=["']og:image["']/i); if (x) c.push(dec(x[1]));
        x = h.match(/class=["']EmbeddedMediaImage["'][^>]*src=["']([^"']+)/i) || h.match(/<img[^>]+class=["'][^"']*EmbeddedMediaImage[^"']*["'][^>]*src=["']([^"']+)/i); if (x) c.push(dec(x[1]));
        x = h.match(/"display_url":"([^"]+)"/); if (x) c.push(dec(x[1]));
        x = h.match(/"thumbnail_src":"([^"]+)"/); if (x) c.push(dec(x[1]));
        img = c.find(okImg) || null;
        if (img) break;
      } catch (_) {}
    }
    if (!img) return J({ error: 'introuvable' }, 404);
    const ir = await fetch(img, { headers: { 'user-agent': 'facebookexternalhit/1.1' } });
    const ct = ir.headers.get('content-type') || '';
    if (!ir.ok || !/^image\//.test(ct)) return J({ error: 'image' }, 502);
    const buf = await ir.arrayBuffer();
    if (buf.byteLength > 8e6) return J({ error: 'image' }, 502);
    return new Response(buf, { headers: { 'content-type': ct, 'cache-control': 'private, max-age=600' } });
  }

  try {
    // 1. Demande d'un lien de connexion par e-mail
    if (path === '/login' && req.method === 'POST') {
      const email = String(body.email || '').trim().toLowerCase();
      if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return J({ error: 'Adresse e-mail invalide.' }, 400);
      const acc = await findAccount(env, email);
      if (!acc || !acc.sub) return J({ ok: false, reason: 'none' });
      const t = await sign(env, { k: 'magic', cid: acc.cus.id, email, exp: Date.now() + 20 * 60e3 });
      const link = site + '/?connexion=' + encodeURIComponent(t) + '#studio';
      if (!env.RESEND_KEY) return J({ error: 'Envoi d\'e-mail pas encore configuré.' }, 503);
      const html = '<div style="font-family:Arial,sans-serif;max-width:480px;margin:auto;color:#1E1915">' +
        '<h2 style="margin:0 0 12px">Ton lien de connexion à Capt Studio</h2>' +
        '<p>Clique sur le bouton pour te connecter sur cet appareil. Le lien est valable 20 minutes.</p>' +
        '<p style="margin:26px 0"><a href="' + link + '" style="background:#D9805F;color:#fff;padding:13px 22px;border-radius:99px;text-decoration:none;font-weight:bold">Me connecter</a></p>' +
        '<p style="color:#8A7F76;font-size:13px">Tu n\'as rien demandé ? Ignore simplement cet e-mail.</p></div>';
      const r = await fetch('https://api.resend.com/emails', {
        method: 'POST', headers: { authorization: 'Bearer ' + env.RESEND_KEY, 'content-type': 'application/json' },
        body: JSON.stringify({ from: env.MAIL_FROM || 'Capt Studio <studio@captlinstant.fr>', to: [email], subject: 'Ton lien de connexion à Capt Studio', html })
      });
      if (!r.ok) return J({ error: 'L\'e-mail n\'a pas pu partir. Réessaie dans un instant.' }, 502);
      return J({ ok: true });
    }

    // 2. Le lien de l'e-mail est échangé contre une connexion de 60 jours
    if (path === '/login/verify' && req.method === 'POST') {
      const p = await verify(env, body.token, 'magic');
      if (!p) return J({ error: 'Ce lien a expiré. Demande un nouveau lien.' }, 401);
      const cus = await stripe(env, 'customers/' + p.cid);
      return J({ ok: true, session: await newSession(env, cus), email: cus.email });
    }

    // 3. Juste après le paiement : connexion directe grâce au reçu Stripe
    if (path === '/login/checkout' && req.method === 'POST') {
      const id = String(body.session_id || '');
      if (!/^cs_[A-Za-z0-9_]+$/.test(id)) return J({ error: 'Paiement introuvable.' }, 400);
      const cs = await stripe(env, 'checkout/sessions/' + id);
      if (cs.status !== 'complete' || !cs.customer) return J({ error: 'Paiement pas encore confirmé.' }, 402);
      const cus = await stripe(env, 'customers/' + cs.customer);
      return J({ ok: true, session: await newSession(env, cus), email: cus.email });
    }

    // A. Connexion e-mail + mot de passe
    if (path === '/auth/login' && req.method === 'POST') {
      if (!env.USERS) return J({ error: 'Les comptes ne sont pas encore activés.' }, 503);
      const email = normEmail(body.email), pw = String(body.password || '');
      if (!EMAIL_RE.test(email) || !pw) return J({ error: 'Entre ton e-mail et ton mot de passe.' }, 400);
      const lockKey = 'fail:' + email, fails = +(await env.USERS.get(lockKey) || 0);
      if (fails >= 6) return J({ error: 'Trop d\'essais. Attends 15 minutes ou réinitialise ton mot de passe.' }, 429);
      const u = await getUser(env, email);
      if (!u || !u.hash) return J({ ok: false, reason: 'nopass' });
      const h = await pwHash(pw, u.salt);
      if (!sameStr(h.hash, u.hash)) { await env.USERS.put(lockKey, String(fails + 1), { expirationTtl: 900 }); return J({ error: 'E-mail ou mot de passe incorrect.' }, 401); }
      await env.USERS.delete(lockKey);
      return J({ ok: true, session: await sessionFor(env, email), email });
    }

    // B. Mot de passe oublié / première connexion : lien par e-mail (valable 1 h)
    if (path === '/auth/reset' && req.method === 'POST') {
      if (!env.USERS) return J({ error: 'Les comptes ne sont pas encore activés.' }, 503);
      const email = normEmail(body.email);
      if (!EMAIL_RE.test(email)) return J({ error: 'Adresse e-mail invalide.' }, 400);
      const u = await getUser(env, email);
      let known = !!u; if (!known) { try { const acc = await findAccount(env, email); known = !!(acc && acc.cus); } catch (_) {} }
      if (known) {
        const t = await sign(env, { k: 'reset', email, v: (u && u.v) || 0, exp: Date.now() + 3600e3 });
        const link = site + '/?motdepasse=' + encodeURIComponent(t) + '#studio';
        const first = !(u && u.hash);
        await sendMail(env, email, first ? 'Crée ton mot de passe Capt Studio' : 'Réinitialise ton mot de passe Capt Studio',
          '<div style="font-family:Arial,sans-serif;max-width:480px;margin:auto;color:#1E1915"><h2 style="margin:0 0 12px">' + (first ? 'Crée ton mot de passe' : 'Nouveau mot de passe') + '</h2>' +
          '<p>' + (first ? 'Clique sur le bouton pour choisir ton mot de passe Capt Studio.' : 'Tu as demandé à changer ton mot de passe Capt Studio. Clique sur le bouton pour en choisir un nouveau.') + ' Le lien est valable 1 heure.</p>' +
          '<p style="margin:26px 0"><a href="' + link + '" style="background:#D9805F;color:#fff;padding:13px 22px;border-radius:99px;text-decoration:none;font-weight:bold">Choisir mon mot de passe</a></p>' +
          '<p style="color:#8A7F76;font-size:13px">Tu n\'as rien demandé ? Ignore cet e-mail, ton mot de passe ne change pas.</p></div>');
      }
      return J({ ok: true });
    }

    // C. Le lien de l'e-mail permet de choisir le mot de passe, puis connecte
    if (path === '/auth/setpass' && req.method === 'POST') {
      if (!env.USERS) return J({ error: 'Les comptes ne sont pas encore activés.' }, 503);
      const p = await verify(env, body.token, 'reset');
      if (!p) return J({ error: 'Ce lien a expiré. Demande un nouveau lien.' }, 401);
      if (!pwOk(body.password)) return J({ error: 'Ton mot de passe doit faire au moins 8 caractères.' }, 400);
      const u = (await getUser(env, p.email)) || { created: Date.now() };
      if ((u.v || 0) !== (p.v || 0)) return J({ error: 'Ce lien a déjà servi. Demande un nouveau lien.' }, 401);
      const h = await pwHash(body.password);
      Object.assign(u, { salt: h.salt, hash: h.hash, v: (u.v || 0) + 1, pwAt: Date.now() });
      await putUser(env, p.email, u); await env.USERS.delete('fail:' + p.email);
      return J({ ok: true, session: await sessionFor(env, p.email), email: p.email });
    }

    const s = await sessionFrom(req, env);
    if (!s) return J({ error: 'Connecte-toi pour voir ton compte.' }, 401);

    // D. Mes informations (prénom, nom)
    if (path === '/me/profile' && req.method === 'POST') {
      if (!env.USERS) return J({ error: 'Les comptes ne sont pas encore activés.' }, 503);
      const clean = (x) => String(x || '').replace(/[<>]/g, '').trim().slice(0, 60);
      const u = (await getUser(env, s.email)) || { created: Date.now() };
      u.first = clean(body.first); u.last = clean(body.last);
      await putUser(env, s.email, u);
      return J({ ok: true, first: u.first, last: u.last });
    }

    // E. Changer son mot de passe depuis Mon compte
    if (path === '/me/password' && req.method === 'POST') {
      if (!env.USERS) return J({ error: 'Les comptes ne sont pas encore activés.' }, 503);
      if (!pwOk(body.password)) return J({ error: 'Ton nouveau mot de passe doit faire au moins 8 caractères.' }, 400);
      const u = (await getUser(env, s.email)) || { created: Date.now() };
      if (u.hash) { const h0 = await pwHash(String(body.current || ''), u.salt); if (!sameStr(h0.hash, u.hash)) return J({ error: 'Ton mot de passe actuel n\'est pas le bon.' }, 401); }
      const h = await pwHash(body.password);
      Object.assign(u, { salt: h.salt, hash: h.hash, v: (u.v || 0) + 1, pwAt: Date.now() });
      await putUser(env, s.email, u);
      return J({ ok: true });
    }

    // 4. Les infos du compte
    if (path === '/account' && req.method === 'GET') {
      const acc = await findAccount(env, s.email);
      const u = await getUser(env, s.email);
      const profileOf = (cus) => { const sp = splitName(cus && cus.name); return { first: (u && u.first) || sp[0], last: (u && u.last) || sp[1], hasPassword: !!(u && u.hash), accounts: !!env.USERS }; };
      if (!acc || !acc.cus) return J({ email: s.email, name: '', country: '', active: false, premium: false, status: 'none', cancelAtEnd: false, periodEnd: null, startDate: null, plan: null, card: null, invoices: [], profile: profileOf(null) });
      const cus = acc.cus;
      const sub = acc && acc.sub;
      let card = null, item = null, invoices = [];
      if (sub) {
        item = sub.items && sub.items.data && sub.items.data[0];
        const pmId = sub.default_payment_method || (cus.invoice_settings && cus.invoice_settings.default_payment_method);
        if (pmId) { try { const pm = await stripe(env, 'payment_methods/' + pmId); if (pm.card) card = { brand: pm.card.brand, last4: pm.card.last4, exp: pm.card.exp_month + '/' + pm.card.exp_year }; else card = { brand: pm.type, last4: '', exp: '' }; } catch (_) {} }
        const inv = await stripe(env, 'invoices', { customer: cus.id, limit: 12 });
        invoices = inv.data.filter((i) => i.status !== 'draft').map((i) => ({ date: i.created, number: i.number, total: i.total, currency: i.currency, status: i.status, pdf: i.invoice_pdf, url: i.hosted_invoice_url }));
      }
      const periodEnd = sub && (sub.current_period_end || (item && item.current_period_end));
      return J({
        email: cus.email, name: cus.name || (cus.address && cus.name) || '', country: cus.address && cus.address.country || '',
        active: isOn(sub), premium: isPrem(sub), status: sub ? sub.status : 'none', cancelAtEnd: !!(sub && sub.cancel_at_period_end),
        periodEnd: periodEnd || null, cancelAt: sub && (sub.cancel_at || null), startDate: sub && (sub.start_date || sub.created) || null,
        plan: item ? { name: isPremPrice(sub) ? 'Capt Studio Premium' : 'Capt Studio', premium: isPremPrice(sub), amount: item.price && item.price.unit_amount, currency: item.price && item.price.currency, interval: item.price && item.price.recurring && item.price.recurring.interval } : null,
        card, invoices, profile: profileOf(cus)
      });
    }

    // 6. Rétractation (15 jours) : Céline reçoit la demande par e-mail et rembourse depuis Stripe
    if (path === '/withdraw' && req.method === 'POST') {
      const acc = await findAccount(env, s.email);
      const sub = acc && acc.sub;
      if (!sub || !isOn(sub)) return J({ error: 'Aucun abonnement en cours.' }, 400);
      const start = sub.start_date || sub.created;
      if (Date.now() / 1000 - start > 15 * 86400) return J({ error: 'Le délai de 15 jours est dépassé. Tu peux toujours résilier.' }, 400);
      if (!env.RESEND_KEY) return J({ error: 'Envoi d\'e-mail pas encore configuré.' }, 503);
      const d = new Date(start * 1000).toLocaleDateString('fr-FR', { day: 'numeric', month: 'long', year: 'numeric' });
      const html = '<div style="font-family:Arial,sans-serif;color:#1E1915"><h2>Demande de rétractation Capt Studio</h2>' +
        '<p><b>Cliente :</b> ' + (acc.cus.name ? acc.cus.name + ' — ' : '') + s.email + '</p><p><b>Abonnée depuis le :</b> ' + d + '</p>' +
        '<p><b>Abonnement Stripe :</b> ' + sub.id + '<br><b>Fiche client :</b> https://dashboard.stripe.com/customers/' + acc.cus.id + '</p>' +
        '<p>À faire : rembourser le paiement depuis Stripe (sous 14 jours au plus tard). La cliente résilie son abonnement de son côté.</p></div>';
      const r = await fetch('https://api.resend.com/emails', {
        method: 'POST', headers: { authorization: 'Bearer ' + env.RESEND_KEY, 'content-type': 'application/json' },
        body: JSON.stringify({ from: env.MAIL_FROM || 'Capt Studio <studio@captlinstant.fr>', to: [env.ADMIN_EMAIL || 'celine.captlinstant@gmail.com'], reply_to: s.email, subject: 'Rétractation Capt Studio : ' + s.email, html })
      });
      if (!r.ok) return J({ error: 'La demande n\'a pas pu partir. Réessaie dans un instant.' }, 502);
      return J({ ok: true });
    }

    // 5. Lien direct vers la page sécurisée Stripe (carte, infos, résiliation)
    if (path === '/portal' && req.method === 'POST') {
      const acc = await findAccount(env, s.email);
      const cid = acc ? acc.cus.id : s.cid;
      const p = { customer: cid, return_url: site + '/#studio' };
      if (body.flow === 'card') p.flow_data = { type: 'payment_method_update' };
      if (body.flow === 'cancel' && acc && acc.sub && isOn(acc.sub)) p.flow_data = { type: 'subscription_cancel', subscription_cancel: { subscription: acc.sub.id } };
      const ps = await stripe(env, 'billing_portal/sessions', p, 'POST');
      return J({ url: ps.url });
    }

    return J({ error: 'Introuvable.' }, 404);
  } catch (e) {
    return J({ error: 'Stripe ne répond pas pour le moment. Réessaie dans un instant.', detail: String(e.message || e).slice(0, 200) }, 502);
  }
}

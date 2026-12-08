// ===== Settings =====
const API = (window.BLOCKSECURE_API_URL || '').replace(/\/$/, ''); // same-origin by default; set for separate API host
const ALGO = 'RSA-PKCS1V15-SHA256';         // signing algorithm the backend supports

// ===== Small helpers =====
const $ = (id) => document.getElementById(id);
const enc = (s) => new TextEncoder().encode(s);
const toB64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const toHex = (buf) => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
const norm = (pem) => pem.replace(/\s/g, '');

function setStatus(msg, type) {
  const el = $('status');
  el.textContent = msg;
  el.className = 'status ' + (type || '');
}

// ===== Demo mode: a fake backend that keeps records in this browser =====
const DEMO = false; // always use the real Hyperledger Fabric API
function mockApi(path, options = {}) {
  const method = options.method || 'GET';
  const body = options.body ? JSON.parse(options.body) : {};
  const url = new URL(path, 'http://demo');
  const p = url.pathname;
  const ledger = JSON.parse(localStorage.getItem('bs_demo_ledger') || '[]');
  if (p === '/health') return { status: 'ok' };
  if (p === '/api/signing-key/challenge') return { challenge: 'demo-challenge-' + Date.now() };
  if (p === '/api/signing-key') {
    if (method === 'POST') { localStorage.setItem('bs_demo_key', body.publicKeyPem); return { registered: true }; }
    const k = localStorage.getItem('bs_demo_key');
    if (!k) throw new Error('No signing key registered');
    return { publicKeyPem: k };
  }
  if (p === '/api/messages' && method === 'POST') {
    if (ledger.some(m => m.messageId === body.messageId)) throw new Error('Duplicate message ID');
    ledger.push({ messageId: body.messageId, sender: 'Org1MSP::demo-user', receiver: body.receiver,
                  messageHash: body.messageHash, signature: body.signature, timestamp: new Date().toISOString() });
    localStorage.setItem('bs_demo_ledger', JSON.stringify(ledger));
    return { recorded: true };
  }
  if (p === '/api/messages') {
    const s = url.searchParams.get('sender'), r = url.searchParams.get('receiver');
    return ledger.filter(m => (!s || m.sender === s) && (!r || m.receiver === r));
  }
  const v = p.match(/^\/api\/messages\/([^/]+)\/verify$/);
  if (v) {
    const m = ledger.find(x => x.messageId === decodeURIComponent(v[1]));
    if (!m) throw new Error('Message not found');
    return { messageId: m.messageId, verified: m.messageHash === url.searchParams.get('hash') };
  }
  throw new Error('Not found: ' + p);
}

async function api(path, options = {}) {
  if (DEMO) return mockApi(path, options);
  if (!API) {
    throw new Error('Backend API URL is not configured. Deploy the BlockSecure backend, then set window.BLOCKSECURE_API_URL in frontend/config.js to its HTTPS URL.');
  }
  const init = { ...options };
  if (init.body) init.headers = { 'Content-Type': 'application/json' };
  const res = await fetch(API + path, init);
  const text = await res.text();
  let data;
  try { data = JSON.parse(text); } catch { data = text; }
  if (!res.ok) {
    const reason = (data && data.error) || (typeof data === 'string' && data) || 'Request failed (' + res.status + ')';
    throw new Error(reason);
  }
  return data;
}

// ===== Keys and signing (runs in the browser) =====
async function makeKeys() {
  const pair = await crypto.subtle.generateKey(
    { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true, ['sign', 'verify']);
  const privateJwk = await crypto.subtle.exportKey('jwk', pair.privateKey);
  const spki = await crypto.subtle.exportKey('spki', pair.publicKey);
  const pem = '-----BEGIN PUBLIC KEY-----\n' + toB64(spki).match(/.{1,64}/g).join('\n') + '\n-----END PUBLIC KEY-----';
  localStorage.setItem('bs_private_jwk', JSON.stringify(privateJwk)); // demo only: not safe for real use
  localStorage.setItem('bs_public_pem', pem);
  return pem;
}

async function sign(text) {
  const jwk = JSON.parse(localStorage.getItem('bs_private_jwk'));
  const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
  return toB64(await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, enc(text)));
}

async function sha256Hex(text) {
  return toHex(await crypto.subtle.digest('SHA-256', enc(text)));
}

// ===== Login page =====
async function login() {
  const name = $('name').value.trim();
  if (!name) return setStatus('Enter your name first.', 'error');
  $('loginBtn').disabled = true;
  try {
    setStatus('Checking the server...');
    await api('/health');

    let pem = localStorage.getItem('bs_public_pem');
    if (!pem) { setStatus('Creating your signing key...'); pem = await makeKeys(); }

    setStatus('Checking your registered key...');
    let registered = null;
    try { registered = await api('/api/signing-key'); } catch (e) { registered = null; }

    if (registered && registered.publicKeyPem && norm(registered.publicKeyPem) !== norm(pem)) {
      throw new Error('A different signing key is already registered for this identity. Ask your backend teammate for a fresh identity.');
    }

    if (!registered) {
      setStatus('Registering your key...');
      const ch = await api('/api/signing-key/challenge', {
        method: 'POST', body: JSON.stringify({ publicKeyPem: pem, signatureAlgorithm: ALGO })
      });
      console.log('Challenge response:', ch);
      const challenge = typeof ch === 'string' ? ch : (ch.challenge ?? JSON.stringify(ch));
      const proofSignature = await sign(challenge);
      await api('/api/signing-key', {
        method: 'POST', body: JSON.stringify({ publicKeyPem: pem, signatureAlgorithm: ALGO, proofSignature })
      });
    }

    localStorage.setItem('bs_user', name);
    location.href = 'dashboard.html';
  } catch (e) {
    setStatus(e.message, 'error');
    $('loginBtn').disabled = false;
  }
}

// ===== Dashboard page =====
const getTexts = () => JSON.parse(localStorage.getItem('bs_texts') || '{}');
const saveText = (id, text) => localStorage.setItem('bs_texts', JSON.stringify({ ...getTexts(), [id]: text }));

async function sendMessage() {
  const receiver = $('receiver').value.trim();
  const text = $('text').value.trim();
  if (!receiver || !text) return setStatus('Enter a receiver and a message.', 'error');
  $('sendBtn').disabled = true;
  try {
    const messageId = 'msg-' + Date.now();
    const messageHash = await sha256Hex(text);
    const signature = await sign(text);
    await api('/api/messages', { method: 'POST', body: JSON.stringify({ messageId, receiver, messageHash, signature }) });
    saveText(messageId, text);
    $('text').value = '';
    setStatus('Message sent and recorded on the ledger.', 'ok');
    loadMessages();
  } catch (e) {
    setStatus('Send failed: ' + e.message, 'error');
  }
  $('sendBtn').disabled = false;
}

async function loadMessages() {
  const type = $('filterType').value;
  const value = $('filterValue').value.trim();
  let path = '/api/messages';
  if (type !== 'all' && value) path += '?' + type + '=' + encodeURIComponent(value);
  try {
    const data = await api(path);
    console.log('Messages response:', data);
    renderMessages(Array.isArray(data) ? data : (data.messages || data.records || []));
  } catch (e) {
    setStatus('Could not load messages: ' + e.message, 'error');
  }
}

function renderMessages(list) {
  const box = $('messages');
  box.textContent = '';
  if (!list.length) { box.textContent = 'No messages yet. Send the first one.'; return; }
  const texts = getTexts();
  list.forEach((m) => {
    const item = document.createElement('div');
    item.className = 'msg';

    const meta = document.createElement('div');
    meta.className = 'meta';
    meta.textContent = 'From ' + m.sender + ' to ' + m.receiver + ' (' + m.messageId + ')';

    const body = document.createElement('div');
    body.className = 'body';
    body.textContent = texts[m.messageId] ?? 'Message text is not stored on the ledger. Only its hash is.';

    const hash = document.createElement('div');
    hash.className = 'hash';
    hash.textContent = 'SHA-256: ' + m.messageHash;

    const btn = document.createElement('button');
    btn.className = 'ghost';
    btn.textContent = 'Verify';
    btn.onclick = () => verifyMessage(m);

    item.append(meta, body, hash, btn);
    box.append(item);
  });
}

async function verifyMessage(m) {
  let text = getTexts()[m.messageId];
  if (text === undefined) text = prompt('Paste the message text to check it against the ledger:');
  if (text === null || text === undefined) return;
  try {
    const hash = await sha256Hex(text);
    const result = await api('/api/messages/' + encodeURIComponent(m.messageId) + '/verify?hash=' + hash);
    setStatus('Verify result: ' + JSON.stringify(result), 'ok');
  } catch (e) {
    setStatus('Verify failed: ' + e.message, 'error');
  }
}

function logout() {
  localStorage.removeItem('bs_user');   // the signing key stays so you can log in again
  location.href = 'login.html';
}

// ===== Start =====
const page = document.body.dataset.page;
if (DEMO) {
  const banner = document.createElement('div');
  banner.className = 'demo';
  banner.textContent = 'Demo mode: messages are kept in this browser, not on a blockchain.';
  document.body.prepend(banner);
}
if (page === 'login') {
  $('name').value = localStorage.getItem('bs_user') || '';
  $('loginBtn').onclick = login;
}
if (page === 'dashboard') {
  if (!localStorage.getItem('bs_user') || !localStorage.getItem('bs_private_jwk')) location.href = 'login.html';
  $('who').textContent = localStorage.getItem('bs_user');
  $('sendBtn').onclick = sendMessage;
  $('refreshBtn').onclick = loadMessages;
  $('logoutBtn').onclick = logout;
  loadMessages();
  setInterval(loadMessages, 5000);
}

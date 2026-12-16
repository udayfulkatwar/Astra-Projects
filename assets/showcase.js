// Showcase page (/s/#token, or /explore, whose token is in the page itself so no long link ever
// lands in the visitor's browser history): one open link, no password, for people the owner does not know yet
// (cold calls). Lists the projects the owner chose, and opens one at a time like the share viewer:
// checked against the server's clock and the switched-off list, the key handed to the service worker,
// watermarked with the link's label. Opens go to the owner's open log like any other link.
import { LOG_URL } from './config.js?v=abfebb6194';
import { deleteSession, formatDate, linkId, linkRef, open, projectKey, readOpenToken, revokedIds, saveSession, serverNow, text } from './crypto.js?v=abfebb6194';

// Never inside another site's frame (clickjacking): GitHub Pages cannot send frame-ancestors.
if (window.top !== window.self) {
  document.documentElement.replaceChildren();
  throw new Error('framed');
}

const $ = (id) => document.getElementById(id);

function device() {
  const ua = navigator.userAgent;
  const os = /Android/.test(ua) ? 'Android' : /iPhone|iPad|iPod/.test(ua) ? 'iOS' : /Windows/.test(ua) ? 'Windows' : /Mac OS X/.test(ua) ? 'macOS' : /Linux/.test(ua) ? 'Linux' : 'other';
  const br = /Edg\//.test(ua) ? 'Edge' : /Firefox\//.test(ua) ? 'Firefox' : /Chrome\//.test(ua) ? 'Chrome' : /Safari\//.test(ua) ? 'Safari' : 'other';
  return `${br} on ${os}`;
}
function logEvent(event, fields = {}) {
  if (!LOG_URL) return;
  try {
    navigator.sendBeacon(LOG_URL, new Blob([JSON.stringify({ event, at: new Date().toISOString(), device: device(), ...fields })], { type: 'text/plain' }));
  } catch {
    // logging never blocks the preview
  }
}

// Project descriptions are written for the owner and may carry internal notes ("Client-derived:
// share only with permission."). Visitors see the description without those sentences.
export function publicText(description) {
  return (String(description || '').match(/[^.!?]+[.!?]*/g) || [])
    .filter((sentence) => !/permission|client-derived|client demand|internal/i.test(sentence))
    .join('')
    .trim();
}

// ---- who is looking ---------------------------------------------------------------------------------
// Anyone with the link can open it, so the page asks for a full name when a project is opened with
// View (never on the first page, which just lists the projects), once per device ("Not you?" changes it). The name is shown on the preview as the watermark and sent to the open
// log, so the owner can see who viewed what. It cannot be checked: it is a trace, not a login.
const NAME_KEY = 'astra-visitor-name';
// A page marked data-no-name on <html> (projects.astragrp.net/our-work) never asks: the preview then
// carries the link's own label instead of a person's name.
const ASK_NAME = !document.documentElement.hasAttribute('data-no-name');
// at least two words (first name and surname), letters from any script (English, Hindi, Marathi), . ' -
const FULL_NAME = /^\p{L}[\p{L}\p{M}.'’-]*(?: +\p{L}[\p{L}\p{M}.'’-]*)+$/u;

/** The cleaned-up name, or '' when it is not a full name. */
export function cleanName(value) {
  const name = String(value || '').normalize('NFC').replace(/\s+/g, ' ').trim();
  return name.length >= 3 && name.length <= 60 && FULL_NAME.test(name) ? name : '';
}

const saved = {
  get: () => {
    try {
      return cleanName(localStorage.getItem(NAME_KEY));
    } catch {
      return '';
    }
  },
  set: (name) => {
    try {
      localStorage.setItem(NAME_KEY, name);
    } catch {
      // asked again next time
    }
  },
  del: () => {
    try {
      localStorage.removeItem(NAME_KEY);
    } catch {
      // nothing saved
    }
  },
};

/** Shows the name form for the project being opened. Resolves with the full name, or '' when the visitor goes back. */
function askName(title) {
  return new Promise((resolve) => {
    const form = $('who');
    const finish = (name) => {
      form.removeEventListener('submit', submit);
      $('who-cancel').removeEventListener('click', back);
      form.hidden = true;
      $('who-error').textContent = '';
      $('list').hidden = false;
      $('until').textContent = untilText();
      resolve(name);
    };
    const submit = (event) => {
      event.preventDefault();
      const name = cleanName($('who-name').value);
      if (!name) {
        $('who-error').textContent = 'Please type your first name and surname. · कृपया अपना नाम और सरनेम लिखें।';
        return;
      }
      saved.set(name);
      finish(name);
    };
    const back = () => finish('');
    $('who-project').textContent = title;
    $('list').hidden = true;
    $('until').textContent = '';
    $('not-me').hidden = true;
    form.hidden = false;
    form.addEventListener('submit', submit);
    $('who-cancel').addEventListener('click', back);
    $('who-name').focus({ preventScroll: true });
  });
}

/** "Viewing as <name>. Not you?" under the list, only once a name is saved on this device. */
function showWho() {
  const notMe = $('not-me');
  if (!notMe) return; // a page that never asks (our-work) has no such line
  notMe.hidden = !ASK_NAME || !visitor;
  if (notMe.hidden) return;
  notMe.textContent = `Viewing as ${visitor}. Not you? · आप नहीं हैं? नाम बदलें`;
  notMe.onclick = () => {
    saved.del();
    visitor = '';
    showWho(); // the next View asks for a name again
  };
}

function say(msg, kind = '') {
  $('message').textContent = msg;
  $('message').className = `small ${kind}`;
}

// A switched-off or expired showcase link (an old one, or one kept in the browser's history) goes
// straight to the current public page, /explore, instead of a dead end. /explore itself never does.
function gone(msg) {
  if (!document.documentElement.dataset.token) {
    location.replace('/explore');
    return;
  }
  closeAll(msg);
}

function closeAll(msg) {
  $('title').textContent = 'Preview closed';
  $('intro').textContent = msg;
  $('list').hidden = true;
  $('until').textContent = '';
  say('');
  $('stage').hidden = true;
  $('stage').querySelector('iframe')?.remove();
  $('gate').hidden = false;
  // an old or switched-off link points to the current public page
  if ($('explore-now') && !document.documentElement.dataset.token) $('explore-now').hidden = false;
}

let visitor = ''; // the full name of the person looking
let show = null; // the showcase: { name, expires, created, items }
let offset = 0; // server clock - this device's clock
let ids = new Map(); // pid -> link id in revoked.json
let current = null; // the open project: { stop() }

async function isOff() {
  const off = await revokedIds();
  return [...ids.values()].some((id) => off.has(id));
}

async function start() {
  const token = document.documentElement.dataset.token || location.hash.slice(1);
  if (!token) return closeAll('Open the full link you were sent: it ends with a long code after the # sign.');
  if (!('serviceWorker' in navigator) || !window.isSecureContext) return closeAll('This browser cannot open these previews. Please use a recent version of Chrome, Safari, Edge or Firefox.');
  try {
    show = readOpenToken(token);
  } catch {
    return closeAll('This link is not complete. Open the whole link you were sent.');
  }
  const now = await serverNow();
  offset = now - Date.now();
  if (now > show.expires) return gone(`This link expired on ${formatDate(show.expires)}. Ask ASTRA DWELL for a new one.`);
  for (const it of show.items) ids.set(it.pid, await linkId(it.pid, show.created));
  try {
    if (await isOff()) return gone('This link was switched off. Ask ASTRA DWELL for a new one.');
  } catch {
    return say('The link could not be checked just now. Please reload in a moment.', 'error');
  }
  const list = $('list');
  list.replaceChildren();
  for (const it of show.items) {
    let meta;
    // up to three tries: a weak mobile connection must not drop a project from the list
    for (let attempt = 0; attempt < 3 && !meta; attempt++) {
      try {
        const res = await fetch(`/p/${it.pid}/meta.bin`, { cache: 'no-store' });
        if (!res.ok) throw new Error(String(res.status));
        meta = JSON.parse(text.dec(await open(await projectKey(it.key), new Uint8Array(await res.arrayBuffer()), `${it.pid}/meta`)));
      } catch {
        if (attempt < 2) await new Promise((r) => setTimeout(r, 800 * (attempt + 1)));
      }
    }
    if (!meta) continue; // removed from the portal, or encrypted again with a new key
    const li = document.createElement('li');
    const info = document.createElement('div');
    info.append(Object.assign(document.createElement('h2'), { textContent: meta.title }), Object.assign(document.createElement('p'), { className: 'small', textContent: publicText(meta.description) }));
    const btn = Object.assign(document.createElement('button'), { type: 'button', className: 'primary', textContent: 'View' });
    btn.addEventListener('click', () => view({ ...it, title: meta.title }, btn));
    const actions = Object.assign(document.createElement('div'), { className: 'row' });
    actions.append(btn);
    li.append(info, actions);
    list.append(li);
  }
  if (!list.children.length) return closeAll('These previews are no longer available. Ask ASTRA DWELL for a new link.');
  say('');
  visitor = ASK_NAME ? saved.get() : show.name; // '' on a first visit: asked when a project is opened
  list.hidden = false;
  showWho();
  $('until').textContent = untilText();
}

const untilText = () => `This link works until ${formatDate(show.expires)}.${LOG_URL ? ` For security, viewing is recorded (${ASK_NAME ? 'who, ' : ''}when, for how long, and device type).` : ''}`;

async function view(it, btn) {
  if (!visitor) {
    visitor = await askName(it.title);
    showWho();
    if (!visitor) return; // went back to the list
  }
  btn.disabled = true;
  say(`Opening ${it.title}…`);
  try {
    if (Date.now() + offset > show.expires) return gone(`This link expired on ${formatDate(show.expires)}. Ask ASTRA DWELL for a new one.`);
    if (await isOff()) return gone('This link was switched off. Ask ASTRA DWELL for a new one.');
    await saveSession({ pid: it.pid, key: it.key, name: visitor, title: it.title, expires: show.expires, created: show.created, offset });
    await navigator.serviceWorker.register('/sw.js', { scope: '/' });
    const ready = await navigator.serviceWorker.ready;
    ready.active?.postMessage({ type: 'forget', pid: it.pid });
  } catch {
    return say('This browser blocked the preview (private mode can do this). Please try a normal window.', 'error');
  } finally {
    btn.disabled = false;
  }
  say('');
  stage(it);
}

function stage(it) {
  document.title = `${it.title} · ASTRA DWELL`;
  const sid = Array.from(crypto.getRandomValues(new Uint8Array(8)), (b) => b.toString(16).padStart(2, '0')).join('');
  const who = { pid: it.pid, title: it.title, ref: linkRef(ids.get(it.pid)), name: visitor, sid };
  let shown = 0;
  let since = document.visibilityState === 'visible' ? performance.now() : null;
  const secs = () => Math.round((shown + (since === null ? 0 : performance.now() - since)) / 1000);
  let closed = false;
  logEvent('open', { ...who, secs: 0 });
  const beat = setInterval(() => logEvent('still-open', { ...who, secs: secs() }), 60_000);
  const onVisibility = () => {
    if (document.visibilityState === 'hidden') {
      if (since !== null) shown += performance.now() - since;
      since = null;
      if (!closed) logEvent('still-open', { ...who, secs: secs() });
    } else if (since === null) since = performance.now();
  };
  const close = () => {
    if (closed) return;
    closed = true;
    logEvent('closed', { ...who, secs: secs() });
  };
  document.addEventListener('visibilitychange', onVisibility);
  addEventListener('pagehide', close);
  let ticks = 0;
  const timer = setInterval(async () => {
    let reason = '';
    if (Date.now() + offset > show.expires) reason = `This link expired on ${formatDate(show.expires)}. Ask ASTRA DWELL for a new one.`;
    else if (++ticks % 4 === 0) reason = await isOff().then((off) => (off ? 'This link was switched off. Ask ASTRA DWELL for a new one.' : ''), () => '');
    if (!reason) return;
    current?.stop();
    for (const x of show.items) await deleteSession(x.pid);
    gone(reason);
  }, 15_000);
  current = {
    stop() {
      clearInterval(timer);
      clearInterval(beat);
      close();
      document.removeEventListener('visibilitychange', onVisibility);
      removeEventListener('pagehide', close);
      current = null;
    },
  };
  const frame = document.createElement('iframe');
  frame.title = it.title;
  frame.allow = 'fullscreen; xr-spatial-tracking';
  // as in the share viewer: scripts and this site's storage, no page navigation or forms; shop links
  // may open in a new tab
  frame.setAttribute('sandbox', 'allow-scripts allow-same-origin allow-pointer-lock allow-downloads allow-modals allow-popups allow-popups-to-escape-sandbox');
  frame.src = `/x/${it.pid}/index.html`;
  $('stage').querySelector('iframe')?.remove();
  $('stage').append(frame);
  $('stage').hidden = false;
  $('gate').hidden = true;
}

$('back').addEventListener('click', () => {
  current?.stop();
  $('stage').querySelector('iframe')?.remove();
  $('stage').hidden = true;
  $('gate').hidden = false;
  document.title = document.documentElement.dataset.title || 'Our work · ASTRA DWELL';
});

start();

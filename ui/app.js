'use strict';
// All screens, drawn with Preact (ui/vendor): a screen describes what it shows, and Preact
// changes only what differs on the page, so a redraw does not disturb a click, a text box or
// an open list. Every text that came from the network (host names, paths) is set as text,
// never as HTML.

// Languages: every text on screen goes through tx(). The key is the Hebrew text the screens were
// written in; the English text comes from I18N_EN (ui/i18n-en.js). The page's <html lang> (set by
// the tray from the user's setting) chooses. `{name}` in a text is filled from `vars`, so each
// language keeps its own word order.
const LANG = document.documentElement.lang === 'he' ? 'he' : 'en';
const LOCALE = LANG === 'he' ? 'he-IL' : 'en-GB';
// The page's start side, for left-to-right texts (addresses, paths) that sit at it in both languages.
const PAGE_START = LANG === 'he' ? 'right' : 'left';
// Table columns that hold a tag or buttons. Each row is its own grid, so a column sized by its
// content would differ between the header and the rows: fixed widths, per language (English words
// are longer).
const COL_DIR = LANG === 'he' ? '76px' : '112px';
const COL_ACTS = LANG === 'he' ? '130px' : '196px';
const COL_ACT = LANG === 'he' ? '64px' : '84px';
function tx(he, vars, ctx) {
  const en = typeof I18N_EN !== 'undefined' ? I18N_EN : {};
  // `ctx` tells apart one Hebrew word with two English ones (חסום: "Block" on a button, "Blocked" as a state).
  let s = LANG === 'he' ? he : ctx && en[ctx + '|' + he] !== undefined ? en[ctx + '|' + he] : en[he] !== undefined ? en[he] : he;
  if (vars) s = s.replace(/\{(\w+)\}/g, (m, k) => (vars[k] === undefined ? m : vars[k]));
  return s;
}
// A phrase that continues a sentence ("Block" + "for an hour"): English starts it in lower case.
const lc = (s) => (LANG === 'en' && s ? s.charAt(0).toLowerCase() + s.slice(1) : s);

// Element properties whose `false` matters (an unchecked box must be unchecked again).
const PROPS = new Set(['checked', 'selected', 'disabled', 'hidden', 'value', 'indeterminate']);
function h(tag, attrs, ...kids) {
  const a = {};
  for (const [k, v] of Object.entries(attrs || {})) {
    // An attribute that is false or missing is left out (CSS like [data-on] tests presence).
    if ((v === null || v === undefined || v === false) && !PROPS.has(k)) continue;
    // No browser tooltips: a title becomes our own hover card (one look, one delay everywhere),
    // and stays readable to screen readers.
    if (k === 'title' && typeof v === 'string' && tag !== 'title') {
      if (!attrs['data-tip']) a['data-tip'] = v;
      a['aria-description'] = v;
      continue;
    }
    a[k] = v === true && !PROPS.has(k) ? '' : v;
  }
  return preact.h(tag, a, ...kids);
}

// Draws `view` into the page (only the differences, after the first time).
// A table wider than its card scrolls sideways; when its own scrollbar is below the window,
// a copy of it stays at the bottom of the window, so it is always clear that it scrolls.
const hbar = (() => {
  let bar = null, inner = null, target = null, syncing = false;
  function make() {
    bar = document.createElement('div'); bar.className = 'hbar'; bar.hidden = true;
    inner = document.createElement('div'); bar.append(inner); document.body.append(bar);
    bar.addEventListener('scroll', () => { if (target && !syncing) { syncing = true; target.scrollLeft = bar.scrollLeft; syncing = false; } });
  }
  function onTarget() { if (!syncing && bar) { syncing = true; bar.scrollLeft = target.scrollLeft; syncing = false; } }
  function update() {
    if (!bar) make();
    let pick = null;
    for (const el of document.querySelectorAll('#app .scroll')) {
      const r = el.getBoundingClientRect();
      if (el.scrollWidth > el.clientWidth + 1 && r.top < innerHeight - 40 && r.bottom > innerHeight) { pick = el; break; }
    }
    if (target && target !== pick) target.removeEventListener('scroll', onTarget);
    if (!pick) { bar.hidden = true; target = null; return; }
    if (target !== pick) { target = pick; target.addEventListener('scroll', onTarget); }
    const r = pick.getBoundingClientRect();
    bar.dir = getComputedStyle(pick).direction;
    // In right-to-left pages the window's own scrollbar sits on the left, and a fixed element's
    // "left: 0" does not always match where the page's coordinates start: measure the difference.
    bar.style.left = '0px'; bar.style.width = '1px'; bar.hidden = false;
    const shift = bar.getBoundingClientRect().left;
    bar.style.left = (r.left - shift) + 'px'; bar.style.width = r.width + 'px';
    inner.style.width = pick.scrollWidth + 'px';
    bar.hidden = false;
    syncing = true; bar.scrollLeft = pick.scrollLeft; syncing = false;
  }
  addEventListener('scroll', update, { passive: true });
  addEventListener('resize', update);
  return update;
})();

function show(view) {
  // Scrolled down a live list: keep the row in front of the reader where it is, however many
  // rows arrive above it.
  let anchor = null;
  if (window.scrollY > 40) {
    for (const el of document.querySelectorAll('#app [data-k]')) {
      const top = el.getBoundingClientRect().top;
      if (top >= 0) { anchor = { k: el.dataset.k, top }; break; }
    }
  }
  const root = document.getElementById('app');
  // The loading circle from the page itself goes once the screen draws.
  if (root.hasAttribute('data-loading')) { root.removeAttribute('data-loading'); root.textContent = ''; }
  preact.render(view, root);
  if (anchor) {
    const el = [...document.querySelectorAll('#app [data-k]')].find((x) => x.dataset.k === anchor.k);
    if (el) window.scrollBy(0, el.getBoundingClientRect().top - anchor.top);
  }
  setTimeout(hbar, 0);
  setTimeout(scrollFades, 0);
  reportTiming();
}

// A table that scrolls sideways fades out at the side where more of it is hidden, so it is
// clear there is more even without noticing the scrollbar.
function scrollFades() {
  for (const el of document.querySelectorAll('.scroll')) fadeOf(el);
}
function fadeOf(el) {
  const max = el.scrollWidth - el.clientWidth;
  if (max <= 1) { delete el.dataset.fade; return; }
  // Right to left, scrollLeft is 0 at the right end and goes negative toward the left; left to
  // right it is 0 at the left end.
  const rtl = getComputedStyle(el).direction === 'rtl';
  const fromLeft = rtl ? max - Math.abs(el.scrollLeft) : el.scrollLeft;
  const left = fromLeft > 1, right = max - fromLeft > 1;
  // The scrollbars stay out of the fade: their sizes (the up-down one is on the start side).
  el.style.setProperty('--sbv', Math.max(0, el.offsetWidth - el.clientWidth) + 'px');
  el.style.setProperty('--sbh', Math.max(0, el.offsetHeight - el.clientHeight) + 'px');
  el.dataset.fade = left && right ? 'both' : left ? 'left' : right ? 'right' : '';
}
document.addEventListener('scroll', (e) => { if (e.target.classList && e.target.classList.contains('scroll')) fadeOf(e.target); }, true);
window.addEventListener('resize', () => scrollFades());

// Our windows (WebView2) have a direct line to the program around them. The pages reach
// the engine only through it: nothing listens on the network.
const HOST = window.chrome && window.chrome.webview ? window.chrome.webview : null;
let apiSeq = 0;
const apiWaiting = new Map();
let changedWaiters = [];
if (HOST) HOST.addEventListener('message', (e) => {
  const m = e.data || {};
  if (m.type === 'api' && apiWaiting.has(m.id)) {
    apiWaiting.get(m.id)(m.answer);
    apiWaiting.delete(m.id);
  } else if (m.type === 'program' && document.body.dataset.page !== 'prompt') {
    openProgram({ name: m.name, path: m.path, service: m.service });
  } else if (m.type === 'show' && window.onPopupShow) {
    // The question window is about to show again (its page stayed loaded while hidden).
    window.onPopupShow(m);
  } else if (m.type === 'open' && SCREENS[m.page] && document.body.dataset.page !== 'prompt') {
    // From the tray menu: switch screens in place.
    openScreen(m.page, m.page + '.html');
  } else if (m.type === 'changed') {
    // "state": rules, decisions, settings. "log": only new connections.
    const what = m.what || 'state';
    const keep = [];
    for (const w of changedWaiters) (w.wants.includes(what) ? w.resolve() : keep.push(w));
    changedWaiters = keep;
  }
});

// The user is in the middle of something (a click, typing, an open list): a redraw now would
// swallow the click or close the list, so it waits.
let lastInput = 0;
for (const ev of ['pointerdown', 'keydown', 'wheel']) document.addEventListener(ev, () => { lastInput = Date.now(); }, true);
const busyHand = () => Date.now() - lastInput < 700 || (document.activeElement && document.activeElement.tagName === 'SELECT');

// True when `data` differs from what was last drawn under `tag` (or the last drawing is old,
// so times like "in 5 minutes" stay right).
const drawn = {};
function fresh(tag, data) {
  const text = JSON.stringify(data, (k, v) => (k === 'now' ? undefined : v));
  const d = drawn[tag];
  if (d && d.text === text && Date.now() - d.at < 20000) return false;
  drawn[tag] = { text, at: Date.now() };
  return true;
}

const apiTimes = [];
// The last answer to each GET, so a screen can appear at once with what was there, and then
// refresh (see `follow`).
const apiCache = {};
let preferCache = false;
async function api(path, body, opts) {
  if (!HOST) throw new Error(tx('המסך הזה נפתח רק מתוך חומת האש'));
  if (body === undefined && preferCache && apiCache[path]) return apiCache[path];
  const gen = screenGen;
  const id = ++apiSeq;
  const started = performance.now();
  const answer = await new Promise((resolve) => {
    apiWaiting.set(id, resolve);
    HOST.postMessage(JSON.stringify({
      type: 'api', id, path,
      method: body === undefined ? 'GET' : 'POST',
      body: body === undefined ? '' : JSON.stringify(body),
    }));
  });
  // The screen changed meanwhile: this answer belongs to the old one, which must not draw.
  if (gen !== screenGen && !(opts && opts.keep)) return new Promise(() => {});
  if (apiTimes.length < 5) apiTimes.push(path + ' ' + Math.round(performance.now() - started) + 'ms');
  if (!answer || answer.ok === false) throw new Error((answer && answer.error) || tx('המנוע לא עונה'));
  if (body === undefined) apiCache[path] = answer;
  return answer;
}

// Once per screen, after it first appears: how long that took, and where (to tray.log).
let perfSent = false;
let navStarted = 0;
function reportTiming() {
  if (perfSent || !HOST) return;
  perfSent = true;
  const t = performance.timing;
  const first = navStarted === 0;
  HOST.postMessage(JSON.stringify({ type: 'perf', page: document.body.dataset.page,
    text: 'shown after ' + Math.round(performance.now() - navStarted) + 'ms' +
      (first ? ' (page loaded ' + (t.domContentLoadedEventEnd - t.navigationStart) + 'ms)' : ' (switched in place)') +
      '; requests: ' + apiTimes.join(', ') }));
}

// Calls `refresh` now and again each time the engine reports a change (no polling).
// `wants`: which kinds of change matter to this screen.
async function follow(refresh, skip, wants) {
  wants = Array.isArray(wants) ? wants : ['state'];
  const mine = screenGen;
  // Draw at once from what earlier screens already fetched, then fetch fresh.
  preferCache = true;
  try { await refresh(); } finally { preferCache = false; }
  while (mine === screenGen) {
    if (!(skip && skip())) await refresh();
    // The next change, or 30 seconds at most (in case one was missed).
    await new Promise((resolve) => { changedWaiters.push({ wants, resolve }); setTimeout(resolve, 30000); });
    while (busyHand()) await new Promise((r) => setTimeout(r, 250));
  }
}

// ---- moving between screens of the main window without reloading the page

let screenGen = 0;
const timers = [];
// Like setInterval, but stopped when the screen changes.
function every(ms, fn) { timers.push(setInterval(fn, ms)); }

// Minutes from now until 8:00 tomorrow.
function untilMorning() {
  const t = new Date(); t.setDate(t.getDate() + 1); t.setHours(8, 0, 0, 0);
  return Math.max(1, Math.round((t - Date.now()) / 60000));
}

const SCREENS = {
  decide: [tx('החלטות שמחכות'), () => promptPage('main')],
  now: [tx('עכשיו'), () => nowPage('now')],
  temps: [tx('חוקים זמניים'), () => nowPage('temps')],
  rules: [tx('תוכנות וחוקים'), () => rulesPage()],
  allrules: [tx('כל החוקים'), () => allRulesPage()],
  log: [tx('יומן חיבורים'), () => logPage()],
  settings: [tx('הגדרות'), () => settingsPage()],
};

function openScreen(page, push) {
  screenGen++;
  window.redrawScreen = null;
  timers.splice(0).forEach(clearInterval);
  // A new screen draws even when its data did not change since it was last shown.
  for (const k of Object.keys(drawn)) delete drawn[k];
  perfSent = false;
  apiTimes.length = 0;
  navStarted = performance.now();
  document.body.dataset.page = page;
  document.title = 'NetVeto: ' + SCREENS[page][0];
  if (push) history.pushState({ page }, '', push);
  window.scrollTo(0, 0);
  SCREENS[page][1]();
}

// Links to another screen switch in place (the popup keeps ordinary behaviour).
document.addEventListener('click', (e) => {
  const a = e.target.closest && e.target.closest('a[href]');
  if (!a || document.body.dataset.page === 'prompt' || e.ctrlKey || e.shiftKey) return;
  const url = new URL(a.getAttribute('href'), location.href);
  const page = url.pathname.replace(/^.*\//, '').replace(/\.html$/, '');
  if (url.origin !== location.origin || !SCREENS[page]) return;
  e.preventDefault();
  openScreen(page, url.pathname + url.hash);
});
window.addEventListener('popstate', () => {
  const page = location.pathname.replace(/^.*\//, '').replace(/\.html$/, '');
  if (SCREENS[page]) openScreen(page, null);
});

const PORTS = { 80: tx('אתר'), 443: tx('אתר'), 53: 'DNS', 22: 'SSH', 25: tx('דואר'), 465: tx('דואר'), 587: tx('דואר'), 993: tx('דואר'), 995: tx('דואר'), 143: tx('דואר'), 110: tx('דואר'), 3389: tx('שולחן עבודה מרוחק'), 123: tx('שעון'), 5353: tx('גילוי מכשירים ברשת'), 5355: tx('גילוי מכשירים ברשת'), 1900: tx('גילוי מכשירים ברשת'), 137: tx('שמות מחשבים ברשת (NetBIOS)'), 138: tx('הודעות ברשת המקומית (NetBIOS)'), 139: tx('שיתוף קבצים (NetBIOS)'), 445: tx('שיתוף קבצים (SMB)'), 67: tx('קבלת כתובת (DHCP)'), 68: tx('קבלת כתובת (DHCP)') };
// Ping and other network control messages: a protocol with no ports.
const isIcmp = (proto) => proto === 'icmp' || proto === 'icmpv6';
function kind(port, proto) {
  if (isIcmp(proto)) return tx('פינג (') + proto.toUpperCase() + ')';
  const p = proto ? proto.toUpperCase() + ' ' : '';
  const name = PORTS[port];
  if (name) return name + ', ' + p + port;
  // The official registration (IANA). A program may use a port for something else entirely.
  const reg = typeof IANA === 'undefined' ? null : (proto === 'udp' && IANA.u[port]) || IANA.t[port];
  if (reg) return tx('פורט ') + p + port + tx(' (רשום ל: ') + reg + ')';
  return tx('פורט ') + p + port;
}
// A short note at the bottom of the window that goes away by itself ("copied").
let toastTimer = 0;
function toast(text) {
  let t = document.getElementById('toast');
  if (!t) { t = document.createElement('div'); t.id = 'toast'; t.setAttribute('role', 'status'); document.body.append(t); }
  t.textContent = text; t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.hidden = true; }, 1600);
}

// Text that a click copies (an address, a host name).
function copyable(text, cls) {
  return h('button', { class: 'copy mono' + (cls ? ' ' + cls : ''), title: tx('לחץ להעתקה'),
    onclick: (e) => {
      e.stopPropagation();
      const done = () => toast('הועתק: ' + text);
      if (navigator.clipboard) navigator.clipboard.writeText(text).then(done, () => toast('לא הצלחתי להעתיק'));
    } }, text);
}

// A port in a table: just "UDP 1900", and a "?" whose hover text says what it is.
function portCell(port, proto) {
  if (isIcmp(proto)) return h('span', { class: 'portcell' }, h('span', { class: 'tipped', 'data-tip': tx('פינג והודעות הבקרה של הרשת. אין לו פורטים.') }, proto.toUpperCase()));
  const name = PORTS[port];
  const reg = typeof IANA === 'undefined' ? null : (proto === 'udp' && IANA.u[port]) || IANA.t[port];
  const tip = name ? name : reg ? tx('רשום ב-IANA ל: ') + reg + tx('\nתוכנה יכולה להשתמש בפורט גם לדבר אחר.') : null;
  return h('span', { class: 'portcell' }, h('span', { class: 'num' + (tip ? ' tipped' : ''), 'data-tip': tip }, (proto ? proto.toUpperCase() + ' ' : '') + port));
}

function aboutProgram(p) {
  if (p.path === 'System') return tx('System הוא Windows עצמו (הליבה), לא תוכנה. דרכו עוברים בעיקר שיתוף קבצים ומדפסות ברשת המקומית. אין מאחוריו שירות מסוים שאפשר לזהות; הפורט רומז מה זה.');
  if (!p.service && /(^|\\)svchost\.exe$/i.test(p.path)) return tx('svchost.exe שבו רצים כמה שירותים יחד, ולכן אי אפשר לדעת איזה מהם. ההחלטה תחול על כולם.');
  return null;
}

// `others`: more names for the same address; `moreIps`: more addresses for the same server.
// Both show as a tag whose tooltip lists everything.
function hostCell(host, others, reverse, ip, port, moreIps) {
  others = others || [];
  moreIps = moreIps || [];
  const line = h('span', { class: 'hostline' },
    h('span', { class: 'mono', 'data-tip': host || ip, 'data-tip-if-cut': 'self' }, host || ip),
    others.length ? h('span', { class: 'ico', 'data-tip': tx('עוד ') + others.length + tx(' שמות לאותה כתובת:\n') + [host].concat(others).join('\n'), 'aria-label': tx('עוד ') + others.length + tx(' שמות') }, icon('list', 14), '+' + others.length) : null,
    host && reverse ? h('span', { class: 'ico', 'data-tip': tx('השם נמצא בחיפוש הפוך של הכתובת, לא מהשאלה של התוכנה'), 'aria-label': tx('חיפוש הפוך') }, icon('search', 14)) : null,
    localKind(ip) ? h('span', { class: 'ico local', 'data-tip': localKind(ip) + tx(': הכתובת לא יוצאת לאינטרנט, היא בתוך הרשת שלך (בבית או ב-VPN).'), 'aria-label': localKind(ip) }, icon('home', 14)) : null,
  );
  const addrText = port ? ip + ' : ' + port : ip;
  const addr = host
    ? h('span', { class: 'addrline' }, h('span', { class: 'mono addr' }, addrText),
        moreIps.length ? h('span', { class: 'ico', 'data-tip': tx('עוד ') + moreIps.length + tx(' כתובות לאותו שרת:\n') + [ip].concat(moreIps).join('\n'), 'aria-label': tx('עוד ') + moreIps.length + tx(' כתובות') }, icon('pin', 14), '+' + moreIps.length) : null)
    : null;
  return h('span', { class: 'hostcell' }, line, addr);
}

// "לפני 12 שניות"
function ago(unix, now) {
  const s = Math.max(0, now - unix);
  if (s < 5) return tx('עכשיו');
  if (s < 60) return tx('לפני ') + s + tx(' שנ׳');
  if (s < 3600) return tx('לפני ') + Math.floor(s / 60) + tx(' דק׳');
  return tx('לפני ') + Math.floor(s / 3600) + tx(' שע׳');
}

// The reason column: what kind of reason (a chip), then the details.
const WHY = {
  rule: [tx('חוק'), 'ask'],
  program: [tx('החלטה על כל התוכנה'), 'ask'],
  default: [tx('ברירת מחדל'), 'new'],
  windows: ['Windows', 'block'],
  off: [tx('הגנה כבויה'), 'allow'],
  other: [tx('תוכנה אחרת'), 'ask'],
};
function whyCell(e) {
  const k = WHY[e.why_kind];
  // To the rule that decided it, or to the question still waiting about it.
  const go = e.pkey ? h('button', { class: 'btn link small', onclick: () => { pendingPick = e.pkey; openScreen('rules', 'rules.html'); } }, tx('לחוק ←'))
    : e.why_kind === 'default' && !e.allowed ? h('button', { class: 'btn link small', onclick: () => openScreen('decide', 'decide.html') }, tx('להחלטה ←')) : null;
  // Two short lines: the kind and the way to it; the reason itself (whole on hover).
  return h('span', { style: 'display:flex;flex-direction:column;gap:3px;min-width:0' },
    h('span', { class: 'row', style: 'gap:4px 8px;flex-wrap:wrap' }, k ? h('span', { class: 'chip ' + k[1], style: 'font-weight:600' }, k[0]) : null, go),
    h('span', { class: 'muted small one-line', 'data-tip': e.why, 'data-tip-if-cut': 'self' }, e.why));
}

function clock(unix) {
  const d = new Date(unix * 1000);
  return String(d.getHours()).padStart(2, '0') + ':' + String(d.getMinutes()).padStart(2, '0');
}

function left(expiry, now) {
  if (!expiry || expiry.kind === 'never') return tx('תמיד');
  if (expiry.kind === 'until_restart') return tx('עד הפעלה מחדש');
  const s = expiry.unix - now;
  if (s <= 0) return tx('נגמר');
  if (s < 60) return s + tx(' שניות');
  if (s < 3600) return Math.ceil(s / 60) + tx(' דקות');
  return Math.round(s / 360) / 10 + tx(' שעות');
}
function leftSort(expiry, now) {
  if (!expiry || expiry.kind === 'never') return 2e9;
  if (expiry.kind === 'until_restart') return 1e9;
  return expiry.unix - now;
}

function describeTarget(t) {
  if (!t.host && !t.address && !t.web && !t.ports && !t.proto) return { label: tx('הכול'), what: tx('כל חיבור'), mono: false };
  if (t.web && !t.host && !t.address) return { label: tx('סוג תקשורת'), what: tx('אתרים (פורטים 80, 443)'), mono: false };
  if (isIcmp(t.proto)) {
    const where = t.host || t.address;
    return where ? { label: tx('פינג אל ') + (t.host ? tx('שרת') : tx('כתובת')), what: where, mono: true } : { label: tx('סוג תקשורת'), what: kind(0, t.proto), mono: false };
  }
  if (t.host) return { label: t.ports ? kind(+t.ports, t.proto) + tx(' אל שרת') : tx('שרת'), what: t.host, mono: true };
  if (t.address) return { label: t.ports ? kind(+t.ports, t.proto) + tx(' אל כתובת') : (t.address.includes('/') || t.address.includes('-') ? tx('טווח כתובות') : tx('כתובת')), what: t.address, mono: true };
  return { label: tx('סוג תקשורת'), what: kind(+t.ports, t.proto), mono: false };
}

// A rule's direction: true = going out, false = coming in, 'both'.
// The direction mark, the same everywhere: a computer screen with an arrow leaving it upward
// (outgoing) or coming down into it (incoming). The user's choice, 2026-11-29.
function dirIcon(kind, size) {
  const screen = ['M4.5 12h15a1 1 0 0 1 1 1v6a1 1 0 0 1-1 1h-15a1 1 0 0 1-1-1v-6a1 1 0 0 1 1-1z', 'M9 23h6', 'M12 20v3'];
  const arrows = kind === 'both' ? ['M9 9V2', 'm6.5 4.5 2.5-2.5 2.5 2.5', 'M15 2v7', 'm12.5 6.5 2.5 2.5 2.5-2.5']
    : kind === 'in' ? ['M12 1.5V9', 'm8 5 4 4 4-4'] : ['M12 9V1.5', 'm8 5.5 4-4 4 4'];
  return svg(screen.concat(arrows), size || 16, 2.2);
}

function dirChip(outbound) {
  const [text, tip] = outbound === 'both' ? [tx('שני הכיוונים'), tx('חל גם על יציאה וגם על כניסה')]
    : outbound ? [tx('יוצא'), tx('חיבורים שהתוכנה פותחת אל הרשת')] : [tx('נכנס'), tx('חיבורים של מחשבים אחרים אל התוכנה')];
  // The same colors as the question window's direction tag: blue going out, purple coming in.
  const kind = outbound === 'both' ? 'both' : outbound ? 'out' : 'in';
  return h('span', { class: 'chip dir ' + kind, title: tip }, dirIcon(kind), text);
}

// An inbound rule: from which computer or network, to which port here.
function describeIn(t) {
  const from = !t.address ? tx('מכל מחשב, מכל מקום')
    : t.address.startsWith('10.0.0.0/8,') || t.address.startsWith('fc00::/7') ? tx('מכל מחשב ברשת המקומית')
    : t.address.includes('/') ? tx('מהרשת ') + t.address : tx('מהמחשב ') + t.address;
  return { label: tx('כניסה מבחוץ'), what: from + (t.ports ? tx(', לפורט ') + t.ports + (t.proto ? ' ' + t.proto.toUpperCase() : '') : tx(', לכל פורט')), mono: false };
}
const describeRule = (r) => r.inbound ? describeIn(r.target) : describeTarget(r.target);
// A date and time in figures only: 25.11.2026 22:37.
const stamp = (unix) => {
  const d = new Date(unix * 1000), p = (n) => String(n).padStart(2, '0');
  return p(d.getDate()) + '.' + p(d.getMonth() + 1) + '.' + d.getFullYear() + ' ' + p(d.getHours()) + ':' + p(d.getMinutes());
};
const dateText = (unix) => new Date(unix * 1000).toLocaleString(LOCALE, { dateStyle: 'short', timeStyle: 'short' });

// ---- what is known about a program file (checked by the engine on this computer)

const facts = {};      // path|service -> { loading } | { info, about } | { error }
const vtRes = {};      // sha256 -> { loading } | answer
const explainRes = {}; // path|service -> { loading } | answer

function loadFacts(path, service, redraw) {
  const k = path + '|' + (service || '');
  if (!facts[k]) {
    facts[k] = { loading: true };
    api('/api/program-info', { path, service: service || '' }, { keep: true })
      .then((r) => { facts[k] = r; redraw(); })
      .catch((e) => { facts[k] = { error: e.message }; redraw(); });
  }
  return facts[k];
}

// VirusTotal, kept by fingerprint (by the engine too, so asking again is free).
function vtPart(f, path, redraw, compact) {
  const sha = f.info && f.info.sha256;
  if (!sha) return null;
  const r = vtRes[sha];
  const ask = (refresh) => {
    vtRes[sha] = { loading: true }; redraw();
    api('/api/lookup/virustotal', { path, refresh: !!refresh }, { keep: true })
      .then((x) => { vtRes[sha] = x; redraw(); })
      .catch((e) => { vtRes[sha] = { error: e.message, needKey: /מפתח/.test(e.message) }; redraw(); });
  };
  if (compact) {
    // A small icon; everything it knows on hover, with "ask again".
    const badge = (cls, tipLines, onclick, extra) => h('span', { class: 'vt-wrap small' },
      h('button', { class: 'chip fbadge vt ' + cls, 'aria-label': tipLines[0], onclick }, VT_MARK(), extra ? ' ' + extra : null),
      h('span', { class: 'vt-card', role: 'tooltip' }, tipLines.filter(Boolean).map((l, i) => h('span', { style: i ? null : 'font-weight:700' }, l)),
        r && r.checkedAt ? h('span', { class: 'row', style: 'gap:6px;justify-content:space-between;flex-wrap:nowrap' },
          h('span', { class: 'muted' }, tx('נבדק ') + dateText(r.checkedAt)),
          h('button', { class: 'btn small-btn icon-btn', onclick: (e) => { e.stopPropagation(); ask(true); } }, icon('refresh', 14), tx('בדוק שוב'))) : null));
    const site = () => HOST && HOST.postMessage(JSON.stringify({ type: 'open-url', url: 'https://www.virustotal.com/gui/file/' + sha }));
    if (!r) return badge('neutral', [tx('בדיקה ב-VirusTotal'), tx('לחיצה שולחת רק את טביעת האצבע של הקובץ, לא את הקובץ.')], () => ask(false));
    if (r.loading) return badge('neutral', [tx('שואל את VirusTotal…')], null, '…');
    if (r.error) return badge('block', ['VirusTotal: ' + r.error, r.needKey ? tx('המפתח נקבע במסך ההגדרות.') : tx('לחיצה מנסה שוב.')], () => ask(false));
    if (!r.found) return badge('ask', [tx('VirusTotal לא מכיר את הקובץ'), tx('אף אחד עוד לא שלח את הגרסה הזו לבדיקה. נפוץ בתוכנות פרטיות או חדשות מאוד.'), tx('לחיצה פותחת את VirusTotal.')], site);
    const bad = r.malicious + r.suspicious;
    return badge(bad ? 'block' : 'allow', [bad + tx(' מתוך ') + r.engines + tx(' מנועים ב-VirusTotal מזהים כמזיק'), r.label ? tx('סיווג נפוץ: ') + r.label : null,
      r.firstSeen ? tx('נראה לראשונה ') + dateText(r.firstSeen) : null, tx('לחיצה פותחת את הדוח המלא.')], site, bad ? String(bad) : null);
  }
  if (!r) return h('button', { class: 'btn small-btn', title: tx('שולח ל-VirusTotal רק את טביעת האצבע של הקובץ, לא את הקובץ'), onclick: () => ask(false) }, tx('בדוק ב-VirusTotal'));
  if (r.loading) return h('span', { class: 'muted small' }, tx('שואל את VirusTotal…'));
  if (r.error) return h('span', { class: 'small', style: 'color:var(--bad-ink)' }, r.error, ' ',
    r.needKey ? h('a', { href: 'settings.html' }, tx('להגדרות')) : h('button', { class: 'btn link icon-only small-icon', title: tx('נסה שוב'), 'aria-label': tx('נסה שוב'), onclick: () => ask(false) }, icon('refresh', 16)));
  // The result itself opens the file's page on VirusTotal.
  const openSite = () => HOST && HOST.postMessage(JSON.stringify({ type: 'open-url', url: 'https://www.virustotal.com/gui/file/' + sha }));
  // The answer is kept; the round arrow asks VirusTotal again (engines learn, and an unknown
  // file may have been sent since). A new version of the program is checked anew by itself.
  // On hover: what else VirusTotal said, when it was asked, and asking it again.
  const card = (lines) => h('span', { class: 'vt-card', role: 'tooltip' },
    lines.filter(Boolean).map((l) => h('span', {}, l)),
    r.checkedAt ? h('span', { class: 'row', style: 'gap:6px;justify-content:space-between;flex-wrap:nowrap' },
      h('span', { class: 'muted' }, tx('נבדק ') + dateText(r.checkedAt)),
      h('button', { class: 'btn small-btn icon-btn', onclick: (e) => { e.stopPropagation(); ask(true); } }, icon('refresh', 14), tx('בדוק שוב'))) : null);
  if (!r.found) return h('span', { class: 'vt-wrap small' },
    h('button', { class: 'chip ask chip-link', onclick: openSite }, tx('VirusTotal: לא מכיר את הקובץ ↗')),
    card([tx('אף אחד עוד לא שלח את הגרסה הזו לבדיקה. נפוץ בתוכנות פרטיות או חדשות מאוד.'), tx('לחיצה פותחת את VirusTotal.')]));
  const bad = r.malicious + r.suspicious;
  return h('span', { class: 'vt-wrap small' },
    h('button', { class: 'chip chip-link ' + (bad ? 'block' : 'allow'), onclick: openSite },
      'VirusTotal: ' + (bad ? bad + tx(' מתוך ') + r.engines + tx(' מזהים כמזיק') : tx('0 מתוך ') + r.engines + tx(' מזהים כמזיק')) + ' ↗'),
    card([r.label ? tx('סיווג נפוץ: ') + r.label : null, r.firstSeen ? tx('נראה לראשונה ') + dateText(r.firstSeen) : null, tx('לחיצה פותחת את הדוח המלא.')]));
}

// The program's signature, and VirusTotal. `full`: also the fingerprint (the program panel).
// What the signature means, in plain words: the first line answers, the second says why it
// matters. Used by the icon in the question window and by the chip in the main window.
function sigText(i) {
  const who = i.signer || tx('לא ידוע');
  if (i.signature === 'missing') return tx('קובץ התוכנה כבר לא נמצא במקום הזה.');
  if (i.signature === 'signed') return i.signed_by === 'catalog'
    ? tx('קובץ של Windows עצמו, חתום על ידי ') + who + tx('.\nזה אומר שהוא לא שונה מאז שהגיע מ-Microsoft.')
    : tx('חתום על ידי ') + who + tx('.\nזה אומר שהקובץ באמת מהיצרן הזה ולא שונה מאז.');
  if (i.signature === 'invalid') return tx('החתימה של הקובץ פגומה.\nייתכן שמישהו שינה אותו אחרי שנחתם. כדאי לבדוק אותו לפני שמאשרים.');
  return tx('הקובץ לא חתום, אז אי אפשר לדעת מי יצר אותו.\nזה נפוץ בתוכנות קטנות ובקוד פתוח, אבל גם ברוב התוכנות הזדוניות.');
}

function programFacts(path, redraw, service, full, compact) {
  if (!path || !/[\\/]/.test(path)) return null; // by file name only, or "System"
  const f = loadFacts(path, service, redraw);
  if (compact) {
    // Icons only (the question window): the words are on hover.
    if (f.loading || f.error) return null;
    const i = f.info;
    if (i.signature === 'missing') return h('span', { class: 'chip fbadge ask', 'data-tip': sigText(i) }, icon('signone', 20));
    const sig = h('span', { class: 'chip fbadge ' + (i.signature === 'signed' ? 'allow' : i.signature === 'invalid' ? 'block' : 'ask'), 'data-tip': sigText(i) },
      icon(i.signature === 'signed' ? 'sigok' : i.signature === 'invalid' ? 'sigbad' : 'signone', 20));
    return h('span', { class: 'p-checks' }, sig, vtPart(f, path, redraw, true));
  }
  if (f.loading) return h('div', { class: 'facts muted small' }, tx('בודק את חתימת התוכנה…'));
  if (f.error) return h('div', { class: 'facts muted small' }, tx('לא הצלחתי לבדוק את התוכנה: ') + f.error);
  const i = f.info;
  if (i.signature === 'missing') return h('div', { class: 'facts muted small' }, tx('קובץ התוכנה כבר לא נמצא במקום הזה.'));
  const sig = i.signature === 'signed'
    ? h('span', { class: 'chip allow', 'data-tip': sigText(i) }, '✓ ' + (i.signed_by === 'catalog' ? tx('חלק מ-Windows, חתום: ') : tx('חתום: ')) + (i.signer || tx('לא ידוע')))
    : i.signature === 'invalid'
      ? h('span', { class: 'chip block', 'data-tip': sigText(i) }, tx('✗ חתימה פגומה'))
      : h('span', { class: 'chip ask', 'data-tip': sigText(i) }, tx('לא חתום'));
  return h('div', { class: 'facts' },
    h('div', { class: 'row', style: 'gap:8px;flex-wrap:wrap;align-items:center' }, sig, vtPart(f, path, redraw)),
    full && i.sha256 ? h('details', { class: 'small muted' }, h('summary', {}, tx('פרטים טכניים')),
      h('div', { class: 'row', style: 'gap:8px;flex-wrap:wrap;margin-top:4px' },
        h('span', { class: 'mono', style: 'overflow-wrap:anywhere' }, 'SHA-256 ' + i.sha256),
        h('button', { class: 'btn link small', onclick: () => navigator.clipboard && navigator.clipboard.writeText(i.sha256) }, tx('העתק')))) : null);
}

// A button that opens a short menu of choices (lengths of time, mostly). `items`: [label, run].
let openMenu = null;
function menuButton(id, label, items, redraw, opts) {
  opts = opts || {};
  return h('span', { class: 'menu-wrap' },
    h('button', { class: 'btn icon-btn' + (opts.cls ? ' ' + opts.cls : ''), 'aria-haspopup': 'menu', 'aria-expanded': openMenu === id ? 'true' : 'false', title: opts.title || null,
      onclick: (e) => { e.stopPropagation(); openMenu = openMenu === id ? null : id; redraw(); } }, label, CHEV()),
    openMenu === id ? h('div', { class: 'menu down', role: 'menu' },
      items.map(([l, run]) => h('button', { role: 'menuitem', onclick: (e) => { e.stopPropagation(); openMenu = null; run(); } }, l))) : null);
}
document.addEventListener('click', () => { if (openMenu) { openMenu = null; if (window.redrawScreen) window.redrawScreen(); } });

// "?" next to a program's name: what Windows says about it, a web search, and "explain to me".
let aboutOpen = null;
function aboutButton(p, redraw) {
  if (!p.path || !/[\\/]/.test(p.path)) return null;
  const k = p.path + '|' + (p.service || '');
  const open = aboutOpen === k;
  return h('span', { class: 'menu-wrap' },
    h('button', { class: 'btn link icon-only about-btn', 'aria-expanded': open ? 'true' : 'false', 'aria-label': tx('מה זה?'), title: tx('מה זה?'),
      onclick: (e) => { e.stopPropagation(); aboutOpen = open ? null : k; redraw(); } }, icon('help', 18)),
    open ? aboutCard(p, redraw) : null);
}

// `inline`: inside the question window, under its title (opened by the program's name), so it
// grows the window instead of floating over it.
function aboutCard(p, redraw, inline) {
  const k = p.path + '|' + (p.service || '');
  const f = loadFacts(p.path, p.service, redraw);
  const a = (f && f.about) || {};
  const file = p.path.split('\\').pop();
  // A Windows service is searched by its own name (svchost.exe only hosts it).
  const q = p.service
    ? '"' + (a.service || p.name) + '" Windows service ' + p.service + ' what is it'
    : [file, a.product && a.product !== p.name ? a.product : null, 'what is it why network'].filter(Boolean).join(' ');
  const ex = explainRes[k];
  const explain = (refresh) => {
    explainRes[k] = { loading: true }; redraw();
    api('/api/explain', { path: p.path, service: p.service || '', name: p.name, refresh: !!refresh }, { keep: true })
      .then((x) => { explainRes[k] = x; redraw(); })
      .catch((e) => { explainRes[k] = { error: e.message, needKey: /מפתח/.test(e.message) }; redraw(); });
  };
  // Windows' own texts are mostly English: each keeps its own direction (no period at the start).
  const line = (label, v) => v ? [h('span', { class: 'muted' }, label), h('bdi', {}, v)] : null;
  if (!inline) setTimeout(placeAbout, 0); // its content can change size (loading, an explanation)
  return h('div', { class: inline ? 'about-inline' : 'about-card', role: inline ? 'region' : 'dialog', 'aria-label': tx('מידע על ') + p.name, onclick: (e) => e.stopPropagation() },
    f.loading ? h('div', { class: 'muted' }, tx('טוען…')) : null,
    p.service ? h('div', {}, tx('שירות של Windows: '), h('span', { class: 'mono' }, p.service), tx(', רץ בתוך '), h('span', { class: 'mono' }, 'svchost.exe'), tx('. ההחלטה תחול רק על השירות הזה.')) : null,
    // Under the title the path is already shown.
    inline ? null : h('div', { class: 'mono small muted', dir: 'ltr', style: 'text-align:' + PAGE_START + ';overflow-wrap:anywhere' }, p.path),
    a.serviceDescription ? h('div', { dir: 'auto' }, h('strong', {}, (a.service || p.service) + ': '), a.serviceDescription) : null,
    // For a service these would describe svchost.exe, not the service: left out.
    p.service ? null : h('div', { class: 'facts-grid' }, line(tx('מוצר'), a.product), line(tx('יצרן'), a.company), a.description !== a.product ? line(tx('תיאור'), a.description) : null, line(tx('גרסה'), a.version)),
    !f.loading && !a.serviceDescription && !a.product && !a.description ? h('div', { class: 'muted' }, tx('Windows לא שומר תיאור לתוכנה הזו.')) : null,
    inline ? null : h('div', { class: 'muted small' }, tx('המידע הזה מ-Windows עצמו, בלי לצאת מהמחשב.')),
    ex && ex.text ? h('div', { class: 'explain' }, h('div', { style: 'white-space:pre-wrap' }, ex.text),
      h('div', { class: 'muted small' }, tx('הסבר של Claude') + (ex.at ? ', ' + dateText(ex.at) : '') + tx('. כדאי לבדוק לפני החלטה חשובה. '),
        h('button', { class: 'btn link small', onclick: () => explain(true) }, tx('הסבר שוב')))) : null,
    ex && ex.loading ? h('div', { class: 'muted' }, tx('Claude כותב הסבר…')) : null,
    ex && ex.error ? h('div', { class: 'small', style: 'color:var(--bad-ink)' }, ex.error, ex.needKey ? [' ', h('a', { href: 'settings.html' }, tx('להגדרות'))] : null) : null,
    h('div', { class: 'row', style: 'gap:8px;flex-wrap:wrap' },
      !ex || ex.error ? h('button', { class: 'btn small-btn', title: tx('שולח ל-Claude את שם התוכנה, היצרן, התיאור והיעדים שלה (בלי שם המשתמש שלך). התשובה נשמרת.'), onclick: () => explain(false) }, tx('הסבר לי')) : null,
      h('button', { class: 'btn small-btn icon-btn', title: tx('פותח חיפוש בדפדפן: ') + q, onclick: () => HOST && HOST.postMessage(JSON.stringify({ type: 'open-url', url: 'https://www.google.com/search?q=' + encodeURIComponent(q) })) }, icon('search', 16), tx('חפש באינטרנט')),
      inline ? h('button', { class: 'btn small-btn', title: tx('הסטטיסטיקה, היעדים והחוקים שלה, בחלון הראשי'), onclick: () => openProgram({ name: p.name, path: p.path, service: p.service || null }) }, tx('עוד בחלון הראשי')) : null));
}
// The program's name in the question window: a button that opens what is known about it, right
// under the title (one place for "what is this?", instead of a "?" and a link to elsewhere).
// The title, and at the row's other end "show details" (as in Windows' own permission prompts).
function titleRow(p, redraw, title) {
  const k = p.path + '|' + (p.service || '');
  const open = aboutOpen === k;
  const can = p.path && /[\\/]/.test(p.path);
  // Only the name: the direction tag says what it wants. A long name wraps in its own column;
  // "show details" stays at the end of the first line.
  return h('div', { class: 'p-titlerow' },
    h('div', { class: 'p-title' }, ownIcon(p, 28), h('h1', {}, title)),
    can ? h('button', { class: 'p-details', 'aria-expanded': open ? 'true' : 'false',
      onclick: (e) => { e.stopPropagation(); aboutOpen = open ? null : k; redraw(); } }, open ? tx('הסתר פרטים') : tx('הצג פרטים'), CHEV()) : null);
}
function aboutInline(p, redraw) {
  const k = p.path + '|' + (p.service || '');
  return aboutOpen === k && p.path && /[\\/]/.test(p.path) ? aboutCard(p, redraw, true) : null;
}
// The card floats over everything, inside the window: under its "?" button when there is
// room, otherwise above it, and scrolls inside itself if the window is too short.
function placeAbout() {
  const card = document.querySelector('.about-card');
  const btn = card && card.parentElement.querySelector('.about-btn');
  if (!card || !btn) return;
  const r = btn.getBoundingClientRect(), m = 8;
  const width = Math.min(420, innerWidth - 2 * m);
  card.style.width = width + 'px';
  card.style.maxHeight = (innerHeight - 2 * m) + 'px';
  const height = Math.min(card.scrollHeight, innerHeight - 2 * m);
  let top = r.bottom + 6;
  if (top + height > innerHeight - m) top = Math.max(m, Math.min(r.top - 6 - height, innerHeight - m - height));
  let left = LANG === 'he' ? r.right - width : r.left;  // under the button's start edge
  left = Math.max(m, Math.min(left, innerWidth - m - width));
  card.style.top = top + 'px';
  card.style.left = left + 'px';
}
addEventListener('resize', placeAbout);

// A click elsewhere closes a floating card, not the information opened under a question's title.
document.addEventListener('click', () => { if (aboutOpen && document.querySelector('.about-card')) { aboutOpen = null; drawDrawer(); if (window.redrawScreen) window.redrawScreen(); } });

// Addresses that never leave this network: shown with a tag.
function localKind(ip) {
  if (!ip) return null;
  if (ip.includes(':')) {
    const x = ip.toLowerCase();
    if (x.startsWith('ff')) return tx('קבוצתי ברשת המקומית');
    if (x.startsWith('fe80') || x.startsWith('fc') || x.startsWith('fd') || x === '::1') return tx('ברשת המקומית');
    return null;
  }
  const o = ip.split('.').map(Number);
  if (o.length !== 4) return null;
  if (o[0] >= 224 && o[0] <= 239) return tx('קבוצתי ברשת המקומית');
  if (ip === '255.255.255.255' || o[3] === 255) return tx('לכל הרשת המקומית');
  if (o[0] === 10 || o[0] === 127 || (o[0] === 172 && o[1] >= 16 && o[1] <= 31) || (o[0] === 192 && o[1] === 168) || (o[0] === 169 && o[1] === 254)) return tx('ברשת המקומית');
  if (o[0] === 100 && o[1] >= 64 && o[1] <= 127) return tx('רשת פרטית (VPN או ספק)');
  return null;
}

// ---- program icons, names you can click, and the program panel

// A program's icon, always the same size: a plain program picture underneath, and the real
// icon over it once it loads (made by the tray from the program file, see win/icons.rs).
// With no icon, the plain picture stays, so rows keep their shape.
function progIcon(path, size) {
  size = size || 20;
  const box = 'width:' + size + 'px;height:' + size + 'px';
  if (!path || !/[\\/]/.test(path) || path.includes('%')) return h('span', { class: 'picon', style: box });
  return h('span', { class: 'picon', style: box },
    // The key makes a new picture for a new program, so one's failure never hides the next.
    h('img', { key: path.toLowerCase(), src: 'icon?p=' + encodeURIComponent(path), alt: '', loading: 'lazy', decoding: 'async',
      onload: (e) => { e.target.dataset.ok = '1'; }, onerror: (e) => { e.target.dataset.ok = '0'; } }));
}

// A program's name with its icon; a click opens the program panel.
function progLink(name, path, service, noIcon) {
  return h('button', { class: 'plink', title: tx('מידע על התוכנה'), onclick: (e) => { e.stopPropagation(); e.preventDefault(); openProgram({ name, path, service: service || null }); } },
    noIcon ? null : progIcon(path), h('span', {}, name));
}
// The program's own icon, large, or nothing at all: no stand-in picture, and none for a
// Windows service (svchost.exe's icon says nothing about the service).
function ownIcon(p, size) {
  if (p.service || !p.path || !/[\\/]/.test(p.path) || p.path.includes('%')) return null;
  return h('span', { class: 'picon bare', style: 'width:' + size + 'px;height:' + size + 'px' },
    h('img', { key: p.path.toLowerCase(), src: 'icon?p=' + encodeURIComponent(p.path), alt: '', decoding: 'async',
      onload: (e) => { e.target.dataset.ok = '1'; }, onerror: (e) => { e.target.dataset.ok = '0'; } }));
}

let drawerProg = null, drawerData = null, pendingPick = null;
function openProgram(p) {
  // The question window is small: the panel opens in the main window.
  if (document.body.dataset.page === 'prompt') {
    if (HOST) HOST.postMessage(JSON.stringify({ type: 'show-program', name: p.name, path: p.path, service: p.service || null }));
    return;
  }
  drawerProg = p; drawerData = null; drawDrawer();
  api('/api/program-stats', { path: p.path, service: p.service || '' }, { keep: true })
    .then((d) => { if (drawerProg === p) { drawerData = d; drawDrawer(); } })
    .catch((e) => { if (drawerProg === p) { drawerData = { error: e.message }; drawDrawer(); } });
}
function closeProgram() { drawerProg = null; drawDrawer(); }
document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && drawerProg) closeProgram(); });

function drawDrawer() {
  // While the panel is open the page behind it stays put (no scrolling through the panel).
  document.documentElement.classList.toggle('drawer-open', !!drawerProg);
  let root = document.getElementById('drawer');
  if (!root) { root = document.createElement('div'); root.id = 'drawer'; document.body.append(root); }
  preact.render(drawerProg ? drawerView() : null, root);
}

function drawerView() {
  const p = drawerProg, d = drawerData, st = d && d.stats, now = d && d.now ? d.now : Math.floor(Date.now() / 1000);
  const about = aboutProgram({ path: p.path, service: p.service });
  const FBT = { allow: tx('כל השאר מותר'), ask: tx('כל השאר: חסום ושואל'), block: tx('כל השאר חסום') };
  const num = (n) => (n || 0).toLocaleString(LOCALE);
  const usage = !d ? h('div', { class: 'muted' }, tx('טוען…'))
    : d.error ? h('div', { class: 'error' }, d.error)
    : !st ? h('div', { class: 'muted' }, tx('עוד לא ראינו אותה ברשת.'))
    : h('div', { class: 'stats' },
        h('div', { class: 'row', style: 'gap:8px;flex-wrap:wrap' }, dirChip(true),
          h('span', {}, h('strong', {}, num(st.out_allowed + st.out_blocked)), tx(' ניסיונות לצאת לרשת: '), num(st.out_allowed), tx(' הותרו, '), num(st.out_blocked), tx(' נחסמו'))),
        st.in_allowed + st.in_blocked ? h('div', { class: 'row', style: 'gap:8px;flex-wrap:wrap' }, dirChip(false),
          h('span', {}, h('strong', {}, num(st.in_allowed + st.in_blocked)), tx(' ניסיונות של מחשבים אחרים להתחבר אליה: '), num(st.in_allowed), tx(' הותרו, '), num(st.in_blocked), tx(' נחסמו'))) : null,
        h('div', { class: 'muted small' }, tx('נראתה לראשונה ') + dateText(st.first) + tx(', לאחרונה ') + ago(st.last, now) + '.'));
  // A narrow list (the panel is narrow): the destination, and under it what and how often.
  const dests = d && d.destinations && d.destinations.length ? h('ul', { class: 'dests' },
    d.destinations.map((x) => h('li', { key: x.who + x.port + x.inbound + x.allowed },
      h('div', { style: 'text-align:' + PAGE_START + '' }, h('span', { class: 'mono', dir: 'ltr', title: x.ip }, x.who)),
      h('div', { class: 'row small', style: 'gap:8px;flex-wrap:wrap' },
        dirChip(!x.inbound),
        h('span', { class: 'chip ' + (x.allowed ? 'allow' : 'block') }, x.allowed ? tx('הותר') : tx('נחסם')),
        h('span', {}, x.inbound ? [tx('לפורט '), portCell(x.port)] : portCell(x.port)),
        h('span', { class: 'muted num' }, '×' + x.count + ' · ' + ago(x.last, now)))))) : null;
  return [
    h('div', { class: 'drawer-back', onclick: closeProgram }),
    h('aside', { class: 'drawer', role: 'dialog', 'aria-label': tx('מידע על ') + p.name },
      h('div', { class: 'drawer-head' },
        progIcon(p.path, 40),
        h('div', { style: 'display:flex;flex-direction:column;gap:2px;min-width:0;flex:1' },
          h('div', { class: 'row', style: 'gap:4px;flex-wrap:nowrap' }, h('h2', { style: 'font-size:19px' }, p.name), aboutButton(p, drawDrawer)),
          p.service ? h('div', { class: 'small' }, tx('שירות של Windows: '), h('span', { class: 'mono' }, p.service)) : null),
        h('button', { class: 'btn link icon-only', 'aria-label': tx('סגור'), title: tx('סגור (Esc)'), onclick: closeProgram }, icon('x', 20))),
      h('div', { class: 'drawer-body' },
        h('div', { class: 'mono small muted', dir: 'ltr', style: 'text-align:' + PAGE_START + ';overflow-wrap:anywhere' }, p.path),
        about ? h('div', { class: 'small', style: 'color:var(--fg2)' }, about) : null,
        h('h3', {}, tx('חתימה ומאגרי מידע')),
        programFacts(p.path, drawDrawer, p.service, true) || h('div', { class: 'muted small' }, tx('אין קובץ תוכנה לבדוק (ידועה רק לפי שם הקובץ, או Windows עצמו).')),
        h('h3', {}, tx('שימוש ברשת')),
        usage,
        dests ? [h('div', { class: 'muted small' }, tx('יעדים עיקריים, מהיומן') + (d.logSince ? tx(' (מאז ') + dateText(d.logSince) + ')' : '') + ':'), dests] : null,
        h('h3', {}, tx('חוקים')),
        // One line per direction: its chip, then its rules.
        d && !d.error ? (d.known
          ? h('div', { style: 'display:flex;flex-direction:column;gap:6px' },
              h('div', { class: 'row', style: 'gap:8px;flex-wrap:nowrap' }, dirChip(true), h('span', {}, (d.rulesOut === 1 ? tx('חוק אחד') : (d.rulesOut || 0) + tx(' חוקים')) + (d.fallback ? ' · ' + FBT[d.fallback] : ''))),
              h('div', { class: 'row', style: 'gap:8px;flex-wrap:nowrap' }, dirChip(false), h('span', {}, d.rulesIn === 1 ? tx('חוק אחד') : (d.rulesIn || 0) + tx(' חוקים') + (d.rulesIn ? '' : tx(' (כל ניסיון כניסה נשאל)')))))
          : h('div', {}, tx('אין לה חוקים עדיין.'))) : null,
        h('div', { class: 'row', style: 'gap:8px;flex-wrap:wrap' },
          d && d.known ? h('button', { class: 'btn', onclick: () => { pendingPick = d.key; closeProgram(); openScreen('rules', 'rules.html'); } }, tx('פתח ב"תוכנות וחוקים"')) : null,
          d && d.waiting ? h('button', { class: 'btn primary', onclick: () => { closeProgram(); openScreen('decide', 'decide.html'); } }, tx('מחכה להחלטה: החלט עכשיו')) : null))),
  ];
}

// One log row's identity (the engine merges repeats of the same connection into one row).
const logKey = (e) => [e.path, e.service || '', e.ip, e.port, e.proto, e.allowed, e.inbound, e.first].join('|');

// A sortable header row. cols: [[key, label], ...]; sort: {key, dir}; onSort(key).
// `tips`: column key -> an explanation shown on hover, behind a small "?".
function headRow(cols, grid, sort, onSort, tips) {
  return h('div', { class: 'tr th', style: 'grid-template-columns:' + grid },
    cols.map(([key, label]) => key
      ? h('span', { class: 'row', style: 'gap:4px;flex-wrap:nowrap' },
          h('button', { onclick: () => onSort(key), 'data-on': sort.key === key },
            label, h('span', { class: 'arrow', 'aria-hidden': 'true' }, sort.key === key ? (sort.dir > 0 ? '▲' : '▼') : '')),
          tips && tips[key] ? h('span', { class: 'ico', 'data-tip': tips[key], 'aria-label': tips[key] }, icon('help', 13)) : null)
      : h('span')));
}
function sortRows(rows, sort, val) {
  return rows.slice().sort((x, y) => {
    const a = val(x, sort.key), b = val(y, sort.key);
    return (a < b ? -1 : a > b ? 1 : 0) * sort.dir;
  });
}
function toggleSort(sort, key) {
  return sort.key === key ? { key, dir: -sort.dir } : { key, dir: 1 };
}

// Line icons (24×24, stroke), drawn in the text color.
const ICONS = {
  download: ['M12 4v11', 'm7 10 5 5 5-5', 'M5 20h14'],
  upload: ['M12 20V9', 'm7 14 5-5 5 5', 'M5 4h14'],
  file: ['M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z', 'M14 3v5h5', 'M12 18v-6', 'm9 15 3 3 3-3'],
  swap: ['M7 4v14', 'm3 14 4 4 4-4', 'M17 20V6', 'm13 10 4-4 4 4'],
  x: ['M6 6l12 12', 'M18 6 6 18'],
  mute: ['M11 5 6 9H2v6h4l5 4V5z', 'm22 9-6 6', 'm16 9 6 6'],
  // a bell with "z": put to sleep for a while
  snooze: ['M6 8a6 6 0 0 1 9-5.2', 'M6 8c0 7-3 9-3 9h13', 'M10.3 21a1.9 1.9 0 0 0 3.4 0', 'M15 7h5l-5 6h5'],
  help: ['M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20z', 'M9.1 9a3 3 0 0 1 5.8 1c0 2-3 3-3 3', 'M12 17h.01'],
  search: ['M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16z', 'm21 21-4.3-4.3'],
  refresh: ['M20 12a8 8 0 1 1-2.34-5.66', 'M20 4v5h-5'],
  pencil: ['M4 20h4L19 9l-4-4L4 16v4z', 'm14 6 4 4'],
  home: ['M3 11 12 4l9 7', 'M5 10v10h14V10'],
  list: ['M9 6h12', 'M9 12h12', 'M9 18h12', 'M4 6h.01', 'M4 12h.01', 'M4 18h.01'],
  pin: ['M12 21s-7-6.5-7-12a7 7 0 0 1 14 0c0 5.5-7 12-7 12z', 'M12 11a2 2 0 1 0 0-4 2 2 0 0 0 0 4z'],
  sigok: ['M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z', 'm8.5 12 2.5 2.5 4.5-5'],
  sigbad: ['M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z', 'm9.5 9.5 5 5', 'm14.5 9.5-5 5'],
  signone: ['M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z', 'M12 8v5', 'M12 16h.01'],
  scan: ['M4 8V5a1 1 0 0 1 1-1h3', 'M16 4h3a1 1 0 0 1 1 1v3', 'M20 16v3a1 1 0 0 1-1 1h-3', 'M8 20H5a1 1 0 0 1-1-1v-3', 'M8 12h8'],
  lockclock: ['M5 11h10v9H5z', 'M7 11V8a3 3 0 0 1 6 0v3', 'M18 13a4 4 0 1 0 0.01 0', 'M18 15v2l1.2 1'],
};
// VirusTotal's own mark (from simple-icons, CC0), so it is clear whose result it is.
const VT_MARK = () => h('svg', { width: 13, height: 13, viewBox: '0 0 24 24', fill: 'currentColor', 'aria-hidden': 'true' },
  h('path', { d: 'M10.87 12L0 22.68h24V1.32H0zm10.73 8.52H5.28l8.637-8.448L5.28 3.48H21.6z' }));
function svg(paths, size, width) {
  return h('svg', { width: size, height: size, viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', 'stroke-width': width || 2,
    'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true' }, paths.map((d) => h('path', { d })));
}
function icon(name, size) {
  return svg(ICONS[name], size || 20);
}

// An on/off switch. `on`: current state; `label`: what it switches (for screen readers).
function toggle(on, label, onchange, title) {
  return h('button', { class: 'switch', role: 'switch', 'aria-checked': on ? 'true' : 'false', 'aria-label': label, title: title || null, onclick: onchange },
    h('span', { class: 'track' }, h('span', { class: 'knob' })),
    h('span', { class: 'switch-text' }, on ? tx('פעיל') : tx('כבוי')));
}

// NetVeto's mark: the shield with a V (the same shape as the program's icon, res/netveto.ico).
const SHIELD = () => h('svg', { viewBox: '0 0 32 32', width: 22, height: 22, 'aria-hidden': 'true', class: 'brand-mark' },
  h('path', { d: 'M16 1 L29 5.8 V15 C29 23.2 23.4 29.4 16 31.2 C8.6 29.4 3 23.2 3 15 V5.8 Z', fill: 'var(--accent)' }),
  h('path', { d: 'M9.6 10 L16 23 L22.4 10', fill: 'none', stroke: '#fff', 'stroke-width': 3.8, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }));
// The arrow of every list that opens (the same one the dropdowns draw).
const CHEV = () => svg(['m6 9 6 6 6-6'], 15, 2.5);
const CHEVRON = (dir) => svg([dir === 'right' ? 'M9 5l7 7-7 7' : 'M15 5l-7 7 7 7'], 14, 2.5);

function nav(current) {
  const link = (page, label) => h('a', { href: page + '.html', 'aria-current': current === page ? 'page' : null }, label);
  return h('nav', { class: 'nav', 'aria-label': tx('מסכים') },
    h('div', { class: 'brand' }, SHIELD(), 'NetVeto'),
    link('now', tx('עכשיו')), link('decide', tx('החלטות שמחכות')), link('rules', tx('תוכנות וחוקים')), link('allrules', tx('כל החוקים')), link('log', tx('יומן חיבורים')), link('settings', tx('הגדרות')));
}

// Hover explanations ([data-tip]) in one floating layer over everything, so a table or a card
// that scrolls never cuts them.
(function tooltips() {
  let tip = null;
  const hide = () => { if (tip) { tip.remove(); tip = null; } };
  // Shown when the mouse rests on it for a moment: passing over on the way to a button shows
  // nothing that could cover that button.
  let timer = 0, pendingEl = null, pressed = null;
  // A press closes the hover text, and it stays closed until the mouse leaves what was pressed
  // (it would only cover the screen the press just changed).
  document.addEventListener('pointerdown', (e) => {
    clearTimeout(timer); pendingEl = null; hide();
    pressed = e.target.closest && e.target.closest('[data-tip]');
    // The same for the hover cards (VirusTotal's): closed by a press until the mouse leaves.
    const card = e.target.closest && e.target.closest('.vt-wrap');
    if (card && !(e.target.closest('.vt-card'))) {
      card.classList.add('pressed');
      card.addEventListener('mouseleave', () => card.classList.remove('pressed'), { once: true });
    }
  }, true);
  document.addEventListener('mouseover', (e) => {
    const el = e.target.closest && e.target.closest('[data-tip]');
    // A text shown only when cut: the help pointer only when it is cut now.
    if (el && el.dataset.tipIfCut) {
      const c = el.dataset.tipIfCut === 'self' ? el : el.querySelector(el.dataset.tipIfCut);
      el.classList.toggle('cut', !!c && c.scrollWidth > c.clientWidth + 1);
    }
    if (pressed && el !== pressed) pressed = null;
    if (!el || el === pressed) { clearTimeout(timer); pendingEl = null; hide(); return; }
    if ((tip && tip.owner === el) || pendingEl === el) return;
    hide(); clearTimeout(timer); pendingEl = el;
    timer = setTimeout(() => { pendingEl = null; if (el.isConnected && el.matches(':hover')) showTip(el); }, 450);
  });
  function showTip(el) {
    // A text that only repeats what is already shown (a name that fits) adds nothing.
    const cut = el.dataset.tipIfCut && (el.dataset.tipIfCut === 'self' ? el : el.querySelector(el.dataset.tipIfCut));
    if (cut && cut.scrollWidth <= cut.clientWidth + 1) return;
    // The question on screen: its full name is the title right below.
    if (el.matches('.queue .q[aria-current]')) return;
    tip = document.createElement('div');
    // Ordinary text by default; the code font only for addresses and names people copy (hosts).
    tip.className = 'tip-layer' + (el.matches('.mono') ? '' : ' prose');
    if (!/[\u0590-\u05FF]/.test(el.dataset.tip)) tip.dir = 'auto';
    tip.textContent = el.dataset.tip;
    tip.owner = el;
    document.body.append(tip);
    const r = el.getBoundingClientRect(), t = tip.getBoundingClientRect();
    let top = r.bottom + 6;
    if (top + t.height > innerHeight - 8) top = Math.max(8, r.top - t.height - 6);
    // Right-to-left screens: line the tip up with the element's right edge, kept on screen.
    let left = LANG === 'he' ? Math.min(r.right, innerWidth - 8) - t.width : Math.max(8, r.left);
    left = Math.max(8, Math.min(left, innerWidth - t.width - 8));
    tip.style.top = top + 'px';
    tip.style.left = left + 'px';
  }
  document.addEventListener('scroll', hide, true);
  // For screenshots of the preview: show one element's hover text now.
  window.showTipFor = (el) => { hide(); showTip(el); };
})();

// Errors are shown in the screen's #err box, outside what Preact draws there, and go away
// after a while (or when the screen draws a new one).
let errTimer = 0;
function showError(e) {
  const box = document.getElementById('err');
  if (!box) return;
  box.textContent = tx('שגיאה: ') + (e && e.message ? e.message : e);
  box.hidden = false;
  clearTimeout(errTimer);
  errTimer = setTimeout(() => { box.hidden = true; }, 10000);
}

// ---------------------------------------------------------------- prompt
// mode "popup": prompt.html in our popup window (or an Edge window).
// mode "main": decide.html, a screen of the main window with the waiting programs listed.
function promptPage(mode) {
  const MAIN = mode === 'main';
  let state = null, current = null, lastJson = '';
  const selected = {};      // key -> Set of item ids
  let showAll = MAIN || new URLSearchParams(location.search).has('all');
  let closing = false;   // once closing, never ask the window to show or resize again
  // The question on screen. When it changes, the new one slides in (see .p-swap): the whole
  // content moves, so an eye resting on the rows sees that this is another question.
  let shownKey = null, swapUntil = 0;
  let shownKeys = [];
  let duration = 'once';
  let what = '';

  async function poll() {
    try {
      const s = await api('/api/state');
      const json = JSON.stringify([s.pending, s.prefs]) + showAll;
      state = s;
      if (json !== lastJson) { lastJson = json; render(); }
    } catch (e) { showError(e); }
  }

  async function decide(body) {
    try {
      const [targetKind, ports] = (what || 'auto|one').split('|');
      await api('/api/decide', Object.assign({ key: current, duration, any_port: ports === 'any', target_kind: targetKind }, body));
      selected[current] = new Set();
      await poll();
    } catch (e) { showError(e); }
  }

  function render() {
    renderInner();
    afterRender();
  }

  const baseDomain = (host) => {
    const l = host.split('.');
    if (l.length <= 2) return host;
    const take = l[l.length - 1].length === 2 && ['co', 'com', 'org', 'net', 'ac', 'gov', 'edu', 'muni'].includes(l[l.length - 2]) ? 3 : 2;
    return l.slice(-take).join('.');
  };
  const net = (ip) => ip.includes(':') ? ip.split(':').slice(0, 4).join(':') + '::/64' : ip.split('.').slice(0, 3).join('.') + '.0/24';

  // How long a decision holds: under the buttons, as part of them ("allow, for a minute").
  const DURS = [['once', tx('לדקה')], ['5m', tx('ל-5 דקות')], ['15m', tx('לרבע שעה')], ['30m', tx('לחצי שעה')], ['1h', tx('לשעה')], ['12h', tx('ל-12 שעות')], ['restart', tx('עד הפעלה מחדש')], ['always', tx('תמיד')]];
  // The length the buttons show: the default chosen in the settings.
  const defDur = () => (state && state.prefs && state.prefs.defaultDuration) || 'always';
  const durLabel = (d) => (DURS.find(([v]) => v === d) || DURS[0])[1];
  // A decision button that says how long it holds ("allow all for a minute"), with an arrow
  // beside it that lists the other lengths. Picking one only changes what that button says
  // (and will do); pressing the button decides. Per program question, back to the default after.
  let durMenu = null;
  const picked = {};   // program key + button -> a length picked from its arrow
  let pickedFor = null;
  // The menu scrolls inside the window instead of making the page taller.
  function fitMenu(el) {
    if (!el) return;
    el.style.maxHeight = '';
    const r = el.getBoundingClientRect(), a = el.parentElement.getBoundingClientRect();
    const room = r.top >= a.bottom - 1 ? innerHeight - r.top - 8 : r.bottom - 8;
    el.style.maxHeight = Math.max(100, Math.floor(room)) + 'px';
  }
  function split(id, cls, label, run) {
    // A pick belongs to the question on screen: another question starts from the default.
    if (pickedFor !== current) { for (const k in picked) delete picked[k]; pickedFor = current; }
    const dur = picked[id] || defDur();
    return h('div', { class: 'split ' + cls },
      h('button', { class: 'btn big ' + cls, onclick: () => { durMenu = null; duration = dur; delete picked[id]; run(); } }, label + ' ' + lc(durLabel(dur))),
      h('span', { class: 'menu-wrap' },
        h('button', { class: 'btn big split-arrow ' + cls, 'aria-haspopup': 'menu', 'aria-expanded': durMenu === id ? 'true' : 'false', 'aria-label': label + tx(': לכמה זמן'),
          title: tx('לכמה זמן'), onclick: (e) => { e.stopPropagation(); durMenu = durMenu === id ? null : id; render(); } }, CHEV()),
        durMenu === id ? h('div', { class: 'menu', role: 'menu', ref: fitMenu },
          DURS.map(([v, l]) => h('button', { role: 'menuitem', 'aria-current': v === dur ? 'true' : null,
            onclick: (e) => { e.stopPropagation(); durMenu = null; picked[id] = v; render(); } }, l))) : null));
  }
  document.addEventListener('click', () => { if (durMenu) { durMenu = null; render(); } });

  // "Skip" (asks again next time) and "Mute" (a menu of how long), at the bottom.
  let muteOpen = null;
  function foot(p) {
    const mute = async (minutes) => { muteOpen = null; try { await api('/api/mute', { key: p.key, minutes }); await poll(); } catch (e) { showError(e); } };
    return h('div', { class: 'p-foot', style: 'justify-content:space-between;gap:8px;flex-wrap:wrap' },
      p.muted ? h('button', { class: 'btn small-btn', onclick: () => mute(0) }, tx('בטל השתקה') + (p.mutedUntil ? tx(' (עד ') + clock(p.mutedUntil) + ')' : '')) : h('span'),
      MAIN
        ? h('button', { class: 'btn small-btn', title: tx('יוצאת מהרשימה עכשיו, בלי החלטה. אם תנסה שוב להתחבר, תישאל שוב.'),
            onclick: async () => { try { await api('/api/ignore', { key: p.key }); await poll(); } catch (e) { showError(e); } } }, tx('התעלם'))
        : h('button', { class: 'btn small-btn', title: tx('יתריע שוב בניסיון הבא שלה'), onclick: async () => { try { await api('/api/dismiss', { key: p.key }); await poll(); } catch (e) { showError(e); } } }, tx('דלג')));
  }

  // The question for one program: who, where it tried (newest first), and the decision.
  // ---- a decision per row: ✓ allow, ? ask (no decision yet), ✕ block; for a row decided, a
  // "what" list under it; then one Save for all of them.
  const rowChoice = {};   // program key -> { item id -> { allow, what } }
  const at = (a, p) => (a.includes(':') && !a.includes('/') ? '[' + a + ']' : a) + ':' + p;
  // Home and office addresses (never on the internet), as the engine's list.
  function isPrivate(ip) {
    if (ip.includes(':')) return /^f[cd]|^fe[89ab]/i.test(ip);
    const [a, b] = ip.split('.').map(Number);
    return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254);
  }
  // Addresses, ports and names read left to right (and start at the left).
  const ltrText = (t) => /^[\d*a-z]/i.test(t || '');
  function whatChoices(it, inbound) {
    // From outside: who may come in, to this port or to any. Not "anyone to any port": that
    // is the whole program (the buttons at the top).
    if (inbound) {
      const lan = isPrivate(it.ip);
      return [
        ['address|one', at(it.ip, it.port)],
        ['address|any', at(it.ip, '*')],
        ['network|one', at(net(it.ip), it.port)],
        ['network|any', at(net(it.ip), '*')],
        lan ? ['lan|one', tx('כל מחשב ברשת המקומית, לפורט ') + it.port] : null,
        lan ? ['lan|any', tx('כל מחשב ברשת המקומית, לכל פורט')] : null,
        ['anywhere|one', tx('כל מחשב, מכל מקום, לפורט ') + it.port],
      ].filter(Boolean);
    }
    const named = it.host && !it.reverse_name;
    const dom = named ? baseDomain(it.host) : null;
    if (isIcmp(it.proto)) {
      const tag = ' (' + it.proto.toUpperCase() + ')';
      return [
        named ? ['host|one', it.host + tag] : null,
        named && dom !== it.host ? ['domain|one', '*.' + dom + tag] : null,
        ['address|one', it.ip + tag],
        ['address|any', at(it.ip, '*') + tx(' (הכול)')],
        ['network|one', net(it.ip) + tag],
        ['port|one', tx('כל פינג, לכל יעד') + tag],
      ].filter(Boolean);
    }
    return [
      named ? ['host|one', at(it.host, it.port)] : null,
      named ? ['host|any', at(it.host, '*')] : null,
      named && dom !== it.host ? ['domain|one', at('*.' + dom, it.port)] : null,
      named && dom !== it.host ? ['domain|any', at('*.' + dom, '*')] : null,
      ['address|one', at(it.ip, it.port)],
      ['address|any', at(it.ip, '*')],
      ['network|any', at(net(it.ip), '*')],
      ['port|one', '*:' + it.port + ' (' + (it.proto || '').toUpperCase() + tx(', לכל יעד)')],
    ].filter(Boolean);
  }
  // Whether the rule chosen on row `src` ("<kind>|<one|any>") also covers row `r`.
  function covers(what, src, r, inbound) {
    const [kind, ports] = what.split('|');
    const samePort = r.port === src.port && r.proto === src.proto;
    const names = (x) => [x.host].concat(x.other_hosts || []).filter((n) => n && !x.reverse_name);
    if (inbound) {
      const port = ports === 'any' || (r.port === src.port && r.proto === src.proto);
      if (kind === 'anywhere') return port;
      if (kind === 'lan') return isPrivate(r.ip) && port;
      if (kind === 'network') return net(r.ip) === net(src.ip) && port;
      return r.ip === src.ip && port;
    }
    const port = ports === 'any' || samePort;
    switch (kind) {
      case 'host': return port && names(r).includes(src.host);
      case 'domain': { const d = baseDomain(src.host); return port && names(r).some((n) => n === d || n.endsWith('.' + d)); }
      case 'address': return port && r.ip === src.ip;
      case 'network': return net(r.ip) === net(src.ip);
      case 'port': return samePort;
      default: return false;
    }
  }

  // Each row's state. Rows decided on rule the rows their choice covers; when two decided rows
  // cover each other, the one decided first rules. A ruled row follows, and has no choice of its own.
  let choiceSeq = 0;
  function rowStates(p, items) {
    const ch = rowChoice[p.key] || {};
    const states = {};
    const rulers = [];
    for (const it of items.filter((i) => ch[i.id]).sort((x, y) => ch[x.id].seq - ch[y.id].seq)) {
      const by = rulers.find((o) => covers(ch[o.id].what, o, it, p.inbound));
      if (by) { delete ch[it.id]; continue; }
      rulers.push(it);
      states[it.id] = { allow: ch[it.id].allow };
    }
    for (const it of items) {
      if (states[it.id]) continue;
      const by = rulers.find((o) => covers(ch[o.id].what, o, it, p.inbound));
      if (by) states[it.id] = { allow: ch[by.id].allow, by };
    }
    return states;
  }

  function decisionRows(p, items, now) {
    const ch = rowChoice[p.key] || (rowChoice[p.key] = {});
    for (const id of Object.keys(ch)) if (!items.some((i) => i.id === id)) delete ch[id];
    const states = rowStates(p, items);
    // Clicking the chosen side again clears the row.
    const set = (it, allow) => {
      if (ch[it.id] && ch[it.id].allow === allow) delete ch[it.id];
      else ch[it.id] = { allow, what: (ch[it.id] && ch[it.id].what) || whatChoices(it, p.inbound)[0][0], seq: (ch[it.id] && ch[it.id].seq) || ++choiceSeq };
      render();
    };
    return items.map((it) => {
      const st = states[it.id];
      const own = ch[it.id];
      const v = st ? (st.allow ? 'allow' : 'block') : 'none';
      const ruled = st && st.by;
      const ruleText = ruled ? (whatChoices(st.by, p.inbound).find(([val]) => val === ch[st.by.id].what) || [null, ''])[1] : '';
      const tip = ruled ? tx('נקבע לפי החוק ') + ruleText + tx(' שנבחר בשורה של ') + (st.by.host && !st.by.reverse_name ? st.by.host : st.by.ip) : null;
      const opts = whatChoices(it, p.inbound);
      return h('div', { key: it.id, class: 'd-row', 'data-v': v, 'data-ruled': ruled ? '1' : null, 'data-fresh': now - it.last < 10 ? '1' : null },
        h('div', { class: 'd-main' },
          hostCell(it.host, it.other_hosts, it.reverse_name, it.ip, null, it.other_ips),
          portCell(it.port, it.proto),
          h('span', { class: 'muted small num d-when' }, h('span', { class: 'ago', 'data-t': it.last }, ago(it.last, now)), ' · ×' + it.count),
          h('div', { class: 'tri', role: 'group', 'aria-label': tx('החלטה על השורה'), 'data-tip': tip },
            [['allow', '✓', tx('אפשר את זה')], ['block', '✕', tx('חסום את זה')]].map(([k, sym, t]) =>
              h('button', { 'aria-pressed': v === k ? 'true' : 'false', 'data-k': k, disabled: !!ruled,
                title: ruled ? null : (v === k ? t + tx(' (לחיצה נוספת מבטלת)') : t), 'aria-label': t,
                onclick: () => set(it, k === 'allow') }, sym)))),
        own && !ruled ? h('div', { class: 'd-what' },
          h('label', { for: 'what-' + it.id, class: 'small muted' }, p.inbound ? tx('ממי') : tx('על מה')),
          h('select', { id: 'what-' + it.id, class: 'dur', dir: ltrText((opts.find(([val]) => val === own.what) || opts[0] || [])[1]) ? 'ltr' : 'rtl',
            onchange: (e) => { own.what = e.target.value; render(); } },
            opts.map(([val, l]) => h('option', { value: val, selected: val === own.what, dir: ltrText(l) ? 'ltr' : 'rtl' }, l)))) : null);
    });
  }
  // `dur`: how long (Save passes what its button or arrow says; closing uses the default).
  async function sendRows(p, dur) {
    const ch = rowChoice[p.key] || {};
    for (const [id, c] of Object.entries(ch)) {
      const [targetKind, ports] = c.what.split('|');
      await api('/api/decide', { key: p.key, duration: dur || defDur(), any_port: ports === 'any', target_kind: targetKind, allow: c.allow, scope: 'items', ids: [id] });
    }
    delete rowChoice[p.key];
  }
  async function saveRows(p) {
    try {
      await sendRows(p, duration);
      // The answered rows (and those their rules cover) leave the list; the window stays.
      await poll();
      render();
    } catch (e) { showError(e); }
  }
  // Nothing decided: "allow all" / "block all". Some rows decided: a count and one Save.
  // The decision on the whole program, in its own block under the program's name.
  function wholeBar(p, items) {
    return h('div', { class: 'p-whole' },
      h('div', { class: 'row', style: 'gap:10px;flex:1;flex-wrap:nowrap' },
        split('all-allow', 'green', p.inbound && items.length > 1 ? tx('אפשר את כולם') : tx('אפשר'), () => p.inbound
          ? decide({ allow: true, scope: 'items', ids: items.map((i) => i.id) }) : decide({ allow: true, scope: 'all' })),
        split('all-block', 'red', p.inbound && items.length > 1 ? tx('חסום את כולם') : tx('חסום', null, 'act'), () => p.inbound
          ? decide({ allow: false, scope: 'items', ids: items.map((i) => i.id) }) : decide({ allow: false, scope: 'all' }))));
  }
  // Under the list: once some rows are decided, a count and Save for them.
  function decisionBar(p, items) {
    const decided = Object.values(rowStates(p, items));
    if (!decided.length) return null;
    const yes = decided.filter((c) => c.allow).length, no = decided.length - yes, left = items.length - decided.length;
    return h('div', { class: 'p-sec' }, h('div', { class: 'row', style: 'gap:12px;flex-wrap:wrap;align-items:center' },
      h('span', { class: 'small', style: 'flex:1 1 200px' },
        [yes ? h('span', { class: 'chip allow' }, yes === 1 ? tx('אחת תותר') : yes + tx(' יותרו')) : null, no ? h('span', { class: 'chip block' }, no === 1 ? tx('אחת תיחסם') : no + tx(' ייחסמו')) : null,
         left ? h('span', { class: 'muted' }, left === 1 ? tx('אחת עוד תישאל') : left + tx(' עוד יישאלו')) : null].filter(Boolean)
          .reduce((acc, x, i) => (i ? acc.concat([' ', x]) : [x]), [])),
      split('save', 'primary', tx('שמור'), () => saveRows(p))));
  }

  // What was done meanwhile: blocked for now, by default, with no rule.
  function heldChip(inbound) {
    return h('span', { class: 'chip ask held', 'data-tip': (inbound ? tx('החיבור נחסם') : tx('התוכנה חסומה')) + tx(' זמנית, עד שתחליט.\nזו חסימת ברירת מחדל, בלי חוק.\n') +
      (inbound ? tx('אם תאפשר, המחשב השני יצליח בניסיון הבא שלו.') : tx('אם תאפשר, היא תצליח בניסיון הבא שלה.')) }, icon('lockclock', 15), tx('חסום זמנית'));
  }
  // The direction, big, where the eye starts: out of this computer, or into it.
  function dirBadge(inbound) {
    return h('div', { class: 'p-dir ' + (inbound ? 'in' : 'out'), title: inbound ? tx('תקשורת נכנסת: מחשב אחר מנסה להתחבר למחשב הזה') : tx('תקשורת יוצאת: תוכנה במחשב הזה מנסה לצאת לרשת') },
      dirIcon(inbound ? 'in' : 'out', 18),
      inbound ? tx('חיבור נכנס') : tx('חיבור יוצא'));
  }
  function panel(p, now) {
    if (p.inbound) return inPanel(p, now);
    const items = p.items.slice().sort((a, b) => b.last - a.last);
    const rows = decisionRows(p, items, now);
    return [
      h('div', { class: 'p-head' },
        h('div', { style: 'display:flex;flex-direction:column;gap:4px;min-width:0;flex:1' },
          titleRow(p, render, p.name),
          h('div', { class: 'mono small p-path', dir: 'ltr' }, p.path),
          h('div', { class: 'p-tags' }, dirBadge(false), heldChip(false), p.known ? null : h('span', { class: 'chip new tag' }, tx('תוכנה חדשה')), programFacts(p.path, render, p.service, false, true)),
          aboutInline(p, render))),
      wholeBar(p, items),
      h('div', { class: 'p-sec', style: 'display:flex;justify-content:space-between;padding-bottom:8px' },
        h('h2', { style: 'font-size:15px' }, tx('או לפי יעד'))),
      h('div', { class: 'p-list' }, rows),
      decisionBar(p, items),
      h('div', { id: 'err', class: 'error', hidden: true, style: 'margin:12px 24px' }),
      MAIN ? foot(p) : null,
    ];
  }

  // Someone outside tried to connect to a program here.
  function inPanel(p, now) {
    const items = p.items.slice().sort((a, b) => b.last - a.last);
    const rows = decisionRows(p, items, now);
    return [
      h('div', { class: 'p-head' },
        h('div', { style: 'display:flex;flex-direction:column;gap:4px;min-width:0;flex:1' },
          titleRow(p, render, p.name),
          h('div', { class: 'mono small p-path', dir: 'ltr' }, p.path),
          h('div', { class: 'p-tags', style: 'margin-top:4px' }, dirBadge(true), heldChip(true), programFacts(p.path, render, p.service, false, true)),
          aboutInline(p, render))),
      wholeBar(p, items),
      h('div', { class: 'p-sec', style: 'display:flex;justify-content:space-between;padding-bottom:8px' },
        h('h2', { style: 'font-size:15px' }, tx('או לפי מחשב'))),
      h('div', { class: 'p-list' }, rows),
      decisionBar(p, items),
      h('div', { id: 'err', class: 'error', hidden: true, style: 'margin:12px 24px' }),
      MAIN ? foot(p) : null,
    ];
  }

  function renderInner() {
    // Closing: draw nothing new in the moment before the window hides (it flashed another
    // program that was put off).
    if (!MAIN && closing) return;
    // Opened by itself: only what was not put off. Opened from the tray or the main window: everything.
    const all = (state && state.pending) || [];
    if (!MAIN && current && !all.some((p) => p.key === current) && !all.some((p) => !p.snoozed && !p.muted)) {
      // The one on screen was just decided and only put-off ones are left: done.
      closing = true;
      if (HOST) HOST.postMessage(JSON.stringify({ type: 'close', why: 'decided; only put-off left: ' + all.map((p) => p.name).join(', ') })); else window.close();
      return;
    }
    const pending = all.filter((p) => showAll || (!p.snoozed && !p.muted));
    shownKeys = pending.map((p) => p.key);
    const now = state ? state.now : Math.floor(Date.now() / 1000);
    if (MAIN) {
      if (!pending.some((p) => p.key === current)) current = pending.length ? pending[0].key : null;
      const list = h('section', { class: 'card plist', 'aria-label': tx('תוכנות שמחכות') },
        pending.map((q) => {
          const newest = Math.max(...q.items.map((i) => i.last));
          return h('button', { key: q.key, class: 'pitem', 'aria-current': q.key === current ? 'true' : null, onclick: () => { current = q.key; render(); } },
            progIcon(q.path, 24),
            h('span', { style: 'display:flex;flex-direction:column;min-width:0;flex:1' },
              h('span', { style: 'font-weight:600' }, q.name),
              h('span', { class: 'muted small' }, (q.inbound ? tx('כניסה מבחוץ · ') + q.items.length + tx(' מחשבים · ') : q.items.length + tx(' יעדים · ')), h('span', { class: 'ago', 'data-t': newest }, ago(newest, now)))),
            q.muted ? h('span', { class: 'chip ask' }, tx('מושתקת')) : q.snoozed ? h('span', { class: 'chip ask' }, tx('נדחה')) : null);
        }),
        pending.length ? null : h('div', { class: 'empty' }, tx('אין החלטות שמחכות. כשתוכנה חדשה תנסה להתחבר, היא תופיע כאן.')));
      const p = pending.find((x) => x.key === current);
      const detail = p ? h('section', { class: 'card pdetail prompt', style: 'padding-bottom:0' }, panel(p, now)) : null;
      show(h('div', { class: 'shell' }, nav('decide'),
        h('main', { class: 'main' }, h('h1', {}, tx('החלטות שמחכות')), h('div', { class: 'cols' }, list, detail))));
      return;
    }
    if (!pending.length) {
      show(h('div', { class: 'prompt' },
        h('div', { class: 'p-head' }, h('div', {}, h('h1', {}, tx('אין החלטות שמחכות')),
          h('p', { class: 'muted' }, tx('כשתוכנה חדשה תנסה להתחבר, היא תופיע כאן.')))),
        h('div', { id: 'err', class: 'error', hidden: true })));
      // Nothing left to decide: close right away (the tray also closes it, in case Edge
      // does not let the page close its own window).
      closing = true;
      if (HOST) HOST.postMessage(JSON.stringify({ type: 'close', why: 'nothing to show; waiting: ' + ((state && state.pending) || []).map((p) => p.name + (p.snoozed ? ' (put off)' : '')).join(', ') })); else window.close();
      return;
    }
    if (!pending.some((p) => p.key === current)) current = pending[0].key;
    const idx = pending.findIndex((p) => p.key === current);
    const p = pending[idx];
    // The slide lasts across the redraws that follow a decision (Save draws twice in a row; the
    // second one must not take the slide away mid-way).
    if (shownKey !== null && shownKey !== p.key) {
      swapUntil = Date.now() + 400;
      // Clicks come back after the slide in any case (also if the animation does not run).
      setTimeout(() => { const el = document.querySelector('.p-swap.in'); if (el) el.classList.remove('in'); }, 400);
    }
    shownKey = p.key;
    const changed = Date.now() < swapUntil;
    const go = (i) => { current = pending[(i + pending.length) % pending.length].key; render(); };
    const queue = pending.length > 1 ? h('nav', { class: 'queue', 'aria-label': tx('תוכנות שמחכות להחלטה') },
      h('span', { class: 'muted', style: 'font-weight:600' }, tx('מחכות:')),
      pending.map((q, i) => h('button', { class: 'q', 'data-tip': q.name, 'data-tip-if-cut': '.qname', 'aria-current': q.key === current ? 'true' : null, onclick: () => go(i) }, h('span', { class: 'qdir ' + (q.inbound ? 'in' : 'out') }, dirIcon(q.inbound ? 'in' : 'out', 15)), h('span', { class: 'qname', dir: 'auto' }, q.name), pending.some((o) => o !== q && o.name === q.name) ? h('span', {}, q.inbound ? tx('(נכנס)') : tx('(יוצא)')) : null)),
      ) : null;
    show(h('div', { class: HOST ? 'prompt in-host' : 'prompt' },
      HOST ? h('div', { class: 'p-bar' },
        h('span', { class: 'row', style: 'gap:6px' }, SHIELD(), 'NetVeto'),
        h('span', { class: 'row', style: 'gap:2px' },
          h('button', { class: 'p-x p-min', 'aria-label': tx('מזער לשורת המשימות'), title: tx('מזער לשורת המשימות (השאלה נשארת פתוחה)'), onclick: () => HOST.postMessage(JSON.stringify({ type: 'minimize' })) }, '—'),
          h('button', { class: 'p-x', 'aria-label': tx('סגור. השאלות יחכו, ויישאלו שוב בניסיון הבא'), title: tx('סגור. השאלות יחכו, ויישאלו שוב בניסיון הבא'), onclick: closeLater }, '✕'))) : null,
      queue,
      // Keyed by the question: a new one is a new box, which slides in (and takes no clicks
      // while it moves, so a quick second click does not land on the next program's rows).
      h('div', { key: p.key, class: 'p-swap' + (changed ? ' in' : '') }, panel(p, now))));
  }

  // "לפני X" texts tick without re-rendering (a re-render would close an open list).
  every(5000, () => {
    const now = Math.floor(Date.now() / 1000) + (state ? state.now - Math.floor(Date.now() / 1000) : 0);
    document.querySelectorAll('.ago').forEach((el) => { el.textContent = ago(+el.dataset.t, now); });
  });

  // After each render; ResizeObserver alone may not run while our popup is still hidden.
  const afterRender = () => { if (!MAIN) setTimeout(() => { if (typeof fit === 'function') fit(); }, 0); };

  // Our popup: ✕ and Esc mean "decide later" for everything shown, then the window hides.
  async function closeLater() {
    closing = true;
    // Rows already marked ✓ or ✕ are decisions: kept, not lost with the window.
    try {
      for (const p of (state && state.pending) || []) if (rowChoice[p.key] && Object.keys(rowChoice[p.key]).length) await sendRows(p);
    } catch (e) { /* the rest still waits */ }
    try { await api('/api/dismiss', { key: '*' }); } catch (e) { /* hide anyway */ }
    if (HOST) HOST.postMessage(JSON.stringify({ type: 'close', why: 'closed by the user' })); else window.close();
  }
  if (!MAIN) document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeLater(); });
  // While the window prepares off screen: its height is told only once the new question is
  // drawn and painted, so it comes into view whole, at its final size.
  let preparing = false;
  const painted = () => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
  if (!MAIN) window.onPopupShow = async (m) => {
    showAll = !!m.all;
    closing = false;
    current = null;   // a new showing starts from what waits now
    shownKey = null;
    preparing = true;
    lastJson = '';
    lastContent = 0;
    try { await poll(); await Promise.race([painted(), new Promise((r) => setTimeout(r, 300))]); } finally { preparing = false; }
    if (typeof fit === 'function') fit();
  };


  // Tell the window how tall the content is, so it can fit exactly.
  const fit = () => {
    const el = document.querySelector('.prompt');
    if (!el || closing || preparing || MAIN) return;
    const height = Math.ceil(el.getBoundingClientRect().height);
    // Our popup sizes itself to exactly this; an Edge window is resized by the tray.
    if (HOST) HOST.postMessage(JSON.stringify({ type: 'height', h: height, ratio: window.devicePixelRatio }));
  };
  // Only when the content changes (not when the window is resized, which looped).
  let lastContent = 0;
  if (!MAIN) new ResizeObserver(() => {
    const el = document.querySelector('.prompt');
    const hgt = el ? Math.ceil(el.getBoundingClientRect().height) : 0;
    if (Math.abs(hgt - lastContent) > 2) { lastContent = hgt; fit(); }
  }).observe(document.getElementById('app'));
  window.redrawScreen = render;
  follow(poll, MAIN ? () => document.activeElement && document.activeElement.tagName === 'SELECT' : null, MAIN);
}

// ---------------------------------------------------------------- now
// mode "temps": only the full list of temporary rules (from the link on "Now").
function nowPage(mode) {
  const FULL = mode === 'temps';
  let state = null;
  let sortT = { key: 'left', dir: 1 }, sortB = { key: 'last', dir: -1 };

  async function poll() {
    try { const s = await api('/api/state'); state = s; if (fresh('now', s)) render(); } catch (e) { showError(e); }
  }
  async function act(path, body) { try { await api(path, body); await poll(); } catch (e) { showError(e); } }
  // Question windows ("popups") put to sleep for a while; the button says when they are.
  function popupButton(s) {
    const times = [[tx('ל-15 דקות'), 15], [tx('לשעה'), 60], [tx('ל-4 שעות'), 240], [tx('עד מחר בבוקר'), untilMorning()], [tx('עד שאבטל'), null]]
      .map(([l, m]) => [l, () => act('/api/quiet', m ? { minutes: m } : {})]);
    if (s.quiet) return menuButton('quiet', [icon('snooze', 18), tx('פופאפ מושתק ') + (s.quietUntil ? tx('עד ') + clock(s.quietUntil) : tx('עד שתבטל'))],
      [[tx('בטל השתקה'), () => act('/api/quiet', { off: true })]].concat(times.map(([l, run]) => [tx('השתק ') + lc(l), run])), render,
      { cls: 'snooze on', title: tx('חלונות שאלה לא קופצים. החסימה והרישום ממשיכים, והמספר על האייקון שליד השעון מראה כמה מחכות.') });
    return menuButton('quiet', [icon('snooze', 18), tx('פופאפ')], times.map(([l, run]) => [tx('השתק ') + lc(l), run]), render,
      { cls: 'snooze', title: tx('השתק את חלונות השאלה לזמן מה. החסימה והרישום ממשיכים.') });
  }

  function render() {
    const s = state, now = s.now;
    const parts = [];
    const status = s.pausedUntil ? [tx('מושהית'), 'ask'] : s.protecting ? [tx('ההגנה פעילה'), 'allow'] : [tx('ההגנה כבויה'), 'block'];
    parts.push(h('div', { class: 'row', style: 'justify-content:space-between' },
      h('div', { class: 'row' }, h('h1', {}, tx('עכשיו')), h('span', { class: 'chip ' + status[1] }, status[0])),
      h('div', { class: 'row head-actions' },
        popupButton(s),
        s.pausedUntil
          ? h('button', { class: 'btn', onclick: () => act('/api/resume', {}) }, tx('חדש את ההגנה'))
          : s.protecting
            // Off for a while (a pause, back by itself) or for good: one button, one question.
            ? menuButton('off', tx('כבה הגנה'), [[tx('ל-5 דקות'), 5], [tx('ל-15 דקות'), 15], [tx('לחצי שעה'), 30], [tx('לשעה'), 60], [tx('ל-4 שעות'), 240], [tx('כיבוי מוחלט'), null]]
                .map(([l, m]) => [l, () => {
                  const q = m ? tx('לכבות את ההגנה ') + lc(l) + tx('? אחר כך היא תחזור לבד.') : tx('לכבות את ההגנה עד שתפעיל אותה שוב?');
                  if (confirm(q + tx('\n\nבזמן הזה כל התוכנות יוכלו להתחבר לרשת, ושום דבר לא נשאל.'))) act(m ? '/api/pause' : '/api/off', m ? { minutes: m } : {});
                }]), render, { title: tx('כבה לזמן מה, או לגמרי') })
            : h('button', { class: 'btn primary', onclick: () => act('/api/resume', {}) }, tx('הפעל את ההגנה')))));
    // "Only our rules" is always on; only a problem with it is shown.
    if (s.protecting && s.layerError) parts.push(h('div', { class: 'error' }, tx('השכבה שחוסמת חוקי היתר של תוכנות אחרות לא הופעלה: ') + s.layerError));
    if (!s.protecting && !s.pausedUntil) {
      parts.push(h('div', { class: 'banner warn' },
        h('span', {}, tx('ההגנה כבויה: שום דבר לא נחסם ולא נשאל.')),
        h('button', { class: 'btn primary', onclick: () => act('/api/resume', {}) }, tx('הפעל את ההגנה'))));
    }
    parts.push(h('div', { id: 'err', class: 'error', hidden: !s.error }, s.error ? tx('שגיאה: ') + s.error : ''));
    if (s.notEnforcing) {
      parts.push(h('div', { class: 'error', style: 'line-height:1.6' },
        h('strong', {}, s.notEnforcing + tx(' מתירה לתוכנות לצאת, מעל חומת האש של Windows. ')),
        tx('ב-10 הדקות האחרונות לפחות 3 תוכנות שאין להן חוק אצלנו יצאו דרכה, בלי שנשאלת. ') +
        tx('אם זו חומת אש של תוכנה אחרת (כמו ESET), צריך לכבות אותה לגמרי בהגדרות שלה, לא רק להשהות. ') +
        tx('פרטים ביומן החיבורים, בעמודה "לפי מה".')));
    }
    if (s.alerts && s.alerts.length) {
      parts.push(h('div', { class: 'error', style: 'line-height:1.6' },
        h('div', { class: 'row', style: 'justify-content:space-between' },
          h('strong', {}, tx('שינויים בחומת האש של Windows שלא אנחנו עשינו')),
          h('button', { class: 'small-btn', onclick: () => act('/api/alerts/clear', {}) }, tx('ראיתי, נקה'))),
        h('ul', { style: 'margin:6px 0 0;padding-inline-start:20px' },
          ...s.alerts.slice(0, 8).map((a) => h('li', {}, a.text + ' · ' + ago(a.time, now))))));
    }
    if (s.trialEnds) {
      parts.push(h('div', { class: 'banner warn' },
        h('span', { style: 'font-weight:700' }, tx('הפעלה ניסיונית: ההגנה תיכבה לבד בעוד ') + left({ kind: 'at', unix: s.trialEnds }, now) + '.'),
        h('button', { class: 'btn', onclick: () => act('/api/trial/confirm', {}) }, tx('השאר את ההגנה פעילה'))));
    }
    if (s.pending.length) {
      parts.push(h('div', { class: 'banner blue' },
        h('span', { style: 'font-weight:700' }, s.pending.length + tx(' מחכות להחלטה: ') + s.pending.map((p) => p.name).join(', ')),
        h('a', { class: 'btn', href: 'decide.html', style: 'text-decoration:none;display:inline-flex;align-items:center' }, tx('להחליט עכשיו'))));
    }

    const tg = 'minmax(130px,1fr) minmax(170px,1.3fr) ' + COL_DIR + ' 70px 100px ' + COL_ACTS;
    const allTemps = sortRows(s.temps, sortT, (t, k) => k === 'left' ? leftSort(t.rule.expiry, now) : k === 'what' ? describeRule(t.rule).what : k === 'action' ? t.rule.allow : k === 'dir' ? !!t.rule.inbound : t.name);
    // On "Now" only the few that end first; all of them on their own screen.
    const SHOWN = 5;
    const temps = FULL ? allTemps : allTemps.slice(0, SHOWN);
    const tempsCard = h('section', { class: 'card' },
      h('div', { class: 'card-head' }, h('h2', {}, tx('חוקים זמניים פעילים')),
        h('span', { class: 'muted' }, FULL || allTemps.length <= SHOWN ? allTemps.length + tx(' פעילים') : tx('מוצגים ') + SHOWN + tx(' שנגמרים ראשונים מתוך ') + allTemps.length)),
      h('div', { class: 'scroll' }, h('div', { class: 'table' },
        headRow([['name', tx('תוכנה')], ['what', tx('על מה')], ['dir', tx('כיוון')], ['action', tx('החלטה')], ['left', tx('נשאר')], [null]], tg, sortT, (k) => { sortT = toggleSort(sortT, k); render(); }),
        temps.length ? temps.map((t) => {
          const d = describeRule(t.rule);
          const soon = t.rule.expiry.kind === 'at' && t.rule.expiry.unix - now <= 300;
          return h('div', { class: 'tr', style: 'grid-template-columns:' + tg },
            h('span', { style: 'font-weight:600' }, progLink(t.name, t.path, t.service)),
            h('span', { class: d.mono ? 'mono' : '', style: 'text-align:' + PAGE_START + ';min-width:0;overflow:hidden;text-overflow:ellipsis' }, d.what),
            h('span', {}, dirChip(!t.rule.inbound)),
            h('span', {}, h('span', { class: 'chip ' + (t.rule.allow ? 'allow' : 'block') }, t.rule.allow ? tx('מותר') : tx('חסום'))),
            h('span', { class: 'num', style: soon ? 'color:var(--warn);font-weight:700' : '' }, left(t.rule.expiry, now)),
            h('span', { class: 'row', style: 'justify-content:flex-end;flex-wrap:nowrap;gap:4px' },
              h('button', { class: 'btn small-btn', title: tx('מבטל את החוק עכשיו'), onclick: () => act('/api/rule/delete', { key: t.key, id: t.rule.id }) }, tx('בטל')),
              h('button', { class: 'btn small-btn', title: tx('החוק יישאר תמיד'), onclick: () => act('/api/rule/keep', { key: t.key, id: t.rule.id }) }, tx('קבוע'))));
        }) : h('div', { class: 'empty' }, tx('אין חוקים זמניים כרגע.')),
        !FULL && allTemps.length > SHOWN
          ? h('div', { class: 'tr', style: 'display:block' }, h('a', { href: 'temps.html', style: 'font-weight:600' }, tx('הצג את כל ') + allTemps.length + tx(' החוקים הזמניים')))
          : null)));
    if (FULL) {
      // The temporary rules only, with a way back.
      show(h('div', { class: 'shell' }, nav('now'),
        h('main', { class: 'main' },
          h('div', { class: 'row', style: 'justify-content:space-between' }, h('h1', {}, tx('חוקים זמניים')), h('a', { href: 'now.html' }, tx('חזרה ל"עכשיו"'))),
          h('div', { id: 'err', class: 'error', hidden: true }),
          tempsCard)));
      return;
    }
    parts.push(tempsCard);

    const bg = '54px ' + COL_DIR + ' minmax(130px,1fr) minmax(190px,1.4fr) 104px 44px minmax(170px,1.1fr)';
    const blocked = sortRows(s.recentBlocked, sortB, (b, k) => k === 'host' ? (b.host || b.ip) : k === 'kind' ? b.port : k === 'dir' ? !!b.inbound : b[k]);
    parts.push(h('section', { class: 'card' },
      h('div', { class: 'card-head' }, h('h2', {}, tx('נחסם ב-10 הדקות האחרונות')), h('span', { class: 'muted' }, tx('אם משהו לא עובד, בדוק כאן אם הוא נחסם'))),
      h('div', { class: 'scroll' }, h('div', { class: 'table' },
        headRow([['last', tx('שעה')], ['dir', tx('כיוון')], ['name', tx('תוכנה')], ['host', tx('שרת וכתובת')], ['kind', tx('סוג')], ['count', tx('פעמים')], ['why', tx('למה')]], bg, sortB, (k) => { sortB = toggleSort(sortB, k); render(); }),
        blocked.length ? blocked.map((b) => h('div', { key: logKey(b), 'data-k': logKey(b), class: 'tr', style: 'grid-template-columns:' + bg },
          h('span', { class: 'num muted' }, clock(b.last)),
          h('span', {}, dirChip(!b.inbound)),
          h('span', { style: 'display:flex;flex-direction:column' }, h('span', { style: 'font-weight:600' }, progLink(b.name, b.path, b.service)), b.service ? h('span', { class: 'muted small' }, b.service) : null),
          hostCell(b.host, b.other_hosts, b.reverse_name, b.ip, b.port),
          portCell(b.port, b.proto),
          h('span', { class: 'num muted small' }, '×' + b.count),
          whyCell(b))) : h('div', { class: 'empty' }, tx('שום דבר לא נחסם בעשר הדקות האחרונות.'))))));

    show(h('div', { class: 'shell' }, nav('now'), h('main', { class: 'main' }, parts)));
  }
  // Shows the latest blocked connections too, so new connections matter here.
  window.redrawScreen = render;
  follow(poll, null, ['state', 'log']);
  // Only for the "time left" column, which changes without any event.
  every(15000, () => { if (state) render(); });
}

// ---------------------------------------------------------------- rules
// Reads an ESET settings export (Setup > Advanced setup > Import/Export settings).
function parseEset(text) {
  const doc = new DOMParser().parseFromString(text, 'application/xml');
  if (doc.querySelector('parsererror')) throw new Error(tx('הקובץ לא נקרא. צריך את קובץ ה-XML שמייצאים מ-ESET.'));
  const kids = (el, tag, name) => [...el.children].filter((c) => c.tagName === tag && (!name || c.getAttribute('NAME') === name));
  const fw = [...doc.getElementsByTagName('ITEM')].find((e) => e.getAttribute('NAME') === 'Firewall' && e.parentElement && e.parentElement.getAttribute('NAME') === 'Settings');
  const rulesEl = fw && kids(fw, 'ITEM', 'Rules')[0];
  if (!rulesEl) throw new Error(tx('לא מצאתי בקובץ חוקים של חומת האש של ESET.'));
  const nodes = (el) => Object.fromEntries(kids(el, 'NODE').map((c) => [c.getAttribute('NAME'), c.getAttribute('VALUE') || '']));
  const skipped = { builtin: 0, inbound: 0, disabled: 0, noProgram: 0, ipSets: 0 };
  const rules = [];
  kids(rulesEl, 'ITEM').forEach((r, i) => {
    const d = nodes(r);
    const appEl = kids(r, 'ITEM', 'Application')[0];
    const app = appEl ? nodes(appEl) : {};
    const sets = (kids(r, 'ITEM', 'RemoteIpSetsUuids')[0] || { children: [] }).children.length;
    if ((d.Uuid || '').startsWith('ffffffff')) { skipped.builtin++; return; }
    if (d.Direction === '1') { skipped.inbound++; return; }
    if (d.Enabled !== '1') { skipped.disabled++; return; }
    if (!app.Path) { skipped.noProgram++; return; }
    if (sets && !d.RemoteIpAddresses) { skipped.ipSets++; return; }
    rules.push({
      id: 'e' + i, name: d.DisplayName || '', path: app.Path, service: app.WindowsServiceName || null,
      allow: d.Action === '1',
      proto: d.NetworkProtocol === '6' ? 'tcp' : d.NetworkProtocol === '17' ? 'udp' : null,
      ports: d.RemotePorts || null, addresses: d.RemoteIpAddresses || null,
    });
  });
  return { rules, skipped };
}

// The ESET import, inside the rules screen. Returns a function that draws it; `redraw`
// redraws the whole screen (when the import's own state changes).
function importView(onDone, redraw) {
  let parsed = null, picked = new Set(), error = '', result = '';
  const render = () => redraw();
  function what(r) {
    if (!r.addresses && !r.ports) return tx('הכול');
    return [r.addresses, r.ports ? tx('פורט ') + r.ports : null].filter(Boolean).join(' · ');
  }
  function view() {
    const file = h('input', { type: 'file', accept: '.xml', id: 'esetfile', onchange: async (e) => {
      const f = e.target.files[0]; if (!f) return;
      try { parsed = parseEset(await f.text()); picked = new Set(parsed.rules.map((r) => r.id)); error = ''; result = ''; }
      catch (err) { parsed = null; error = err.message; }
      render();
    } });
    const parts = [
      h('div', { style: 'padding:18px 20px;display:flex;flex-direction:column;gap:8px;border-bottom:1px solid var(--line)' },
        h('h2', {}, tx('ייבוא חוקים מ-ESET')),
        h('div', { class: 'muted' }, tx('ב-ESET: לחץ F5 (הגדרות מתקדמות), ובתחתית החלון בחר "Import/Export settings" ← Export. אחר כך בחר כאן את הקובץ.')),
        h('div', { class: 'row' }, h('label', { for: 'esetfile', style: 'font-weight:600' }, tx('קובץ הייצוא:')), file,
          h('button', { class: 'btn link', onclick: onDone }, tx('סגור'))),
        error ? h('div', { class: 'error' }, error) : null,
        result ? h('div', { class: 'banner warn' }, result) : null),
    ];
    if (parsed) {
      const sk = parsed.skipped;
      const notes = [
        sk.builtin && sk.builtin + tx(' חוקים שבאים עם ESET עצמה'),
        sk.inbound && sk.inbound + tx(' חוקים לחיבורים נכנסים (עוד לא נתמך)'),
        sk.disabled && sk.disabled + tx(' חוקים כבויים'),
        sk.noProgram && sk.noProgram + tx(' חוקים שלא שייכים לתוכנה מסוימת'),
        sk.ipSets && sk.ipSets + tx(' חוקים שמשתמשים בקבוצת כתובות של ESET'),
      ].filter(Boolean);
      const allOn = picked.size === parsed.rules.length;
      parts.push(h('div', { style: 'padding:12px 20px;display:flex;flex-direction:column;gap:8px' },
        h('div', {}, tx('נמצאו ') + parsed.rules.length + tx(' חוקים לייבוא.') + (notes.length ? tx(' לא ייובאו: ') + notes.join(', ') + '.' : '')),
        parsed.rules.some((r) => !r.service && /(^|\\)svchost\.exe$/i.test(r.path))
          ? h('div', { class: 'muted small' }, tx('ב-ESET החוקים של svchost לא מציינים שירות, ולכן הם חלים על כל שירותי Windows יחד. חסימה של כתובת מסוימת כך היא בטוחה; היתר כללי פותח את הכתובת לכל השירותים.'))
          : null,
        h('div', { class: 'row' },
          h('button', { class: 'btn', onclick: () => { picked = allOn ? new Set() : new Set(parsed.rules.map((r) => r.id)); render(); } }, allOn ? tx('נקה הכול') : tx('סמן הכול')),
          h('button', { class: 'btn', onclick: () => { picked = new Set(parsed.rules.filter((r) => !r.allow).map((r) => r.id)); render(); } }, tx('רק חסימות')),
          h('button', { class: 'btn', title: tx('היתרים של svchost בלי שירות חלים על כל שירותי Windows יחד'), onclick: () => { picked = new Set(parsed.rules.filter((r) => !(r.allow && !r.service && /(^|\\)svchost\.exe$/i.test(r.path))).map((r) => r.id)); render(); } }, tx('בלי היתרים כלליים ל-svchost')),
          h('button', { class: 'btn primary', disabled: picked.size === 0, onclick: async () => {
            const items = parsed.rules.filter((r) => picked.has(r.id)).map(({ path, service, allow, proto, ports, addresses }) => ({ path, service, allow, proto, ports, addresses }));
            try { const r = await api('/api/import', { items }); result = tx('יובאו ') + r.added + tx(' חוקים. הם מופיעים ברשימת התוכנות, עם "יובא מ-ESET".'); parsed = null; }
            catch (err) { error = err.message; }
            render();
          } }, tx('ייבא ') + picked.size + tx(' חוקים')))));
      const g = '28px 200px minmax(0,1fr) 80px';
      parts.push(h('div', { class: 'scroll' }, h('div', { style: 'min-width:640px' },
        parsed.rules.map((r) => h('label', { class: 'tr', style: 'grid-template-columns:' + g + ';cursor:pointer' },
          h('input', { type: 'checkbox', checked: picked.has(r.id), onchange: () => { picked.has(r.id) ? picked.delete(r.id) : picked.add(r.id); render(); } }),
          h('span', { style: 'display:flex;flex-direction:column;min-width:0' },
            h('span', { style: 'font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap', title: r.path }, r.path.split('\\').pop()),
            r.service ? h('span', { class: 'muted small' }, r.service)
              : /(^|\\)svchost\.exe$/i.test(r.path) ? h('span', { class: 'muted small' }, tx('כל השירותים בתוך svchost')) : null),
          h('span', { class: 'mono', style: 'text-align:' + PAGE_START + ';overflow:hidden;text-overflow:ellipsis;white-space:nowrap' }, what(r)),
          h('span', {}, h('span', { class: 'chip ' + (r.allow ? 'allow' : 'block') }, r.allow ? tx('מותר') : tx('חסום'))))))));
    }
    return h('section', { class: 'card' }, parts);
  }
  return view;
}

// ---- import and export of rules (on the "All rules" screen)
// `redraw` draws the screen again; `refresh` fetches fresh data and draws.
function ioTools(redraw, refresh) {
  let importing = location.hash === '#import', importBox = null, tools = importing, toolsNote = '';
  const render = redraw;
  const poll = refresh;
  function toolsPanel() {
    const tile = (ic, title, text, onclick, extra) => h('button', { class: 'tile', onclick },
      h('span', { class: 'tile-icon' }, icon(ic, 22)),
      h('span', { class: 'tile-body' }, h('span', { class: 'tile-title' }, title), h('span', { class: 'muted small' }, text)), extra || null);
    let fileEl = null;
    const file = h('input', { type: 'file', accept: '.json', hidden: true, ref: (el) => { fileEl = el; }, onchange: async (e) => {
      const f = e.target.files[0]; if (!f) return;
      try {
        e.target.value = '';
        const r = await api('/api/import-file', JSON.parse(await f.text()));
        toolsNote = r.added ? tx('נוספו ') + r.added + tx(' חוקים מהקובץ.') : tx('כל החוקים שבקובץ כבר קיימים כאן.');
        await poll(); render();
      } catch (err) { showError(err); }
    } });
    async function exportRules() {
      try {
        const data = await api('/api/export');
        delete data.ok;
        const day = new Date().toISOString().slice(0, 10);
        // A plain link outside the drawn page, clicked once to start the download.
        const a = document.createElement('a');
        a.href = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }));
        a.download = 'netveto-rules-' + day + '.json';
        document.body.append(a); a.click(); a.remove();
        toolsNote = tx('הקובץ נשמר בתיקיית ההורדות. חוקים זמניים לא נכללים בו.');
        render();
      } catch (e) { showError(e); }
    }
    return h('section', { class: 'card', 'aria-label': tx('ייבוא וייצוא') },
      h('div', { class: 'card-head' }, h('h2', { style: 'font-size:16px' }, tx('ייבוא וייצוא')),
        h('button', { class: 'btn link icon-only', 'aria-label': tx('סגור'), title: tx('סגור'), onclick: () => { tools = false; toolsNote = ''; render(); } }, icon('x', 18))),
      h('div', { class: 'tiles' },
        tile('download', tx('ייצוא החוקים'), tx('קובץ עם כל החוקים הקבועים, לגיבוי או למחשב אחר'), exportRules),
        tile('upload', tx('ייבוא מקובץ'), tx('קובץ שיוצא מכאן. חוקים שכבר קיימים לא יוכפלו'), () => fileEl && fileEl.click()),
        tile('file', tx('ייבוא מ-ESET'), tx('מקובץ ההגדרות שמייצאים מ-ESET'), () => { importing = true; render(); })),
      file,
      toolsNote ? h('div', { class: 'muted', style: 'padding:0 16px 14px' }, toolsNote) : null);
  }
  return {
    button: () => h('button', { class: 'btn icon-btn', 'aria-expanded': tools || importing ? 'true' : 'false',
      onclick: () => { tools = !(tools || importing); importing = false; importBox = null; redraw(); } }, icon('swap', 18), tx('ייבוא וייצוא')),
    panel: () => {
      if (importing && !importBox) importBox = importView(() => { importing = false; importBox = null; history.replaceState(null, '', location.pathname); refresh(); redraw(); }, () => redraw());
      return importing ? importBox() : tools ? toolsPanel() : null;
    },
  };
}

function rulesPage() {
  let state = null, pick = pendingPick, filter = '';
  // "Everything else: allowed" with blocks by host name: those blocks could miss a new address of
  // their server, so they become blocks of the addresses learned so far, if the user agrees.
  async function setFallback(p, k) {
    try { await api('/api/fallback', { key: p.key, fallback: k }); await poll(); }
    catch (e) {
      const m = /NAMED_BLOCKS:(.*)/.exec(e.message || '');
      if (!m) { showError(e); return; }
      if (!confirm(tx('לתוכנה הזו יש חוקי חסימה לפי שם שרת: ') + m[1] + tx('.\n\nכש"כל השאר" מותר, חסימה כזו לא אמינה: כתובת חדשה של השרת, שעוד לא ראינו, תעבור.\n\n') +
        tx('להפוך אותם לחסימה של הכתובות שנראו עד עכשיו, ולהמשיך? (חוק שעוד לא נראו לו כתובות יימחק.)'))) return;
      try { await api('/api/fallback', { key: p.key, fallback: k, convert: true }); await poll(); } catch (e2) { showError(e2); }
    }
  }
  // The rule being edited (its id) and the form's values so far.
  let editing = null, draft = null, editErr = null;
  const EDIT_DURS = [['keep', tx('בלי שינוי')], ['once', tx('לדקה')], ['5m', tx('ל-5 דקות')], ['15m', tx('לרבע שעה')], ['30m', tx('לחצי שעה')], ['1h', tx('לשעה')], ['12h', tx('ל-12 שעות')], ['restart', tx('עד הפעלה מחדש')], ['always', tx('תמיד')]];
  function startEdit(r) {
    const t = r.target || {};
    editing = r.id; editErr = null;
    draft = { allow: r.allow, kind: t.host ? 'host' : t.address ? 'address' : t.web ? 'web' : 'any', what: t.host || t.address || '',
      proto: t.proto || '', ports: t.ports || '', duration: 'keep' };
    render();
  }
  async function saveEdit(p, r) {
    try {
      await api('/api/rule/edit', { key: p.key, id: r.id, ...draft, ports: draft.kind === 'web' ? '' : draft.ports, proto: draft.kind === 'web' ? '' : draft.proto });
      editing = null; draft = null; editErr = null; await poll(); render();
    } catch (e) { editErr = e.message || String(e); render(); }
  }
  function editForm(p, r) {
    const d = draft, inb = !!r.inbound;
    const set = (k) => (e) => { d[k] = e.target.value; render(); };
    const noPorts = d.kind === 'web' || d.proto === 'icmp' || d.proto === 'icmpv6';
    const field = (label, el) => h('label', { class: 'efield' }, h('span', { class: 'muted small' }, label), el);
    return h('div', { class: 'rule-edit', onkeydown: (e) => { if (e.key === 'Escape') { editing = null; render(); } } },
      h('div', { class: 'tri', role: 'group', 'aria-label': tx('החלטה') },
        h('button', { 'data-k': 'allow', 'aria-pressed': d.allow ? 'true' : 'false', onclick: () => { d.allow = true; render(); } }, tx('✓ מותר')),
        h('button', { 'data-k': 'block', 'aria-pressed': d.allow ? 'false' : 'true', onclick: () => { d.allow = false; render(); } }, tx('✕ חסום'))),
      field(inb ? tx('ממי') : tx('אל מה'), h('select', { class: 'dur', onchange: set('kind') },
        (inb ? [['address', tx('מחשב או רשת')], ['any', tx('מכל מקום')]] : [['host', tx('שרת (שם)')], ['address', tx('כתובת, רשת או טווח')], ['web', tx('כל האתרים (80, 443)')], ['any', tx('לכל מקום')]])
          .map(([v, l]) => h('option', { value: v, selected: d.kind === v, disabled: v === 'host' && !d.allow && p.fallback === 'allow' }, l)))),
      !inb && !d.allow && p.fallback === 'allow' && d.kind === 'host'
        ? h('div', { class: 'error', style: 'flex-basis:100%' }, tx('כש"כל השאר" מותר, אי אפשר לחסום לפי שם שרת: כתובת חדשה שלו תעבור. בחר כתובת או רשת.')) : null,
      d.kind === 'host' || d.kind === 'address' ? field(d.kind === 'host' ? tx('שם (‎*.example.com לכל הדומיין)') : tx('כתובת (192.168.1.0/24, טווח עם -)'),
        h('input', { class: 'mono', dir: 'ltr', value: d.what, oninput: (e) => { d.what = e.target.value; }, placeholder: d.kind === 'host' ? 'www.example.com' : '192.168.1.10' })) : null,
      d.kind === 'web' ? null : field(tx('פרוטוקול'), h('select', { class: 'dur', onchange: set('proto') },
        [['', tx('הכול')], ['tcp', 'TCP'], ['udp', 'UDP'], ['icmp', tx('ICMP (פינג)')], ['icmpv6', 'ICMPv6']].map(([v, l]) => h('option', { value: v, selected: d.proto === v }, l)))),
      noPorts ? null : field(inb ? tx('פורט כאן') : tx('פורט'), h('input', { class: 'mono', dir: 'ltr', size: 10, value: d.ports, oninput: (e) => { d.ports = e.target.value; }, placeholder: tx('הכול') })),
      field(tx('לכמה זמן'), h('select', { class: 'dur', onchange: set('duration') },
        EDIT_DURS.map(([v, l]) => h('option', { value: v, selected: d.duration === v }, v === 'keep' ? l + ' (' + left(r.expiry, state.now) + ')' : l)))),
      h('div', { class: 'row', style: 'gap:8px;align-self:flex-end' },
        h('button', { class: 'btn primary', onclick: () => saveEdit(p, r) }, tx('שמור')),
        h('button', { class: 'btn', onclick: () => { editing = null; draft = null; render(); } }, tx('ביטול'))),
      editErr ? h('div', { class: 'error', style: 'flex-basis:100%' }, editErr) : null);
  }
  // Opened for one program (from the panel or All rules): bring it into view once drawn.
  let jump = !!pendingPick;
  pendingPick = null;
  const FB = {
    allow: [tx('מותר'), tx('בלי לשאול'), tx('השאר: מותר'), 'allow'],
    ask: [tx('שאל כל פעם'), tx('בינתיים חסום'), tx('השאר: שואל'), 'ask'],
    block: [tx('חסום'), tx('בלי לשאול'), tx('השאר: חסום'), 'block'],
  };
  async function poll() { try { const s = await api('/api/state'); state = s; if (fresh('rules', s.programs)) render(); } catch (e) { showError(e); } }
  async function act(path, body) { try { await api(path, body); await poll(); } catch (e) { showError(e); } }

  function plain(p) {
    const short = (r) => { const d = describeTarget(r.target); return d.label === tx('סוג תקשורת') ? d.what : d.what; };
    const out = p.rules.filter((r) => !r.inbound);
    const allowed = out.filter((r) => r.allow).map(short), blocked = out.filter((r) => !r.allow).map(short);
    const ins = p.rules.filter((r) => r.inbound && r.allow).map((r) => describeIn(r.target).what);
    const outs = [];
    if (allowed.length) outs.push(tx('מותר ') + allowed.join(', ') + '.');
    if (blocked.length) outs.push(tx('חסום ') + blocked.join(', ') + '.');
    const rest = out.length ? tx('כל השאר') : tx('הכול');
    outs.push(p.fallback === 'allow' ? rest + tx(' מותר.') : p.fallback === 'block' ? rest + tx(' חסום.') : (out.length ? tx('על כל השאר ') : '') + tx('שואל אותך על כל חיבור חדש, ובינתיים חסום.'));
    const inn = (ins.length ? tx('מותר ') + ins.join('; ') + tx('. על כל השאר ') : '') + tx('שואל אותך על כל חיבור חדש, ובינתיים חסום.');
    return [h('div', { class: 'row', style: 'gap:6px;flex-wrap:nowrap;align-items:baseline' }, h('strong', {}, tx('יציאה:')), h('span', {}, outs.join(' '))),
      h('div', { class: 'row', style: 'gap:6px;flex-wrap:nowrap;align-items:baseline' }, h('strong', {}, tx('כניסה מבחוץ:')), h('span', {}, inn))];
  }
  // One direction of a program in a word: everything allowed, allowed in part, or blocked.
  function dirStatus(p, inbound) {
    const rules = p.rules.filter((r) => !!r.inbound === inbound);
    const allows = rules.some((r) => r.allow), blocks = rules.some((r) => !r.allow);
    // Coming in there is no "everything else": what no rule allows is asked about.
    const rest = inbound ? 'ask' : p.fallback;
    const [text, cls, tip] = rest === 'allow'
      ? (blocks ? [tx('מותר חלקית'), 'ask', tx('הכול מותר חוץ ממה שיש לו חוק חסימה')] : [tx('מותר'), 'allow', tx('כל חיבור מותר, בלי לשאול')])
      : allows ? [tx('מותר חלקית'), 'ask', tx('מותר רק מה שיש לו חוק היתר; על השאר ') + (rest === 'block' ? lc(tx('חסום')) : tx('שואל אותך, ובינתיים חסום'))]
      : rest === 'block' ? [tx('חסום'), 'block', tx('הכול חסום, בלי לשאול')] : [tx('שואל'), 'gone', tx('כל חיבור חדש: שואל אותך, ובינתיים חסום')];
    return h('span', { class: 'chip ' + cls, title: (inbound ? tx('כניסה: ') : tx('יציאה: ')) + tip }, dirIcon(inbound ? 'in' : 'out', 15), text);
  }
  function sub(p) {
    if (p.waiting) return tx('מחכה להחלטה');
    if (p.byName && !p.seenPaths.length) return tx('לפי שם קובץ · עוד לא נראתה');
    const a = p.rules.filter((r) => r.allow).length, b = p.rules.length - a;
    const bits = [];
    if (p.fallback !== 'ask') bits.push(p.fallback === 'allow' ? tx('כל השאר מותר') : tx('כל השאר חסום'));
    if (a) bits.push(a === 1 ? tx('חוק היתר אחד') : a + tx(' חוקי היתר'));
    if (b) bits.push(b === 1 ? tx('חוק חסימה אחד') : b + tx(' חוקי חסימה'));
    return bits.join(' · ') || tx('אין חוקים');
  }

  function render() {
    const progs = state.programs.filter((p) => {
      if (!filter) return true;
      const f = filter.toLowerCase();
      return (p.name + ' ' + p.path + ' ' + (p.service || '') + ' ' + p.rules.map((r) => r.target.host || r.target.address || '').join(' ')).toLowerCase().includes(f);
    });
    if (!progs.some((p) => p.key === pick)) pick = progs.length ? progs[0].key : null;
    const gone = (p) => p.installed === false;
    const item = (p) => h('button', { key: p.key, class: 'pitem' + (gone(p) ? ' gone' : ''), 'aria-current': p.key === pick ? 'true' : null, onclick: () => { pick = p.key; render(); } },
      progIcon(p.seenPaths && p.seenPaths[0] || p.path, 24),
      h('span', { style: 'display:flex;flex-direction:column;min-width:0;flex:1' }, h('span', { style: 'font-weight:600' }, p.name), h('span', { class: 'muted small' }, sub(p))),
      gone(p) ? h('span', { class: 'chip gone' }, tx('לא מותקנת')) : h('span', { class: 'pstat' }, dirStatus(p, false), dirStatus(p, true)));
    const apps = progs.filter((p) => !p.service && !gone(p)), svcs = progs.filter((p) => p.service && !gone(p)), gones = progs.filter(gone);
    const search = h('input', { id: 'q', type: 'search', class: 'search', placeholder: tx('למשל docker או datadoghq'), value: filter,
      oninput: (e) => { filter = e.target.value; render(); document.getElementById('q').focus(); } });
    const list = h('section', { class: 'card plist', 'aria-label': tx('רשימת תוכנות') },
      h('div', { style: 'padding:12px;border-bottom:1px solid var(--line)' }, h('label', { for: 'q', class: 'small muted', style: 'font-weight:600' }, tx('חיפוש תוכנה, שירות או שרת')), search),
      apps.length ? [h('div', { class: 'group' }, tx('תוכנות')), apps.map(item)] : null,
      svcs.length ? [h('div', { class: 'group' }, tx('שירותי Windows (בתוך svchost)')), svcs.map(item)] : null,
      gones.length ? [h('div', { class: 'group' }, tx('לא מותקנות במחשב')), gones.map(item)] : null,
      progs.length ? null : h('div', { class: 'empty' }, state.programs.length ? tx('לא נמצא.') : tx('עוד אין חוקים. הם ייווצרו מהתשובות שלך.')));

    const p = progs.find((x) => x.key === pick);
    const detail = p ? h('section', { class: 'card pdetail', 'aria-label': tx('פרטי התוכנה') },
      h('div', { style: 'padding:18px 20px;border-bottom:1px solid var(--line);display:flex;flex-direction:column;gap:6px' },
        h('div', { class: 'row', style: 'gap:4px' }, h('h2', { style: 'font-size:20px' }, progLink(p.name, p.seenPaths && p.seenPaths[0] || p.path, p.service)), gone(p) ? null : aboutButton({ name: p.name, path: p.seenPaths && p.seenPaths[0] || p.path, service: p.service }, render)),
        h('div', { class: 'mono small muted', dir: 'ltr', style: 'text-align:' + PAGE_START + ';overflow-wrap:anywhere' }, p.path + (p.service ? ' › ' + p.service : '')),
        // Gone from this computer: no file to describe or check.
        gone(p) ? null : programFacts(p.path, render, p.service),
        p.byName ? h('div', { class: 'small muted' }, tx('לפי שם קובץ (כך ESET שמרה אותה): חל על כל קובץ בשם הזה. ') +
          (p.seenPaths.length ? tx('נראתה רצה מ: ') + p.seenPaths.join(', ') : tx('עוד לא נראתה רצה, ולכן חומת האש של Windows עוד לא יודעת עליה. בפעם הראשונה שהיא תתחבר, החיבור ייחסם פעם אחת והחוק יתחיל לחול.'))) : null,
        gone(p) ? h('div', { class: 'banner', style: 'justify-content:space-between;flex-wrap:wrap;gap:8px' },
          h('span', {}, p.service ? tx('השירות הזה כבר לא מותקן במחשב.') : tx('קובץ התוכנה כבר לא נמצא במחשב.')),
          h('button', { class: 'btn', onclick: () => { if (confirm(tx(p.rules.length === 1 ? 'למחוק את "{name}" ואת החוק שלה?\n\nאם היא תותקן שוב, היא תישאל מחדש.' : 'למחוק את "{name}" ואת כל {n} החוקים שלה?\n\nאם היא תותקן שוב, היא תישאל מחדש.', { name: p.name, n: p.rules.length }))) act('/api/program/delete', { key: p.key }); } }, tx('מחק אותה וכל החוקים שלה'))) : null,
        h('div', { class: 'plain', style: 'display:flex;flex-direction:column;gap:4px' }, plain(p))),
      h('div', { style: 'padding:14px 20px 8px' }, h('span', { style: 'font-weight:700' }, tx('חוקים לחיבורים מסוימים'))),
      h('div', { class: 'rlist' },
        p.rules.length ? p.rules.map((r) => {
          const d = describeRule(r);
          // Addresses learned for a name: all of them, each copied by a click; past 8, the rest on hover.
          const seen = r.seen_addresses || [];
          const MAXA = 8;
          if (editing === r.id && draft) return h('div', { key: r.id + ':edit', class: 'ritem' }, editForm(p, r));
          // Two lines: what the rule is about; then its verdict, direction, how long, from whom.
          return h('div', { key: r.id, class: 'ritem' },
            h('div', { class: 'ritem-what' },
              h('span', { class: 'muted small' }, d.label),
              d.mono ? h('span', { class: 'mono', dir: 'ltr' }, copyable(d.what)) : h('span', {}, d.what),
              seen.length ? h('span', { class: 'addrs' },
                seen.slice(0, MAXA).map((a) => copyable(a, 'addr')),
                seen.length > MAXA ? h('span', { class: 'ico', 'data-tip': tx('כל ') + seen.length + tx(' הכתובות:\n') + seen.join('\n') }, '+' + (seen.length - MAXA)) : null) : null),
            h('div', { class: 'ritem-meta' },
              h('span', { class: 'chip ' + (r.allow ? 'allow' : 'block') }, r.allow ? tx('מותר') : tx('חסום')),
              dirChip(!r.inbound),
              h('span', { class: 'small' }, left(r.expiry, state.now)),
              h('span', { class: 'muted small', title: r.created ? tx('נוצר ') + stamp(r.created) : null },
                (r.source === 'eset' ? tx('יובא מ-ESET') : r.source === 'default' ? tx('ברירת מחדל') : tx('החלטה שלך')) + (r.created ? ' · ' + stamp(r.created) : '')),
              h('span', { class: 'ritem-act' },
                h('button', { class: 'btn link icon-only small-icon', 'aria-label': tx('ערוך חוק'), title: tx('ערוך חוק'), onclick: () => startEdit(r) }, icon('pencil', 16)),
                h('button', { class: 'btn link icon-only small-icon', 'aria-label': tx('מחק חוק'), title: tx('מחק חוק'), onclick: () => act('/api/rule/delete', { key: p.key, id: r.id }) }, icon('x', 16)))));
        }) : h('div', { class: 'empty' }, tx('אין. כל חיבור יוצא מטופל לפי "כל השאר".'))),
      h('div', { class: 'fallback' },
        h('div', {}, h('div', { style: 'font-weight:700;font-size:15px' }, tx('כל השאר')), h('div', { class: 'muted small' }, tx('כל חיבור יוצא שאף חוק למעלה לא מתאים לו') +
          (p.fallbackSource === 'eset' ? tx(' · נקבע בייבוא מ-ESET') : p.fallbackSource === 'user' ? tx(' · נקבע על ידך') + (p.fallbackAt ? ' ' + stamp(p.fallbackAt) : '') : ''))),
        h('div', { class: 'fbopts', role: 'radiogroup', 'aria-label': tx('כל השאר') },
          ['allow', 'ask', 'block'].map((k) => h('button', { role: 'radio', 'aria-checked': p.fallback === k ? 'true' : 'false', onclick: () => setFallback(p, k) },
            h('span', { style: 'font-weight:700' }, FB[k][0]), h('span', { class: 'muted small' }, FB[k][1])))))) : null;

    const main = h('main', { class: 'main' },
      h('div', { class: 'row', style: 'justify-content:space-between' },
        h('div', {}, h('h1', {}, tx('תוכנות וחוקים')), h('div', { class: 'muted' }, tx('תוכנה חדשה נחסמת קודם, ואז נשאלת.')))),
      h('div', { id: 'err', class: 'error', hidden: true }),
      h('div', { class: 'cols' }, list, detail));
    show(h('div', { class: 'shell' }, nav('rules'), main));
    if (jump && state) {
      jump = false;
      setTimeout(() => {
        const cur = document.querySelector('.plist .pitem[aria-current]');
        if (cur) cur.scrollIntoView({ block: 'center' });
        window.scrollTo(0, 0);
      }, 0);
    }
  }
  window.redrawScreen = render;
  follow(poll);
}

// ---------------------------------------------------------------- log
function logPage() {
  let data = null, filter = 0, q = '', sort = { key: 'last', dir: -1 }, frozen = false, range = 'all', limit = 100;
  const PAGE = 100;
  const RANGES = [['5m', tx('5 דקות'), 300], ['15m', tx('רבע שעה'), 900], ['1h', tx('שעה', null, 'period'), 3600], ['day', tx('היום'), null], ['week', tx('שבוע'), 7 * 86400], ['all', tx('תמיד'), Infinity]];
  // The start of the chosen period (today: since midnight).
  function since(now) {
    const r = RANGES.find(([k]) => k === range);
    if (r[0] === 'day') { const d = new Date(); d.setHours(0, 0, 0, 0); return d.getTime() / 1000; }
    return r[2] === Infinity ? 0 : now - r[2];
  }
  // The rows shown, as a file Excel opens (CSV in UTF-8 with a byte-order mark, so Hebrew reads right).
  function exportRows(rows) {
    const cell = (v) => { const t = v === null || v === undefined ? '' : String(v); return /[",\n\r]/.test(t) ? '"' + t.replace(/"/g, '""') + '"' : t; };
    const head = [tx('זמן'), tx('החלטה'), tx('כיוון'), tx('תוכנה'), tx('שירות'), tx('נתיב'), tx('שרת'), tx('כתובת'), tx('פורט'), tx('פרוטוקול'), tx('פעמים'), tx('לפי מה')];
    const lines = [head].concat(rows.map((e) => [stamp(e.last), e.allowed ? tx('מותר') : tx('נחסם'), e.inbound ? tx('נכנס') : tx('יוצא'), e.name, e.service || '', e.path,
      e.host || '', e.ip, e.port, (e.proto || '').toUpperCase(), e.count, e.why]));
    const text = '\ufeff' + lines.map((l) => l.map(cell).join(',')).join('\r\n');
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([text], { type: 'text/csv;charset=utf-8' }));
    a.download = 'netveto-log-' + new Date().toISOString().slice(0, 10) + '.csv';
    document.body.append(a); a.click(); a.remove();
  }
  async function poll() { if (frozen) return; try { const d = await api('/api/log'); data = d; if (fresh('log', d.entries)) render(); } catch (e) { showError(e); } }
  function render() {
    const g = '54px 70px ' + COL_DIR + ' minmax(130px,1fr) minmax(190px,1.4fr) 104px 44px minmax(170px,1.1fr)';
    const from = since(data.now);
    let rows = data.entries.filter((e) => e.last >= from && (filter === 0 || (filter === 1 ? !e.allowed : e.allowed)));
    if (q) rows = rows.filter((e) => (e.name + ' ' + e.path + ' ' + (e.service || '') + ' ' + (e.host || '') + ' ' + e.ip + ' ' + e.port).toLowerCase().includes(q.toLowerCase()));
    rows = sortRows(rows, sort, (e, k) => k === 'host' ? (e.host || e.ip) : k === 'kind' ? e.port : k === 'allowed' ? e.allowed : k === 'dir' ? !!e.inbound : e[k]);
    const total = rows.length;
    const shown = rows.slice(0, limit);
    const segOf = (label, opts, cur, set) => h('div', { class: 'filter' }, h('span', { class: 'small muted' }, label),
      h('div', { class: 'seg', role: 'group', 'aria-label': label },
        opts.map(([k, l]) => h('button', { 'aria-pressed': cur === k ? 'true' : 'false', onclick: () => { set(k); limit = PAGE; render(); } }, l))));
    const seg = segOf(tx('החלטה'), [[0, tx('הכול')], [1, tx('נחסם')], [2, tx('מותר')]], filter, (k) => { filter = k; });
    const rangeSeg = segOf(tx('מתי'), RANGES.map(([k, l]) => [k, l]), range, (k) => { range = k; });
    const today = new Date(); today.setHours(0, 0, 0, 0);
    const when = (t) => t * 1000 >= today.getTime() ? clock(t) : stamp(t).slice(0, 5) + ' ' + clock(t);
    const search = h('input', { id: 'q', type: 'search', class: 'search', placeholder: tx('למשל svchost או 443'), value: q, oninput: (e) => { q = e.target.value; render(); } });
    const main = h('main', { class: 'main' },
      h('div', { class: 'row', style: 'justify-content:space-between' }, h('h1', {}, tx('יומן חיבורים')),
        h('div', { class: 'row', style: 'gap:12px' },
          h('label', { class: 'row small' }, h('input', { type: 'checkbox', checked: frozen, onchange: () => { frozen = !frozen; render(); } }), tx('עצור עדכון')),
          h('button', { class: 'btn icon-btn', title: tx('שומר קובץ שנפתח באקסל, עם כל השורות שמתאימות לסינון (') + total + ')', disabled: !total, onclick: () => exportRows(rows) },
            icon('download', 18), tx('ייצוא לאקסל')))),
      h('section', { class: 'card filters' }, rangeSeg, seg,
        h('div', { class: 'filter', style: 'flex:1 1 240px' }, h('label', { for: 'q', class: 'small muted' }, tx('חיפוש: תוכנה, שירות, שרת או כתובת')), search)),
      h('div', { id: 'err', class: 'error', hidden: true }),
      h('section', { class: 'card' }, h('div', { class: 'scroll' }, h('div', { class: 'table', style: 'min-width:max(900px, 100%)' },
        headRow([['last', tx('שעה')], ['allowed', tx('החלטה')], ['dir', tx('כיוון')], ['name', tx('תוכנה')], ['host', tx('שרת וכתובת')], ['kind', tx('סוג')], ['count', tx('פעמים')], ['why', tx('לפי מה')]], g, sort, (k) => { sort = toggleSort(sort, k); render(); }),
        shown.length ? shown.map((e) => h('div', { key: logKey(e), 'data-k': logKey(e), class: 'tr', style: 'grid-template-columns:' + g },
          h('span', { class: 'num muted' }, when(e.last)),
          h('span', {}, h('span', { class: 'chip ' + (e.allowed ? 'allow' : 'block') }, e.allowed ? tx('מותר') : tx('נחסם'))),
          h('span', {}, dirChip(!e.inbound)),
          h('span', { style: 'display:flex;flex-direction:column;min-width:0' }, h('span', { style: 'font-weight:600' }, progLink(e.name, e.path, e.service)), e.service ? h('span', { class: 'muted small' }, e.service) : null),
          hostCell(e.host, e.other_hosts, e.reverse_name, e.ip, e.port),
          portCell(e.port, e.proto),
          h('span', { class: 'num muted small' }, '×' + e.count),
          whyCell(e))) : h('div', { class: 'empty' }, tx('אין חיבורים בתקופה הזו.')),
        // Only more on request: a long list costs time on every update.
        total > shown.length ? h('div', { class: 'tr more', style: 'display:flex;gap:12px;justify-content:center;align-items:center' },
          h('span', { class: 'muted small' }, tx('מוצגים ') + shown.length + tx(' מתוך ') + total),
          h('button', { class: 'btn', onclick: () => { limit += PAGE; render(); } }, tx('הצג עוד ') + Math.min(PAGE, total - shown.length)),
          h('button', { class: 'btn link', onclick: () => { limit = total; render(); } }, tx('הצג הכול'))) : null))),
      h('div', { class: 'muted small' }, tx('היומן שומר את ') + (3000).toLocaleString(LOCALE) + tx(' החיבורים השונים האחרונים מאז שהשירות עלה (חיבור שחוזר על עצמו נספר באותה שורה).')));
    show(h('div', { class: 'shell' }, nav('log'), main));
  }
  window.redrawScreen = render;
  follow(poll, null, ['state', 'log']);
}

// ---------------------------------------------------------------- all rules
// Ours (from our list) and everyone else's (read from Windows Firewall), in one table.
function allRulesPage() {
  let state = null, win = null, src = null, dir = 'out', act = 'all', kindF = 'all', scopeF = 'all', stateF = 'all', q = '', sort = { key: 'source', dir: 1 }, busy = false;
  const SRC = {
    user: [tx('החלטה שלך'), tx('שלנו')], default: [tx('ברירת מחדל'), tx('שלנו')], eset: [tx('יובא מ-ESET'), tx('שלנו')],
    essential: [tx('ש-Windows צריך'), tx('שלנו')],
    windows: ['Windows', 'Windows'], store: [tx('אפליקציה מהחנות'), tx('תוכנות אחרות')], program: [tx('תוכנה אחרת'), tx('תוכנות אחרות')],
    leftover: [tx('שארית שלנו'), tx('שאריות שלנו')],
  };
  const FILTERS = [['all', tx('הכול')], [tx('שלנו'), tx('שלנו')], ['Windows', 'Windows'], [tx('תוכנות אחרות'), tx('תוכנות אחרות')], ['eset', tx('יובא מ-ESET')], [tx('שאריות שלנו'), tx('שאריות שלנו')]];
  async function poll() {
    try {
      const [s, w] = await Promise.all([api('/api/state'), win ? Promise.resolve(win) : api('/api/winrules')]);
      state = s; win = w;
      if (fresh('allrules', [s.programs, w.rules])) render();
    } catch (e) { showError(e); }
  }
  async function reloadWin() { win = null; await poll(); }
  const io = ioTools(() => render(), () => poll());
  async function change(body) {
    if (busy) return; busy = true;
    try { await api('/api/winrule', body); await reloadWin(); } catch (e) { showError(e); } finally { busy = false; }
  }
  const dateText = (unix) => new Date(unix * 1000).toLocaleString(LOCALE, { dateStyle: 'short', timeStyle: 'short' });
  const PROTO = { 6: 'TCP', 17: 'UDP', 1: 'ICMP', 58: 'ICMPv6', 256: '' };
  function whatOf(r) {
    const bits = [];
    if (PROTO[r.proto] !== undefined ? PROTO[r.proto] : r.proto) bits.push(PROTO[r.proto] !== undefined ? PROTO[r.proto] : tx('פרוטוקול ') + r.proto);
    if (r.remote_ports && r.remote_ports !== '*') bits.push(tx('פורט ') + r.remote_ports);
    if (r.local_ports && r.local_ports !== '*') bits.push(tx('פורט מקומי ') + r.local_ports);
    if (r.remote_addresses && r.remote_addresses !== '*') bits.push(tx('אל ') + (r.remote_addresses.length > 60 ? r.remote_addresses.slice(0, 60) + '…' : r.remote_addresses));
    return bits.length ? bits.join(' · ') : tx('כל חיבור');
  }
  const fileOf = (p) => (p || '').split('\\').pop();

  // What "only our rules" lets through without asking (see win/layer.rs, `essentials`).
  const ESSENTIALS = [
    [tx('חיבורים בתוך המחשב עצמו'), tx('כל תוכנה'), tx('לכתובת של המחשב עצמו (localhost)'), 'both'],
    [tx('הודעות הבקרה של הרשת (ICMP, ICMPv6)'), tx('כל תוכנה'), tx('"החבילה גדולה מדי", "לא זמין", איתור הנתב והשכנים ב-IPv6'), 'both'],
    [tx('הצטרפות לקבוצות ברשת (IGMP)'), tx('כל תוכנה'), 'IGMP', 'both'],
    [tx('קבלת כתובת מהנתב (DHCP, DHCPv6)'), tx('כל תוכנה'), 'UDP 67/68, 546/547', 'both'],
    [tx('בירור שמות (DNS)'), tx('svchost.exe (שירותי Windows)'), tx('פורט 53'), 'out'],
    [tx('סנכרון השעון (NTP)'), tx('svchost.exe (שירותי Windows)'), 'UDP 123', 'out'],
  ];

  // When "everything else" was set: kept since 2026-11-29; before that, when Windows' log saw our
  // rule for it added (named "NetVeto <program> · all · …").
  function fallbackDate(p) {
    if (p.fallbackAt) return { at: p.fallbackAt, atTip: tx('נקבע') };
    const pre = 'NetVeto ' + p.name + ' · all · ';
    const hit = Object.entries((win && win.oursAdded) || {}).find(([n]) => n.startsWith(pre));
    return hit ? { at: hit[1], atTip: tx('נקבע (לפי היומן של חומת האש של Windows)') } : { at: null, atTip: tx('נקבע לפני שהתחלנו לשמור תאריכים') };
  }
  function rows() {
    const out = [];
    if (only) for (const [name, sub, what, d] of ESSENTIALS) {
      out.push({ source: 'essential', group: tx('שלנו'), name, sub, what, allow: true, enabled: true, outbound: d === 'both' ? 'both' : true, ours: true, fixed: true,
        key: 'e' + name, temp: false, stateK: 'on', at: null, atTip: tx('חל כל עוד "רק החוקים שלנו" פעיל') });
    }
    for (const p of state.programs) if (p.fallback !== 'ask') {
      out.push({ source: p.fallbackSource === 'eset' ? 'eset' : 'user', group: SRC[p.fallbackSource === 'eset' ? 'eset' : 'user'][1], name: p.name, sub: p.service || p.path, path: p.path, service: p.service,
        what: tx('כל השאר (כל חיבור אחר)'), broad: true, allow: p.fallback === 'allow', enabled: true, outbound: true, ours: true, key: 'f' + p.key, pkey: p.key,
        temp: false, stateK: 'on', ...fallbackDate(p) });
    }
    for (const p of state.programs) for (const r of p.rules) {
      const d = describeRule(r);
      out.push({ source: r.source, group: SRC[r.source][1], name: p.name, sub: p.service || p.path, path: p.path, service: p.service, what: d.label + ': ' + d.what,
        allow: r.allow, enabled: true, outbound: !r.inbound, ours: true, key: 'o' + p.key + r.id, pkey: p.key,
        // For every connection of the program in that direction (no server, address, port or kind).
        broad: !r.target.host && !r.target.address && !r.target.ports && !r.target.proto && !r.target.web,
        temp: !!r.expiry && r.expiry.kind !== 'never', expiry: r.expiry, stateK: 'on',
        at: r.created || null, atTip: r.created ? tx('נוצר') : tx('החוק נוצר לפני שהתחלנו לשמור תאריכים') });
    }
    for (const w of win.rules) {
      const r = w.rule;
      const program = r.service ? r.service : r.app ? fileOf(r.app) : r.package ? tx('אפליקציה מהחנות') : tx('כל התוכנות');
      let at = null, atTip = tx('היה בחומת האש של Windows עוד לפני שהתחלנו לעקוב');
      if (w.addedAt) { at = w.addedAt; atTip = tx('נוסף') + (w.addedBy ? tx(' על ידי ') + fileOf(w.addedBy) : '') + tx(' (לפי היומן של חומת האש של Windows)'); }
      else if (w.firstSeen) { at = w.firstSeen; atTip = tx('נראה כאן לראשונה'); }
      const notApplied = only && r.allow;
      out.push({ source: w.source, group: SRC[w.source][1], name: r.name, sub: (r.group && r.group !== r.name ? r.group + ' · ' : '') + program, path: r.app, service: r.service || null, label: program,
        title: [r.description, r.app, r.service].filter(Boolean).join('\n'), what: whatOf(r), broad: (r.app || r.service || r.package) && whatOf(r) === tx('כל חיבור'), allow: r.allow, enabled: r.enabled,
        outbound: r.outbound, at, atTip, temp: false, stateK: notApplied ? 'na' : r.enabled ? 'on' : 'off', ours: false, w });
    }
    return out;
  }

  let only = false;
  function render() {
    // With "only our rules" on, other programs' allows do not count: open on ours.
    only = !!state.onlyOursActive;
    if (src === null) src = only ? tx('שלנו') : 'all';
    const g = '86px minmax(0,2fr) minmax(0,1.2fr) ' + COL_DIR + ' ' + COL_ACT + ' 88px 80px 112px 28px';
    let all = rows();
    const counts = {};
    for (const r of all.filter((r) => dir === 'all' || r.outbound === 'both' || (dir === 'out') === r.outbound)) {
      counts.all = (counts.all || 0) + 1; counts[r.group] = (counts[r.group] || 0) + 1; counts[r.source] = (counts[r.source] || 0) + 1;
    }
    let list = all.filter((r) => (dir === 'all' || r.outbound === 'both' || (dir === 'out') === r.outbound)
      && (src === 'all' || r.group === src || r.source === src)
      && (act === 'all' || (act === 'allow') === r.allow)
      && (kindF === 'all' || (kindF === 'temp') === r.temp)
      && (scopeF === 'all' || (scopeF === 'broad') === !!r.broad)
      && (stateF === 'all' || stateF === r.stateK)
      && (!q || (r.name + ' ' + r.sub + ' ' + r.what + ' ' + (r.title || '')).toLowerCase().includes(q.toLowerCase())));
    list = sortRows(list, sort, (r, k) => k === 'source' ? SRC[r.source][0] : k === 'when' ? (r.at || 0) : k === 'allow' ? r.allow : k === 'enabled' ? r.stateK
      : k === 'dir' ? String(r.outbound) : k === 'kind' ? (r.temp ? leftSort(r.expiry, state.now) : 3e9) : r[k]);
    const shown = list.slice(0, 600);
    const seg = (label, opts, cur, set) => h('div', { class: 'filter' }, h('span', { class: 'small muted' }, label),
      h('div', { class: 'seg', role: 'group', 'aria-label': label },
        opts.map(([k, l]) => h('button', { 'aria-pressed': cur === k ? 'true' : 'false', onclick: () => { set(k); render(); } }, l))));
    // Core Networking: what Windows needs to get an address and talk to the router (kept on).
    const essential = (r) => r.group_raw.includes(',-25000') || r.group === 'Core Networking';
    const open = (w, out) => w.source !== 'leftover' && w.rule.outbound === out && w.rule.allow && w.rule.enabled && !essential(w.rule);
    const gap = win.rules.filter((w) => open(w, true)).length;
    const gapIn = win.rules.filter((w) => open(w, false)).length;
    const search = h('input', { id: 'q', type: 'search', class: 'search', placeholder: tx('למשל chrome או Core Networking'), value: q, oninput: (e) => { q = e.target.value; render(); } });
    const main = h('main', { class: 'main' },
      h('div', { class: 'row', style: 'justify-content:space-between' },
        h('div', {}, h('h1', {}, tx('כל החוקים')),
          h('div', { class: 'muted' }, only
            ? tx('רק החוקים שלנו קובעים: חוקי ההיתר של Windows ושל תוכנות אחרות מוצגים לעיון בלבד, וחוקי החסימה שלהם עדיין חלים. את שלנו עורכים במסך "תוכנות וחוקים".')
            : tx('החוקים שלנו, וגם החוקים שכבר היו בחומת האש של Windows. את שלנו עורכים במסך "תוכנות וחוקים".'))),
        h('div', { class: 'row', style: 'gap:8px' }, io.button(), h('button', { class: 'btn', onclick: reloadWin }, tx('קרא שוב מ-Windows')))),
      io.panel(),
      h('div', { id: 'err', class: 'error', hidden: true }),
      // With "only our rules" on, other programs' allow rules do not count: nothing to warn about.
      state.onlyOursActive && (gap || gapIn)
        ? h('div', { class: 'banner', style: 'background:var(--ok-soft);color:var(--ok-ink)' },
            h('span', {}, tx('✓ רק החוקים שלנו קובעים: ') + (gap + gapIn) + tx(' חוקי היתר של תוכנות אחרות (') + gap + tx(' ליציאה, ') + gapIn + tx(' לכניסה) לא חלים כרגע. ') +
              tx('הם נשארים כמו שהם, ולא משפיעים.')))
        : null,
      h('section', { class: 'card filters' },
        seg(tx('מקור'), FILTERS.filter(([k]) => k === 'all' || counts[k] || src === k).map(([k, l]) => [k, l + ' (' + (counts[k] || 0) + ')']), src, (k) => { src = k; }),
        seg(tx('כיוון'), [['out', tx('יוצאים')], ['in', tx('נכנסים')], ['all', tx('הכול')]], dir, (k) => { dir = k; }),
        seg(tx('פעולה'), [['all', tx('הכול')], ['allow', tx('מתירים')], ['block', tx('חוסמים')]], act, (k) => { act = k; }),
        seg(tx('סוג'), [['all', tx('הכול')], ['perm', tx('קבועים')], ['temp', tx('זמניים')]], kindF, (k) => { kindF = k; }),
        seg(tx('היקף'), [['all', tx('הכול')], ['broad', tx('כל התוכנה')], ['some', tx('חיבורים מסוימים')]], scopeF, (k) => { scopeF = k; }),
        seg(tx('מצב'), [['all', tx('הכול')], ['on', tx('פעילים')], ['off', tx('כבויים')]].concat(only ? [['na', tx('לא חלים')]] : []), stateF, (k) => { stateF = k; }),
        h('div', { class: 'filter', style: 'flex:1 1 220px' }, h('label', { for: 'q', class: 'small muted' }, tx('חיפוש')), search)),
      h('section', { class: 'card' }, h('div', { class: 'scroll' }, h('div', { class: 'table', style: 'min-width:max(880px, 100%)' },
        headRow([['source', tx('מקור')], ['name', tx('חוק או תוכנה')], ['what', tx('על מה')], ['dir', tx('כיוון')], ['allow', tx('פעולה')], ['kind', tx('סוג')], ['enabled', tx('מצב')], ['when', tx('מתי')], [null, '']], g, sort, (k) => { sort = toggleSort(sort, k); render(); },
          { when: tx('Windows לא שומר מתי נוצר כל חוק. התאריך מגיע מהיומן של חומת האש של Windows') +
            (win.logFrom ? tx(' (שמחזיק רק מ-') + dateText(win.logFrom) + ')' : tx(' (שכרגע ריק)')) +
            tx(', או מהפעם הראשונה שהמסך הזה ראה את החוק (מאז ') + dateText(win.watchingSince) + ').' }),
        shown.length ? shown.map((r) => h('div', { key: r.ours ? r.key : r.w.rule.key, 'data-k': r.ours ? r.key : r.w.rule.key, class: 'tr', style: 'grid-template-columns:' + g + (r.enabled && !(only && !r.ours && r.allow) ? '' : ';opacity:.6') },
          h('span', { class: 'small' }, SRC[r.source][0]),
          h('span', { style: 'display:flex;flex-direction:column;min-width:0', title: r.title || null },
            r.fixed || !r.path ? h('span', { style: 'font-weight:600;overflow-wrap:anywhere' }, r.name)
              : r.ours ? h('span', { style: 'font-weight:600' }, progLink(r.name, r.path, r.service))
              : h('span', { style: 'font-weight:600;overflow-wrap:anywhere;display:flex;gap:6px;align-items:center' }, progIcon(r.path), r.name),
            // The second line (a path, mostly) on one line; all of it on hover.
            r.sub ? h('span', { class: 'muted small one-line', dir: /^[a-z%\\]/i.test(r.sub) ? 'ltr' : null, 'data-tip': r.sub, 'data-tip-if-cut': 'self' },
              !r.ours && r.path && !r.path.includes('%') && r.path !== 'System' ? progLink(r.sub, r.path, r.service, true) : r.sub) : null),
          h('span', { class: 'small', style: 'overflow-wrap:anywhere' }, r.what),
          h('span', {}, dirChip(r.outbound)),
          h('span', {}, h('span', { class: 'chip ' + (r.allow ? 'allow' : 'block') }, r.allow ? tx('מתיר') : tx('חוסם'))),
          r.temp
            ? h('span', { class: 'small', style: 'display:flex;flex-direction:column' }, h('span', {}, tx('זמני')), h('span', { class: 'muted num' }, tx('נשאר ') + left(r.expiry, state.now)))
            : h('span', { class: 'small' }, tx('קבוע')),
          r.ours || r.source === 'leftover'
            ? h('span', { class: 'small' }, r.enabled ? tx('פעיל') : tx('כבוי'))
            : only && r.allow
              ? h('span', { class: 'small muted', title: tx('במצב "רק החוקים שלנו" חוקי היתר של אחרים לא מתירים כלום. אם תכבה את המצב, הוא יחול שוב') + (r.enabled ? '.' : tx(' (כרגע הוא גם כבוי).')) }, tx('לא חל'))
            : only && r.enabled
              ? h('span', { style: 'display:flex;flex-direction:column;gap:2px' }, h('span', { class: 'small' }, tx('חל')),
                  toggle(r.enabled, tx('כבה את ') + r.name, () => change({ key: r.w.rule.key, enabled: false })))
            : h('span', { style: 'display:flex;flex-direction:column;gap:2px' },
                toggle(r.enabled, (r.enabled ? tx('כבה את ') : tx('הפעל את ')) + r.name, () => change({ key: r.w.rule.key, enabled: !r.enabled })),
                r.w.disabledByUs && !r.enabled ? h('span', { class: 'muted small' }, tx('כובה מכאן')) : null),
          r.at ? h('span', { class: 'small num', title: r.atTip }, stamp(r.at)) : h('span', { class: 'muted', title: r.atTip }, '—'),
          r.fixed ? h('span')
            : r.ours ? h('button', { class: 'btn link icon-only small-icon', title: tx('עריכה'), 'aria-label': tx('עריכה ב"תוכנות וחוקים"'),
                onclick: () => { pendingPick = r.pkey; openScreen('rules', 'rules.html'); } }, icon('pencil', 17))
            : r.source === 'leftover' ? h('button', { class: 'btn link icon-only', 'aria-label': tx('מחק את השארית'), title: tx('מחק: חוק של התוכנה שלנו שכבר לא ברשימה שלה (למשל מהתקנה קודמת)'), onclick: () => change({ key: r.w.rule.key, remove: true }) }, icon('x', 18))
            : h('span'))) :
          h('div', { class: 'empty' }, tx('אין חוקים להצגה.')),
        list.length > shown.length ? h('div', { class: 'tr', style: 'display:block' }, tx('מוצגים ') + shown.length + tx(' מתוך ') + list.length + tx('. אפשר לצמצם בחיפוש.')) : null))));
    show(h('div', { class: 'shell' }, nav('allrules'), main));
  }
  // Our state follows changes; Windows' list is read on open and with the button.
  window.redrawScreen = render;
  follow(poll);
}

// ---------------------------------------------------------------- settings
// Keys for the services the user can ask: they are kept where only administrators can read
// them, and never come back to the screen (it only learns whether one is set).
function settingsPage() {
  let state = null, note = {};
  const drafts = { virustotal: '', anthropic: '' };
  async function poll() { try { const s = await api('/api/state'); state = s; if (fresh('settings', [s.keys, s.prefs])) render(); } catch (e) { showError(e); } }
  async function save(name, value) {
    try { await api('/api/settings/key', { name, value }); drafts[name] = ''; note[name] = value ? tx('נשמר.') : tx('נמחק.'); await poll(); render(); }
    catch (e) { showError(e); }
  }
  const card = (name, title, text, link, linkText) => {
    const set = state && state.keys && state.keys[name];
    return h('section', { class: 'card', style: 'padding:16px 18px;display:flex;flex-direction:column;gap:10px' },
      h('div', { class: 'row', style: 'justify-content:space-between' }, h('h2', { style: 'font-size:17px' }, title),
        h('span', { class: 'chip ' + (set ? 'allow' : 'ask') }, set ? tx('מפתח שמור') : tx('אין מפתח'))),
      h('div', { class: 'muted' }, text, ' ', h('button', { class: 'btn link', style: 'padding:0;min-height:0', onclick: () => HOST && HOST.postMessage(JSON.stringify({ type: 'open-url', url: link })) }, linkText)),
      h('div', { class: 'row', style: 'gap:8px;flex-wrap:wrap' },
        h('input', { type: 'password', class: 'search', style: 'flex:1 1 280px', placeholder: set ? tx('מפתח חדש (מחליף את השמור)') : tx('הדבק כאן את המפתח'), value: drafts[name],
          autocomplete: 'off', spellcheck: false, oninput: (e) => { drafts[name] = e.target.value; } }),
        h('button', { class: 'btn primary', onclick: () => drafts[name].trim() && save(name, drafts[name]) }, tx('שמור')),
        set ? h('button', { class: 'btn', onclick: () => save(name, '') }, tx('מחק')) : null),
      note[name] ? h('div', { class: 'muted small' }, note[name]) : null);
  };
  function render() {
    show(h('div', { class: 'shell' }, nav('settings'),
      h('main', { class: 'main' },
        h('h1', {}, tx('הגדרות')),
        h('div', { id: 'err', class: 'error', hidden: true }),
        // Each language named in itself, so it can be found whatever the screen is in now.
        h('section', { class: 'card', style: 'padding:16px 18px' },
          h('div', { class: 'row', style: 'gap:10px;flex-wrap:wrap;justify-content:space-between' },
            h('label', { for: 'lang', style: 'font-weight:700;font-size:17px' }, tx('שפה')),
            h('select', { id: 'lang', class: 'dur', onchange: async (e) => { try { await api('/api/settings/pref', { name: 'lang', value: e.target.value }); } catch (err) { showError(err); } } },
              [['en', 'English'], ['he', 'עברית']].map(([v, l]) => h('option', { value: v, selected: v === LANG }, l))))),
        h('section', { class: 'card', style: 'padding:16px 18px;display:flex;flex-direction:column;gap:10px' },
          h('h2', { style: 'font-size:17px' }, tx('החלטות')),
          h('div', { class: 'row', style: 'gap:10px;flex-wrap:wrap;justify-content:space-between' },
            h('label', { for: 'defdur' }, tx('זמן ברירת-המחדל של כפתורי הפעולה בחלונית הקופצת')),
            h('select', { id: 'defdur', class: 'dur', onchange: async (e) => { try { await api('/api/settings/pref', { name: 'defaultDuration', value: e.target.value }); await poll(); } catch (err) { showError(err); } } },
              [['once', tx('לדקה')], ['5m', tx('ל-5 דקות')], ['15m', tx('לרבע שעה')], ['30m', tx('לחצי שעה')], ['1h', tx('לשעה')], ['12h', tx('ל-12 שעות')], ['restart', tx('עד הפעלה מחדש')], ['always', tx('תמיד')]]
                .map(([v, l]) => h('option', { value: v, selected: v === ((state && state.prefs && state.prefs.defaultDuration) || 'always') }, l)))),
          h('div', { class: 'row', style: 'gap:10px;justify-content:space-between;flex-wrap:wrap' },
            h('span', {}, tx('לא להפריע במצב מסך מלא (סרט, משחק, מצגת)'),
              h('div', { class: 'muted small' }, tx('השאלה מחכה עד שהמסך המלא נגמר. בינתיים המספר על האייקון שליד השעון מראה כמה מחכות.'))),
            toggle(!(state && state.prefs && state.prefs.quietFullscreen === false), tx('לא להפריע במצב מסך מלא'),
              async () => { try { await api('/api/settings/pref', { name: 'quietFullscreen', value: state && state.prefs && state.prefs.quietFullscreen === false }); await poll(); } catch (e) { showError(e); } }))),
        h('div', { class: 'muted' }, tx('המפתחות נשמרים במחשב בקובץ שרק מנהלים יכולים לקרוא, ולא מוצגים שוב.')),
        card('virustotal', 'VirusTotal', tx('לבדיקת קובץ מול עשרות תוכנות אנטי-וירוס, ישירות בחלון. נשלחת רק טביעת האצבע של הקובץ. מפתח חינמי: 4 בדיקות בדקה, 500 ביום.'),
          'https://www.virustotal.com/gui/my-apikey', tx('איפה מקבלים מפתח')),
        card('anthropic', 'Claude', tx('לכפתור "הסבר לי": מה התוכנה ולמה היא יוצאת לרשת. נשלחים שם התוכנה, היצרן, התיאור והיעדים שלה, בלי שם המשתמש שלך. כל הסבר עולה כמה אגורות ונשמר, כך שלא משלמים פעמיים.'),
          'https://platform.claude.com/settings/keys', tx('איפה מקבלים מפתח')),
        // Done once, so here rather than in the menu by the clock. The tray asks to confirm.
        h('section', { class: 'card', style: 'padding:16px 18px;display:flex;gap:12px;align-items:center;justify-content:space-between;flex-wrap:wrap' },
          h('div', { style: 'display:flex;flex-direction:column;gap:2px;min-width:0;flex:1 1 300px' },
            h('h2', { style: 'font-size:17px' }, tx('הסרה מהמחשב')),
            h('span', { class: 'muted small' }, tx('השירות והאייקון יוסרו, וחומת האש של Windows תחזור למצב שהיה לפני ההתקנה. החוקים שלך נשמרים, למקרה שתתקין שוב.'))),
          h('button', { class: 'btn', onclick: () => HOST && HOST.postMessage(JSON.stringify({ type: 'uninstall' })) }, tx('הסר את NetVeto…'))),
        // Which version is installed (for bug reports).
        state && state.version ? h('div', { class: 'muted small', dir: 'ltr', style: 'text-align:' + PAGE_START }, 'NetVeto ' + state.version) : null)));
  }
  window.redrawScreen = render;
  follow(poll);
}

window.addEventListener('DOMContentLoaded', () => {
  const page = document.body.dataset.page;
  const asked = new URLSearchParams(location.search).get('program');
  if (asked) setTimeout(() => { try { openProgram(JSON.parse(asked)); } catch (e) { /* ignore */ } }, 0);
  ({ prompt: () => promptPage('popup'), decide: () => promptPage('main'), now: () => nowPage('now'), temps: () => nowPage('temps'), rules: rulesPage, allrules: allRulesPage, log: logPage, settings: settingsPage })[page]();
});

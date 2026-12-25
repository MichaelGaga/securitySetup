/* Security Audit screens. Python sends the data (the "model"); this draws it. */
'use strict';

let api = null;            // the Python side, through Qt's web channel
let M = null;              // the current model
let page = 'overview';
const sel = {device: null, account: null, finding: null, report: 'full'};
const tab = {devices: 'all', network: 'router', accounts: 'all', findings: 'all', netview: ''};
let scan = null;           // {text, pct} while a scan runs
let justDone = '';

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
const plural = (n, one, many) => `${n} ${n === 1 ? one : (many || one + 's')}`;
const SEV_LABEL = {critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', good: 'Good', info: 'Seen', fixed: 'Fixed'};
const chip = (s) => `<span class="sev sev-${esc(s)}">${SEV_LABEL[s] || esc(s)}</span>`;
const tone = (t) => t ? `t-${t}` : '';

/* ------------------------------------------------------------ art ---- */
const ICONS = {
  overview: '<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/>',
  devices: '<rect x="2" y="4" width="20" height="13" rx="2"/><path d="M8 21h8M12 17v4"/>',
  network: '<path d="M2 9a15 15 0 0 1 20 0M5 12.5a10 10 0 0 1 14 0M8.5 16a5 5 0 0 1 7 0"/><circle cx="12" cy="19.5" r="1"/>',
  accounts: '<circle cx="12" cy="8" r="4"/><path d="M4 21a8 8 0 0 1 16 0"/>',
  findings: '<path d="M12 3 2 20h20L12 3z"/><path d="M12 10v4M12 17.5v.5"/>',
  reports: '<path d="M6 2h9l5 5v15H6z"/><path d="M14 2v6h6M9 13h6M9 17h6"/>',
  router: '<rect x="2" y="13" width="20" height="7" rx="2"/><path d="M6 16.5h.01M10 16.5h.01M8 13V9M16 13V9M5 7a8 8 0 0 1 6-3M19 7a8 8 0 0 0-6-3"/>',
  phone: '<rect x="6" y="2" width="12" height="20" rx="2.5"/><path d="M11 18h2"/>',
  laptop: '<rect x="4" y="4" width="16" height="11" rx="1.5"/><path d="M2 19h20"/>',
  printer: '<path d="M6 9V3h12v6"/><rect x="3" y="9" width="18" height="8" rx="2"/><path d="M7 14h10v7H7z"/>',
  camera: '<rect x="2" y="7" width="14" height="10" rx="2"/><path d="m16 11 6-3v8l-6-3"/><circle cx="9" cy="12" r="2"/>',
  tv: '<rect x="2" y="4" width="20" height="13" rx="2"/><path d="M7 21h10"/>',
  speaker: '<rect x="6" y="2" width="12" height="20" rx="3"/><circle cx="12" cy="14" r="3.5"/><path d="M12 6.5h.01"/>',
  storage: '<rect x="3" y="3" width="18" height="7" rx="1.5"/><rect x="3" y="14" width="18" height="7" rx="1.5"/><path d="M7 6.5h.01M7 17.5h.01"/>',
  game: '<path d="M6 8h12a4 4 0 0 1 3.9 4.9l-1 4.2a2.5 2.5 0 0 1-4.3 1.1L14 16h-4l-2.6 2.2a2.5 2.5 0 0 1-4.3-1.1l-1-4.2A4 4 0 0 1 6 8z"/><path d="M7 11v3M5.5 12.5h3M16 12h.01M18 13.5h.01"/>',
  switch: '<rect x="2" y="8" width="20" height="8" rx="2"/><path d="M6 12h.01M9 12h.01M12 12h.01M15 12h.01M18 12h.01"/>',
  chip: '<rect x="6" y="6" width="12" height="12" rx="1.5"/><path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4"/>',
  smart: '<path d="M9 18h6M10 21h4M12 3a6 6 0 0 0-4 10.5c.8.8 1 1.5 1 2.5h6c0-1 .2-1.7 1-2.5A6 6 0 0 0 12 3z"/>',
  unknown: '<circle cx="12" cy="12" r="9.5"/><path d="M9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.6.3-1 .8-1 1.5v.7M12 17h.01"/>',
  globe: '<circle cx="12" cy="12" r="9.5"/><path d="M2.5 12h19M12 2.5c2.8 3 2.8 16 0 19M12 2.5c-2.8 3-2.8 16 0 19"/>',
  threats: '<path d="M12 2 3 6v6c0 5 6 9 9 10 3-1 9-5 9-10V6zM12 7v6m0 3v1"/>',
  pentest: '<circle cx="12" cy="12" r="8.5"/><path d="M12 1v4M12 19v4M1 12h4M19 12h4"/><circle cx="12" cy="12" r="2"/>',
};
const KIND_ICON = {'Router': 'router', 'Phone or tablet': 'phone', 'Phone, tablet or laptop': 'phone', 'Windows PC': 'devices',
  'Windows laptop': 'laptop', 'Mac': 'laptop', 'This PC': 'devices', 'Printer': 'printer', 'Camera': 'camera',
  'TV or media player': 'tv', 'Speaker': 'speaker', 'Network storage': 'storage', 'Games console': 'game',
  'Network equipment': 'switch', 'Small computer (Raspberry Pi)': 'chip', 'Smart device': 'smart', 'Unknown device': 'unknown'};
const kindIcon = d => d.router ? (/hotspot/i.test(d.kind || '') ? (/windows/i.test(d.kind) ? 'laptop' : 'phone') : 'router') : KIND_ICON[d.kind] || (d.deep ? 'devices' : 'unknown');
const icon = (k, size = 20, stroke = 'currentColor', w = 1.8) =>
  `<svg width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="${stroke}" stroke-width="${w}" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICONS[k]}</svg>`;
const PAGES = [['overview', 'Overview'], ['devices', 'Devices'], ['network', 'Network'], ['accounts', 'Accounts'], ['findings', 'Findings'], ['threats', 'Threat Detection'], ['pentest', 'Pentest'], ['reports', 'Reports']];
const navPages = () => PAGES.filter(([k]) => k !== 'pentest' || M.pentest_enabled);

function logo() {
  const rows = ['1100000000000011', '1111000110001111', '0111111111111110', '0011111111111100', '0001110110111000',
    '0000111001110000', '0000011111100000', '0000001111000000', '0000000110000000'];
  let r = '';
  rows.forEach((row, y) => [...row].forEach((c, x) => { if (c === '1') r += `<rect x="${x * 3}" y="${y * 3}" width="3" height="3"/>`; }));
  return `<svg width="48" height="27" viewBox="0 0 48 27" fill="#1550e8" aria-hidden="true">${r}</svg>`;
}

function wave() {
  let paths = '';
  const W = 240;
  for (let i = 0; i < 26; i++) {
    const pts = [];
    for (let x = 0; x <= W; x += 8) {
      const t = x / W;
      const y = 92 + (36 + i * 0.9) * Math.sin(t * 2 * Math.PI * 1.05 + 2.4 + i * 0.05) - i * 2.2 + 18 * t;
      pts.push(`${x} ${y.toFixed(1)}`);
    }
    paths += `<path d="M${pts.join(' L')}"/>`;
  }
  return `<svg width="100%" height="170" viewBox="0 0 240 170" preserveAspectRatio="none" fill="none" stroke="#1550e8" stroke-opacity="0.45" stroke-width="0.7">${paths}</svg>`;
}

function dial(score) {
  const n = 72, filled = Math.round(score / 100 * n);
  let lines = '';
  for (let i = 0; i < n; i++) {
    const a = (i / n) * 2 * Math.PI - Math.PI / 2;
    const on = i < filled;
    const r2 = 92, r1 = on ? 70 : 78;
    const c = Math.cos(a), s = Math.sin(a);
    lines += `<line x1="${(100 + r1 * c).toFixed(1)}" y1="${(100 + r1 * s).toFixed(1)}" x2="${(100 + r2 * c).toFixed(1)}" y2="${(100 + r2 * s).toFixed(1)}" stroke="${on ? '#1550e8' : '#bccdf3'}" stroke-width="${on ? 3 : 2}" style="animation:tick .35s ease both;animation-delay:${(i * 12)}ms"/>`;
  }
  return `<svg width="200" height="200" viewBox="0 0 200 200" role="img" aria-label="Security score ${score} out of 100">${lines}
    <text x="100" y="112" text-anchor="middle" font-size="56" font-weight="700" fill="#1550e8" font-family="Inter, sans-serif">${score}</text>
    <text x="100" y="138" text-anchor="middle" font-size="12" fill="#1550e8" font-family="IBM Plex Mono, monospace">/ 100</text></svg>`;
}

function bar(value, delay = 0) {
  const n = 40, f = Math.round(value / 100 * n);
  let s = '';
  for (let i = 0; i < n; i++) s += `<i class="${i < f ? 'f' : ''}" style="animation-delay:${delay + i * 8}ms"></i>`;
  return `<div class="bar ${value < 60 ? 'on-orange' : 'on-blue'}">${s}</div>`;
}

/* ------------------------------------------------------- framework --- */
function crumb(n) {
  const who = M && M.client.name ? M.client.name : 'No client yet';
  const when = M && M.has_scan ? M.scanned_date : 'Not scanned yet';
  return `<div class="crumb mono"><div><span>${esc(who)}</span><span>Section 0${n}</span></div><div><span>${esc(when)}</span><span>${M && M.pcs.length > 1 ? plural(M.pcs.length, 'PC') + ' scanned' : 'Full audit'}</span></div></div>`;
}

function head(title, sub, buttons) {
  return `<div class="head"><div><h1 class="serif">${title}</h1><p>${sub}</p></div><div class="actions">${buttons || ''}</div></div>`;
}

function go(p, opts = {}) {
  page = p;
  Object.assign(sel, opts);
  render();
  $('main').scrollTop = 0;
  guideTick();
}

function render() {
  if (!M) return;
  $('version').textContent = `Version ${M.version}`;
  if (page === 'pentest' && !M.pentest_enabled) page = 'overview';
  $('navs').innerHTML = navPages().map(([k, label]) => {
    const n = k === 'findings' && M.has_scan ? `<span class="count mono">${M.score.open}</span>` : '';
    return `<button class="nav ${page === k ? 'on' : ''}" data-go="${k}" id="nav-${k}">${icon(k)}${label}${n}</button>`;
  }).join('');
  $('who').textContent = M.client.name || 'Nobody yet';
  $('whosub').textContent = M.client.name ? (M.has_scan ? `${plural(M.devices.length, 'device')} found` : 'Not scanned yet') : 'Press here to start';
  for (const [k] of PAGES) $(`p-${k}`).classList.toggle('on', k === page);
  const fn = {overview: overview, devices: devices, network: network, accounts: accounts, findings: findings, threats: threats, pentest: pentest, reports: reports}[page];
  $(`p-${page}`).innerHTML = fn();
}

const scanBox = () => scan ? `<div class="scanning" role="status"><div class="top"><b>${esc(scan.text)}</b><span class="mono t-link">${Math.round(scan.pct * 100)}%</span></div><div class="track"><div style="width:${Math.max(3, scan.pct * 100)}%"></div></div></div>` : (justDone ? `<div class="done-note" role="status">${esc(justDone)}</div>` : '');
const scanBtn = (label = 'Run scan') => `<button class="btn pri" data-act="scan" id="scanBtn" ${scan ? 'disabled' : ''}>${scan ? 'Scanning...' : label}</button>`;

function welcome() {
  const named = !!M.client.name;
  return `<div class="welcome"><div class="mono label">Getting started</div>
    <h2 class="serif">${named ? `Ready to check ${esc(M.client.name)}` : 'Who are you auditing?'}</h2>
    <p>${named ? 'Press Run scan. The app reads this PC\'s security settings, finds the devices on this network and checks what the internet can see. It only looks: nothing is changed, and it never tries passwords.'
      : 'Start by naming who the audit is for. Their domain and email addresses are optional and add email and data-breach checks.'}</p>
    <p>Only scan networks you own or have permission to check.</p>
    <div class="actions">${named ? scanBtn() : '<button class="btn pri" data-act="client">Name who you\'re auditing</button>'}</div></div>`;
}

/* --------------------------------------------------------- overview --- */
function overview() {
  if (!M.has_scan) return crumb(1) + head('Overview', 'Nothing scanned yet', '') + scanBox() + welcome();
  const s = M.score, net = M.network || {};
  const gain = M.prev_score == null ? '' : `${s.score - M.prev_score >= 0 ? '+' : ''}${s.score - M.prev_score} points`;
  const crit = M.findings.filter(f => !f.fixed && f.sev === 'critical').length;
  const line = M.prev_score == null ? 'First scan for this client. Run it again after fixing things to see the score move.'
    : `${s.score >= M.prev_score ? 'Up' : 'Down'} ${Math.abs(s.score - M.prev_score)} points since the last scan.`;
  const next = crit ? ` Fix ${crit === 1 ? 'the critical item' : crit === 2 ? 'both critical items' : `the ${crit} critical items`} to pass 75.` : s.score < 80 ? ' Fix the high items to reach Good.' : '';
  const att = M.devices.filter(d => ['critical', 'high', 'medium'].includes(d.status)).length;
  const inet = net.open_from_internet || [];
  const critInet = inet.filter(o => o.sev === 'critical');
  const acctNote = M.breached ? `${M.breached} in a data breach` : `${plural(M.admins, 'admin account')}`;
  const c = s.counts;
  const stat = (go, label, ic, num, note, toneClass, d) => `<div class="card stat rise pick" data-go="${go}" style="animation-delay:${d}ms"><div class="top"><span class="mono label">${label}</span>${icon(ic, 22, '#0f1d4a', 1.6)}</div><span class="big">${num}</span><span class="note ${toneClass || ''}">${note}</span></div>`;
  const top = M.findings.filter(f => !f.fixed).slice(0, 5);
  return crumb(1) + head('Overview', `${esc(M.client.name)} · Last full scan ${esc(M.scanned_at)}`,
    `<button class="btn" data-go="reports">Export report</button>${scanBtn()}`) + scanBox() + `
  <div class="row">
    <section class="card blue scorecard rise" id="scoreCard"><div class="top mono label"><span>Security score</span><span>${gain}</span></div>
      <div class="dial-wrap">${dial(s.score)}<div style="flex:1 1 200px;display:flex;flex-direction:column;gap:10px"><div class="grade serif">${s.grade}</div>
      <div class="muted" style="font-size:15px;line-height:1.6">${line}${next}</div></div></div></section>
    <div class="stats">
      ${stat('devices', 'Devices', 'devices', M.devices.length, att ? `${att} need attention` : 'None need attention', '', 60)}
      ${stat('network', 'Open ports from internet', 'network', inet.length, net.internet_checked || inet.length ? (critInet.length ? `${critInet.length} critical · ${esc(critInet[0].what)}` : inet.length ? 'None critical' : 'None found') : 'Couldn\'t check', critInet.length ? 't-bad' : '', 120)}
      ${stat('accounts', 'Accounts', 'accounts', M.accounts.length, acctNote, M.breached ? 't-bad' : '', 180)}
      ${stat('findings', 'Open findings', 'findings', s.open, [c.critical && `${c.critical} critical`, c.high && `${c.high} high`, (c.medium + c.low) && `${c.medium + c.low} lower`].filter(Boolean).join(' · ') || 'Nothing to fix', c.critical ? 't-bad' : '', 240)}
    </div>
  </div>
  <div class="row">
    <section class="card rise" style="flex:1.6 1 560px;animation-delay:120ms"><div class="card-head"><h2 class="serif">Top risks to fix first</h2><button class="link" data-go="findings">See all ${s.open}</button></div>
      ${top.length ? top.map((f, i) => `<div class="risk rise" style="animation-delay:${200 + i * 60}ms">${chip(f.sev)}<div class="txt"><div class="ttl">${esc(f.title)}</div><div class="where">${esc(f.where)}</div></div><button class="link" data-finding="${esc(f.id)}">Fix</button></div>`).join('')
        : '<div class="empty" style="margin-top:18px">Nothing open. Nice work.</div>'}</section>
    <section class="card rise" style="flex:1 1 380px;animation-delay:180ms"><h2 class="serif" style="padding-bottom:6px">Score by area</h2>
      <div class="areas">${Object.entries(s.areas).map(([k, v], i) => `<div class="area"><div class="top"><span>${k}</span><span>${v}</span></div>${bar(v, 250 + i * 80)}</div>`).join('')}
      <div class="muted" style="font-size:15px">${Object.values(s.areas).some(v => v < 60) ? 'Scores below 60 are holding the overall score back.' : 'No area is below 60.'}</div></div></section>
  </div>`;
}

/* ---------------------------------------------------------- devices --- */
const DEV_TABS = [['all', 'All'], ['attention', 'Needs attention'], ['computers', 'Computers'], ['phones', 'Phones and tablets'], ['smart', 'Smart devices']];
function devFilter(d, t) {
  if (t === 'attention') return ['critical', 'high', 'medium'].includes(d.status);
  if (t === 'computers') return d.deep || ['Windows PC', 'Mac', 'Windows laptop'].includes(d.kind);
  if (t === 'phones') return ['Phone or tablet', 'Phone, tablet or laptop'].includes(d.kind);
  if (t === 'smart') return !d.deep && !['Windows PC', 'Mac', 'Windows laptop', 'Phone or tablet', 'Phone, tablet or laptop'].includes(d.kind);
  return true;
}
/* One device's full details: used on the Devices page and the Network page. */
function devDetail(d) {
  const kv = (k, v) => `<div><div class="k">${k}</div><div class="v">${esc(v)}</div></div>`;
  const rows = list => list.map(c => `<div class="c"><span>${esc(c.label)}</span><b class="${tone(c.tone)}">${esc(c.value)}</b></div>`).join('');
  const services = d.services || [];
  return `<aside class="detail" key="${esc(d.id)}"><button class="x" data-close="device" aria-label="Close">×</button>
    <div class="mono label">${esc(d.this_pc ? d.kind + ' · scanned here' : d.kind)}</div><h3>${esc(d.name)}</h3>
    <div class="kv">${kv('IP address', d.ip || 'Unknown')}${kv('Hardware address', d.mac || 'Unknown')}
    ${d.deep ? kv('Signed in now', d.used_by || 'Nobody') + kv('Model', d.model || 'Unknown') : kv('Maker', d.vendor || 'Unknown') + kv('Last seen', d.last_seen)}</div>
    <div class="mono label">${d.deep ? 'Checks' : 'Risk checks'}</div>
    <div class="checks">${rows(d.checks)}
    ${d.deep && d.listening && d.listening.length ? `<div class="c"><span>Open to the network</span><b>${esc(d.listening.slice(0, 8).map(l => l.port).join(', '))}${d.listening.length > 8 ? '...' : ''}</b></div>` : ''}</div>
    ${d.net && d.net.length ? `<div class="mono label">What it says about itself</div><div class="checks">${rows(d.net)}</div>` : ''}
    ${services.length ? `<div class="mono label">Open services (${services.length})</div><div class="svc">${services.map(x => `<div class="s"><div><b>Port ${x.port}</b> <span class="${tone(x.tone)}">${esc(x.what)}</span></div>${x.detail ? `<div class="sub">${esc(x.detail)}</div>` : ''}</div>`).join('')}</div>` : ''}
    ${d.holes && d.holes.length ? `<div class="mono label">Known security holes</div><div class="svc">${d.holes.map(h => `<div class="s"><div><b>${esc(h.name)}</b> <span class="${tone(h.tone)}">${esc(h.value)}</span></div>${h.note ? `<div class="sub">${esc(h.note)}</div>` : ''}${(h.top || []).map(t => `<div class="sub hole"><span class="mono">${esc(t.id)}</span> · ${t.score ? esc(t.score.toFixed(1)) + ' of 10' : 'not rated yet'}${t.exploited ? ' · <b class="t-bad">used in attacks</b>' : ''}${t.about ? `<div>${esc(t.about)}</div>` : ''}</div>`).join('')}</div>`).join('')}</div>` : ''}
    ${d.heard && d.heard.length ? `<div class="mono label">Heard on the network</div><div class="checks">${rows(d.heard)}</div>` : ''}
    ${d.announces && d.announces.length ? `<div class="mono label">Offers on the network</div><div class="pills">${d.announces.map(a => `<span>${esc(a)}</span>`).join('')}</div>` : ''}
    ${!d.deep ? `<div class="muted" style="font-size:14px;line-height:1.5">Everything here came from asking the device over the network, the same way phones and printers find each other. Nothing signed in to it. ${d.kind === 'Windows PC' ? 'Run this app on it to check its updates, antivirus and encryption.' : ''}</div>` : ''}
    ${d.findings && d.findings.length ? `<div class="mono label">What to fix</div>${d.findings.slice(0, 5).map(id => { const f = M.findings.find(x => x.id === id); return f ? `<div class="fixlink" data-finding="${esc(f.id)}"><span>${esc(f.title)}</span><span>Open</span></div>` : ''; }).join('')}` : ''}
    <div class="actions" style="justify-content:flex-end">${d.this_pc ? scanBtn('Rescan this device') : ''}<button class="btn" data-close="device">Back to list</button></div></aside>`;
}
/* What the scan heard by listening, and whether software versions could be looked up. */
function listenNote(n) {
  const l = n.listen, h = n.holes || {};
  const bits = [];
  if (l) bits.push(l.heard ? `Listened for ${l.seconds} seconds and heard ${plural(l.heard, 'device')} announce themselves${l.new_devices ? `, ${l.new_devices} the scan didn't find` : ''}.` +
    (l.askers ? ` ${plural(l.askers, 'device')} asked everyone for names, which can leak passwords.` : '')
    : `Listened for ${l.seconds} seconds. No device announced itself.`);
  if (h.looked_up) bits.push(h.failed ? `Couldn't reach the known-holes list for ${plural(h.failed, 'program')}. Rescan when online.` : `Checked ${plural(h.looked_up, 'program')} on these devices against the public list of known security holes.`);
  return bits.length ? `<div class="hint listen">${esc(bits.join(' '))}</div>` : '';
}
function devices() {
  if (!M.has_scan) return crumb(2) + head('Devices', 'Nothing scanned yet') + scanBox() + welcome();
  const list = M.devices.filter(d => devFilter(d, tab.devices));
  const att = M.devices.filter(d => ['critical', 'high', 'medium'].includes(d.status)).length;
  const d = M.devices.find(x => x.id === sel.device);
  const tabs = DEV_TABS.map(([k, l]) => `<button class="tab ${tab.devices === k ? 'on' : ''}" data-tab="devices:${k}">${l}${k === 'all' ? ` (${M.devices.length})` : ''}</button>`).join('');
  const rows = list.map((x, i) => `<tr class="r ${x.id === sel.device ? 'sel' : ''}" data-device="${esc(x.id)}" style="animation-delay:${i * 40}ms">
    <td><div class="nm">${esc(x.name)}</div><div class="sub">${esc(x.this_pc ? 'This PC' : x.kind)} · ${esc(x.ip)}</div></td>
    <td><div class="nm">${esc(x.os)}</div><div class="sub ${tone(x.os_tone)}">${esc(x.os_note)}</div></td>
    <td class="${tone(x.av_tone)}">${esc(x.av)}</td><td class="${tone(x.enc_tone)}">${esc(x.enc)}</td><td class="${tone(x.fw_tone)}">${esc(x.fw)}</td>
    <td>${chip(x.status)}</td></tr>`).join('');
  const detail = d ? devDetail(d) : '';
  return crumb(2) + head('Devices', `${plural(M.devices.length, 'device')} found on the network · ${att} need${att === 1 ? 's' : ''} attention · Select a device for details`,
    `<button class="btn" data-act="addpc">Add another PC</button>${scanBtn('Rescan all devices')}`) + scanBox() +
    `<div class="tabs">${tabs}</div><div class="split"><div class="list">${list.length ? `<table class="t"><thead><tr><th>Device</th><th>OS and updates</th><th>Antivirus</th><th>Disk encryption</th><th>Firewall</th><th>Status</th></tr></thead><tbody>${rows}</tbody></table>` : '<div class="empty">No devices in this group.</div>'}</div>${detail}</div>`;
}

/* ---------------------------------------------------------- network --- */
/* A picture of the network: the internet, the router, and every device around it by type. */
const KIND_ORDER = ['This PC', 'Windows PC', 'Windows laptop', 'Mac', 'Small computer (Raspberry Pi)', 'Phone or tablet', 'Phone, tablet or laptop',
  'Printer', 'Network storage', 'TV or media player', 'Speaker', 'Games console', 'Camera', 'Smart device', 'Network equipment', 'Unknown device'];
const LINE = {critical: '#c4122f', high: '#d86a00', medium: '#b08400'};
function netMap(list, n) {
  const router = list.find(d => d.router) || null;
  const rest = list.filter(d => d !== router)
    .map(d => ({d, k: d.this_pc ? 'This PC' : d.kind}))
    .sort((a, b) => (KIND_ORDER.indexOf(a.k) + 99) % 99 - (KIND_ORDER.indexOf(b.k) + 99) % 99 || a.d.ip.localeCompare(b.d.ip, undefined, {numeric: true}))
    .map(x => x.d);
  const two = rest.length > 10, H = two ? 760 : 640;
  const hub = {x: 50, y: 52};
  const spots = rest.map((d, i) => {
    const ring = two ? i % 2 : 1;
    const a = (-60 + 300 * (i + 0.5) / rest.length) * Math.PI / 180;
    const rx = ring ? 42 : 27, ry = ring ? 40 : 25;
    return {d, x: hub.x + rx * Math.cos(a), y: hub.y + ry * Math.sin(a)};
  });
  const node = (d, x, y, i, extra = '') => `<button class="node ${d.id === sel.device ? 'on' : ''} sv-${esc(d.status)} ${extra}" data-device="${esc(d.id)}" style="left:${x}%;top:${y}%;animation-delay:${200 + i * 45}ms">
    <span class="ic">${icon(kindIcon(d), 22)}</span><span class="tx"><b>${esc(d.name)}</b><small>${esc(d.this_pc ? 'This PC' : d.kind)}</small><small class="mono">${esc(d.ip)}</small></span>${d.this_pc ? '<i class="you">You</i>' : ''}</button>`;
  const line = (x1, y1, x2, y2, st, i, dash = '') => `<line x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}" ${dash} style="animation-delay:${i * 45}ms" stroke="${LINE[st] || '#9fb6ee'}"/>`;
  const lines = [line(50, 7, hub.x, hub.y, '', 0, 'class="up"')].concat(spots.map((p, i) => line(hub.x, hub.y, p.x, p.y, p.d.status, i + 1))).join('');
  const counts = {};
  list.forEach(d => { const k = d.this_pc ? 'This PC' : d.kind; counts[k] = (counts[k] || 0) + 1; });
  const legend = Object.keys(counts).sort((a, b) => (KIND_ORDER.indexOf(a) + 99) % 99 - (KIND_ORDER.indexOf(b) + 99) % 99)
    .map(k => `<span>${icon(/hotspot/i.test(k) ? (/windows/i.test(k) ? 'laptop' : 'phone') : KIND_ICON[k] || 'unknown', 16)} ${counts[k]} ${esc(k)}</span>`).join('');
  return `<div class="map" style="height:${H}px"><svg viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true">${lines}</svg>
    <div class="node cloud" style="left:50%;top:7%"><span class="ic">${icon('globe', 22)}</span><span class="tx"><b>Internet</b><small class="mono">${esc(n.public_ip || 'Public address unknown')}</small></span></div>
    ${router ? node(router, hub.x, hub.y, 0, 'hub') : `<div class="node hub cloud" style="left:${hub.x}%;top:${hub.y}%"><span class="ic">${icon('router', 22)}</span><span class="tx"><b>Router</b><small>Not found</small></span></div>`}
    ${spots.map((p, i) => node(p.d, p.x, p.y, i + 1)).join('')}</div>
    <div class="legend">${legend}</div>`;
}

function network() {
  if (!M.has_scan) return crumb(3) + head('Network', 'Nothing scanned yet') + scanBox() + welcome();
  const n = M.network;
  const routerBad = n.router_rows.filter(r => r.tone === 'bad' || r.tone === 'warn').length;
  const wifiOpen = n.wifi.filter(w => w.tone === 'bad');
  const crit = n.open_from_internet.filter(o => o.sev === 'critical').length;
  const tiles = [
    n.hotspot ? ['Internet from', n.hotspot.replace(' hotspot', ''), 'A hotspot, not a router', 'router'] : ['Router', routerBad ? 'Needs work' : 'Looks fine', n.router_rows.filter(r => r.tone === 'bad' || r.tone === 'warn').map(r => r.label).slice(0, 2).join(', ') || 'Check password and firmware by hand', 'router'],
    ['Wi-Fi', n.wifi.length ? plural(n.wifi.length, 'network') : 'Not on Wi-Fi', wifiOpen.length ? `${esc(wifiOpen[0].ssid)} is ${wifiOpen[0].security.toLowerCase()}` : n.wifi.length ? 'Security looks fine' : 'This PC uses a cable', 'router'],
    ['Open to internet', plural(n.open_from_internet.length, 'port'), n.internet_checked || n.open_from_internet.length ? (crit ? `${crit} critical` : 'None critical') : 'Couldn\'t check', 'ports'],
    ['Connected now', plural(n.devices_found, 'device'), n.unknown ? `${plural(n.unknown, 'unknown device')}` : 'All identified', 'devices'],
  ].map((t, i) => `<button class="tile click ${tab.network === t[3] ? 'on' : ''}" data-tab="network:${t[3]}" style="animation-delay:${i * 60}ms"><div class="mono label">${t[0]}<span class="go">View ›</span></div><div class="big">${t[1]}</div><div class="note">${t[2]}</div></button>`).join('');
  const tabs = [['router', 'Router and Wi-Fi'], ['ports', 'Open ports'], ['devices', 'Connected devices'], ['dns', 'DNS and email']]
    .map(([k, l]) => `<button class="tab ${tab.network === k ? 'on' : ''}" data-tab="network:${k}">${l}</button>`).join('');
  let body = '';
  if (tab.network === 'router') {
    body = `<div class="row" style="align-items:flex-start"><section class="card rise" style="flex:1 1 420px"><h2 class="serif" style="padding-bottom:14px;border-bottom:1px solid var(--line)">Router settings</h2>
      <div class="rows">${n.router_rows.map(r => `<div class="c"><span>${esc(r.label)}</span><b class="${tone(r.tone)}">${esc(r.value)}</b></div>`).join('')}</div>
      <div class="hint">${n.hotspot ? `This PC gets its internet from a ${esc(n.hotspot.replace(' hotspot', ''))} sharing its connection, not from a router. A hotspot has no router settings to check. Keep its password long and turn it off when you're done.` : `Admin password and firmware can't be read from outside the router. Sign in to it at ${esc(n.gateway || 'its address')} and tick them off on the Reports checklist.`}</div></section>
      <section class="card rise" style="flex:1.4 1 520px;animation-delay:80ms"><h2 class="serif" style="padding-bottom:14px;border-bottom:1px solid var(--line)">Wi-Fi networks</h2>
      ${n.wifi.length ? `<table class="t" style="border:0;margin-top:6px"><thead><tr><th style="background:none">Name</th><th style="background:none">Security</th><th style="background:none">Band</th><th style="background:none">Signal</th><th style="background:none">Status</th></tr></thead><tbody>
      ${n.wifi.map(w => `<tr class="r"><td class="nm">${esc(w.ssid)}</td><td class="${tone(w.tone)}">${esc(w.security)}</td><td>${esc(w.band || w.radio)}</td><td>${esc(w.signal)}</td><td>${chip(w.status)}</td></tr>`).join('')}</tbody></table>`
        : '<div class="hint">This PC isn\'t connected by Wi-Fi, so only its own connection could be checked. Run the scan on a laptop on the Wi-Fi to check it.</div>'}
      <div class="hint">Shows the Wi-Fi this PC is connected to. ${n.network_name ? `Windows calls this network "${esc(n.network_name)}" and treats it as ${esc(n.profile || 'unknown')}.` : ''}</div></section></div>`;
  } else if (tab.network === 'ports') {
    const local = (M.devices.find(d => d.this_pc) || {}).listening || [];
    body = `<div class="row" style="align-items:flex-start"><section class="card rise" style="flex:1 1 480px"><div class="card-head"><h2 class="serif">From the internet</h2><span class="mono label">${esc(n.public_ip || 'No public address')}</span></div>
      ${n.open_from_internet.length ? `<table class="t" style="border:0"><tbody>${n.open_from_internet.map(o => `<tr class="r"><td class="nm">Port ${o.port}</td><td>${esc(o.what)}<div class="sub">${esc(o.source)}</div></td><td>${chip(o.sev)}</td></tr>`).join('')}</tbody></table>`
        : `<div class="hint">${n.internet_checked ? 'No open ports were seen from the internet.' : 'Couldn\'t reach the outside check. Press Check ports from outside to try again.'}</div>`}
      <div class="hint">From Shodan's public scanners (they look every few days) and the router's own list of forwarded ports.</div></section>
      <section class="card rise" style="flex:1 1 480px;animation-delay:80ms"><div class="card-head"><h2 class="serif">On this PC</h2><span class="mono label">${plural(local.length, 'port')}</span></div>
      ${local.length ? `<table class="t" style="border:0"><tbody>${local.map(l => `<tr class="r"><td class="nm">Port ${l.port}</td><td>${esc(l.process)}</td><td class="t-muted">${esc(l.address)}</td></tr>`).join('')}</tbody></table>` : '<div class="hint">Nothing on this PC accepts network connections.</div>'}
      <div class="hint">Programs on this PC that accept connections from other devices. The firewall decides who can actually reach them.</div></section></div>`;
  } else if (tab.network === 'devices') {
    const lan = M.devices;
    const d = lan.find(x => x.id === sel.device);
    const view = tab.netview || (lan.length > 1 ? 'map' : 'list');
    const toggle = `<div class="seg"><button class="${view === 'map' ? 'on' : ''}" data-tab="netview:map">Map</button><button class="${view === 'list' ? 'on' : ''}" data-tab="netview:list">List</button></div>`;
    body = view === 'map' ? `${toggle}<div class="split"><div class="list">${netMap(lan, n)}
      <div class="hint">Lines show how each device reaches the internet. Red and orange lines lead to devices with something to fix. Select a device for everything it shares over the network.</div></div>${d ? devDetail(d) : ''}</div>`
      : `${toggle}<div class="split"><div class="list"><table class="t"><thead><tr><th>Device</th><th>Type</th><th>Maker</th><th>Address</th><th>Answers on</th><th>Status</th></tr></thead><tbody>
      ${lan.map((x, i) => `<tr class="r ${x.id === sel.device ? 'sel' : ''}" data-device="${esc(x.id)}" style="animation-delay:${i * 30}ms"><td class="nm">${esc(x.name)}</td><td>${esc(x.this_pc ? 'This PC' : x.kind)}</td><td>${esc(x.vendor || '')}</td><td>${esc(x.ip)}<div class="sub">${esc(x.mac)}</div></td><td>${esc(x.deep ? (x.listening || []).slice(0, 5).map(l => l.port).join(', ') : ((x.services || []).map(s => s.port).slice(0, 6).join(', ') + ((x.services || []).length > 6 ? '...' : '') || 'None'))}</td><td>${chip(x.status)}</td></tr>`).join('')}</tbody></table>
      <div class="hint">Found by checking every address on ${esc(n.range || 'the network')}. Select a device to see everything it shares over the network. Some phones hide while asleep, so the count can change between scans.</div></div>${d ? devDetail(d) : ''}</div>`;
    body = listenNote(n) + body;
  } else {
    const e = n.email;
    body = `<div class="row" style="align-items:flex-start"><section class="card rise" style="flex:1 1 480px"><div class="card-head"><h2 class="serif">Email domain</h2><span class="mono label">${esc((e && e.domain) || 'Not set')}</span></div>
      ${e && e.lookup_ok ? `<div class="rows">${n.dns_rows.map(r => `<div class="c"><span>${esc(r.label)}</span><b class="${tone(r.tone)}">${esc(r.value)}</b></div>`).join('')}</div>
        <div class="hint">These records stop people sending fake emails in ${esc(e.domain)}'s name. DKIM is found by trying common names, so "Not found" can mean it uses an unusual one.</div>`
        : `<div class="hint">${M.client.email_domain ? 'Couldn\'t look up the domain. Check the spelling, then run the scan again.' : 'Add the business\'s email domain (the part after @) to check its anti-fake-email records.'}</div><div class="actions" style="margin-top:14px"><button class="btn" data-act="client">Add email domain</button></div>`}</section>
      <section class="card rise" style="flex:1 1 380px;animation-delay:80ms"><div class="card-head"><h2 class="serif">DNS servers</h2></div>
      <div class="rows">${(n.dns || []).map(d => `<div class="c"><span>${esc(d)}</span><b class="t-muted">${d === n.gateway ? 'The router' : dnsName(d)}</b></div>`).join('') || '<div class="hint">None found.</div>'}</div>
      <div class="hint">The servers this PC asks to turn names into addresses.</div></section></div>`;
  }
  return crumb(3) + head('Network', `${n.range ? `Office network ${esc(n.range)}` : 'Network'}${n.public_ip ? ` · Public address ${esc(n.public_ip)}` : ''}`,
    `<button class="btn pri" data-act="outside" ${scan ? 'disabled' : ''}>Check ports from outside</button>`) + scanBox() +
    `<div class="tiles">${tiles}</div><div class="tabs">${tabs}</div>${body}`;
}
function dnsName(ip) {
  return {'1.1.1.1': 'Cloudflare', '1.0.0.1': 'Cloudflare', '8.8.8.8': 'Google', '8.8.4.4': 'Google', '9.9.9.9': 'Quad9', '208.67.222.222': 'OpenDNS', '208.67.220.220': 'OpenDNS'}[ip] || 'Other';
}

/* --------------------------------------------------------- accounts --- */
function accFilter(a, t) {
  if (t === 'attention') return ['critical', 'high', 'medium'].includes(a.status);
  if (t === 'windows') return a.kind === 'local';
  if (t === 'email') return a.kind === 'email';
  if (t === 'breach') return a.breach_tone === 'bad';
  if (t === 'admins') return a.admin;
  return true;
}
function accounts() {
  if (!M.has_scan) return crumb(4) + head('Accounts', 'Nothing scanned yet') + scanBox() + welcome();
  const local = M.accounts.filter(a => a.kind === 'local'), mail = M.accounts.filter(a => a.kind === 'email');
  const tiles = [['Accounts found', M.accounts.length, ''], ['Windows admins', M.admins, M.admins > 2 ? 't-warn' : ''],
    ['In a data breach', M.breached, M.breached ? 't-bad' : ''], ['Emails checked', mail.filter(a => a.breach_tone !== 'muted').length, '']]
    .map((t, i) => `<div class="tile" style="animation-delay:${i * 60}ms"><div class="mono label">${t[0]}</div><div class="big ${t[2]}">${t[1]}</div></div>`).join('');
  const tabs = [['all', `All (${M.accounts.length})`], ['attention', 'Needs attention'], ['windows', 'Windows accounts'], ['email', 'Email addresses'], ['breach', 'In a breach'], ['admins', 'Admins']]
    .map(([k, l]) => `<button class="tab ${tab.accounts === k ? 'on' : ''}" data-tab="accounts:${k}">${l}</button>`).join('');
  const list = M.accounts.filter(a => accFilter(a, tab.accounts));
  const a = M.accounts.find(x => x.id === sel.account);
  const rows = list.map((x, i) => `<tr class="r ${x.id === sel.account ? 'sel' : ''}" data-account="${esc(x.id)}" style="animation-delay:${i * 40}ms">
    <td><div class="nm">${esc(x.name)}</div><div class="sub">${esc(x.sub)}</div></td>
    ${x.kind === 'local' ? `<td class="${tone(x.c1_tone)}">${esc(x.c1)}</td><td class="${tone(x.c3_tone)}">${esc(x.c3)}</td><td class="t-muted">Not checked</td><td class="${tone(x.c4_tone)}">${esc(x.c4)}</td>`
      : `<td class="t-muted">No</td><td class="t-muted">Unknown</td><td class="${tone(x.breach_tone)}">${esc(x.breach_text)}</td><td class="t-muted">Unknown</td>`}
    <td>${chip(x.status)}</td></tr>`).join('');
  const detail = a ? `<aside class="detail"><button class="x" data-close="account" aria-label="Close">×</button>
    <div class="mono label">${esc(a.sub)}</div><h3>${esc(a.name)}</h3>
    ${a.kind === 'local' ? `<div class="kv"><div><div class="k">On PC</div><div class="v">${esc(a.belongs)}</div></div><div><div class="k">Last sign-in</div><div class="v">${esc(a.last)}</div></div></div>` : ''}
    <div class="mono label">Checks</div><div class="checks">${a.checks.map(c => `<div class="c"><span>${esc(c.label)}</span><b class="${tone(c.tone)}">${esc(c.value)}</b></div>`).join('')}</div>
    ${a.kind === 'email' ? '<div class="muted" style="font-size:14px;line-height:1.5">2-step sign-in and password strength can\'t be seen from outside the account. They\'re on the Reports checklist to confirm with the owner.</div>' : ''}
    ${(() => { const fs = M.findings.filter(f => f.where.includes(a.name)); return fs.length ? `<div class="mono label">What to fix</div>${fs.map(f => `<div class="fixlink" data-finding="${esc(f.id)}"><span>${esc(f.title)}</span><span>Open</span></div>`).join('')}` : ''; })()}
    <div class="actions" style="justify-content:flex-end"><button class="btn" data-close="account">Back to list</button></div></aside>` : '';
  return crumb(4) + head('Accounts', `Windows accounts on scanned PCs, and email addresses checked for data breaches · Select an account for details`,
    `<button class="btn" data-act="client">Add email addresses</button><button class="btn pri" data-act="breaches" ${scan ? 'disabled' : ''}>Check for breaches</button>`) + scanBox() +
    `<div class="tiles">${tiles}</div><div class="tabs">${tabs}</div><div class="split"><div class="list">${list.length ? `<table class="t"><thead><tr><th>Account</th><th>Admin</th><th>Password</th><th>Data breaches</th><th>Last sign-in</th><th>Status</th></tr></thead><tbody>${rows}</tbody></table>`
      : `<div class="empty">${tab.accounts === 'email' || tab.accounts === 'breach' ? 'No email addresses added yet. Press Add email addresses.' : 'No accounts in this group.'}</div>`}</div>${detail}</div>`;
}

/* --------------------------------------------------------- findings --- */
function findings() {
  if (!M.has_scan) return crumb(5) + head('Findings and fixes', 'Nothing scanned yet') + scanBox() + welcome();
  const open = M.findings.filter(f => !f.fixed);
  const counts = M.score.counts;
  const tabs = [['all', `All open (${open.length})`], ['critical', `Critical (${counts.critical})`], ['high', `High (${counts.high})`], ['medium', `Medium (${counts.medium})`], ['low', `Low (${counts.low})`], ['fixed', `Fixed (${M.findings.length - open.length})`]]
    .map(([k, l]) => `<button class="tab ${tab.findings === k ? 'on' : ''}" data-tab="findings:${k}">${l}</button>`).join('');
  const list = tab.findings === 'fixed' ? M.findings.filter(f => f.fixed) : tab.findings === 'all' ? open : open.filter(f => f.sev === tab.findings);
  if (!sel.finding || !M.findings.find(f => f.id === sel.finding)) sel.finding = list.length ? list[0].id : null;
  const f = M.findings.find(x => x.id === sel.finding);
  const rows = list.map((x, i) => `<div class="frow ${x.id === sel.finding ? 'sel' : ''} ${x.fixed ? 'fixed' : ''}" data-select-finding="${esc(x.id)}" style="animation-delay:${i * 35}ms">${chip(x.fixed ? 'fixed' : x.sev)}<div class="txt"><div class="ttl">${esc(x.title)}</div><div class="where">${esc(x.where)}</div></div><span class="st">${x.fixed ? 'Fixed' : x.in_report ? 'Open' : 'Left out'}</span></div>`).join('');
  const detail = f ? `<aside class="detail" style="flex-basis:620px;gap:20px"><div style="display:flex;gap:16px;align-items:center">${chip(f.sev)}<span class="muted">${esc(f.where)}</span></div>
    <h3 class="serif" style="font-size:36px;font-weight:400;margin:0">${esc(f.title)}</h3>
    <div class="mono label">Why it matters</div><div class="why">${esc(f.why)}</div>
    <div class="mono label">How to fix it</div><div class="steps">${f.steps.map((s, i) => `<div><span>${String(i + 1).padStart(2, '0')}</span><span>${esc(s)}</span></div>`).join('')}</div>
    <div class="metrics"><div><span class="mono label">Effort</span><b>${esc(f.effort)}</b></div><div><span class="mono label">Score gain</span><b>${f.fixed ? '—' : '+' + f.gain}</b></div><div><span class="mono label">Status</span><b>${f.fixed ? 'Fixed' : 'Open'}</b></div></div>
    <div class="actions"><button class="btn pri" data-fix="${esc(f.id)}" id="fixBtn">${f.fixed ? 'Mark as open again' : 'Mark as fixed'}</button><button class="btn" data-inreport="${esc(f.id)}">${f.in_report ? 'Leave out of report' : 'Add to report'}</button></div>
    ${f.fixed ? `<div class="muted" style="font-size:14px">Marked fixed on ${esc(f.fixed_on)}. If the next scan still finds it, it opens again.</div>` : ''}</aside>` : '';
  return crumb(5) + head('Findings and fixes', `${open.length} open · Sorted by severity · Select a finding for fix steps`,
    `${f ? `<button class="btn pri" data-inreport="${esc(f.id)}">${f.in_report ? 'In report ✓' : '+ Add to report'}</button>` : ''}`) + scanBox() +
    `<div class="tabs">${tabs}</div><div class="split"><div class="list" style="border:1px solid var(--line)">${rows || '<div class="empty" style="border:0">Nothing here.</div>'}</div>${detail}</div>`;
}

function threats() {
  const intro = crumb(6) + head('Threat Detection',
    'A snapshot of each scanned PC. A match needs review. Short-lived or hidden activity can be missed.',
    M.has_scan ? scanBtn() : '') + scanBox();
  if (!M.has_scan) return intro + welcome();
  const cards = M.devices.filter(d => d.deep).map(d => {
    const rows = (d.threats || []).map(c => {
      const f = c.finding && M.findings.find(x => x.id === c.finding);
      const link = f ? `<button class="link" data-finding="${esc(f.id)}">${f.fixed ? 'Fixed' : 'Review steps'}</button>` : '';
      return `<div class="c"><span>${esc(c.label)}</span><div><b class="${tone(c.tone)}">${esc(c.value)}</b> ${link}</div></div>`;
    }).join('');
    return `<section class="card rise"><div class="card-head"><h2 class="serif">${esc(d.name)}</h2>
      <span class="mono label">${esc(d.checked_at)}</span></div>
      <div class="checks threat-list">${rows || '<p>Run a new scan on this PC to check for threats.</p>'}</div></section>`;
  }).join('');
  return intro + `<div class="plist">${cards}</div>`;
}

/* ---------------------------------------------------------- pentest --- */
const pentestBtn = (label) => `<button class="btn pri" data-act="pentest" ${scan ? 'disabled' : ''}>${scan ? 'Testing...' : (label || 'Run active tests')}</button>`;

function pentest() {
  if (!M.pentest_enabled) return crumb(7) + head('Pentest', 'The Pentest Pack isn\'t installed on this PC') +
    '<div class="hint">Install the Pentest Pack from the repo\'s Latest release to unlock active testing.</div>';
  if (!M.has_scan) return crumb(7) + head('Pentest', 'Active checks on the devices a scan finds · Run a scan first') + scanBox() + welcome();
  if (!M.pentest_ok) return crumb(7) + head('Pentest', 'Active checks that go beyond the read-only scan') + `
    <div class="welcome"><div class="mono label">Permission needed</div>
      <h2 class="serif">Only test what you're allowed to</h2>
      <p>The Pentest Pack actively connects to each device and reads what it sends back. It never breaks in, changes anything, floods anything or tries passwords, but it does knock on every door. Run it only on a network and devices you own, or have written permission from the owner to test.</p>
      <p>Testing someone else's network without permission can be against the law.</p>
      <div class="actions"><button class="btn pri" data-act="pentestConsent">I own or have permission for this network</button></div></div>`;
  const pt = M.pentest;
  if (!pt) return crumb(7) + head('Pentest', 'Active checks on the devices from your last scan') + scanBox() + `
    <div class="welcome"><div class="mono label">Ready</div>
      <h2 class="serif">Run the active tests</h2>
      <p>This knocks on every port of each device found in your last scan, reads what each service says, and checks for open sign-in pages, anonymous file access, outdated secure pages and known holes that are actually reachable. Nothing is changed and no password is tried.</p>
      <div class="actions">${pentestBtn()}</div></div>`;

  const line = (title, sub, toneC) => `<div class="s"><div><b class="${toneC || ''}">${esc(title)}</b></div>${sub ? `<div class="sub">${esc(sub)}</div>` : ''}</div>`;
  const card = r => {
    const ports = (r.open_ports || []).length
      ? `<div class="pills ports">${r.open_ports.map(p => `<span class="${p.new ? 'new' : ''}" title="${esc(p.label)}">${p.port}${p.new ? ' · new' : ''}</span>`).join('')}</div>`
      : '<div class="hint">No open ports answered.</div>';
    const issues = [
      ...(r.risky || []).map(x => line(`${x.label} is open (port ${x.port})`, x.why, 't-bad')),
      ...(r.admin_open || []).map(x => line(`Open sign-in page on port ${x.port}`, [x.title, x.server].filter(Boolean).join(' · ') || 'A login page answered on the network', 't-warn')),
      ...(r.anon_ftp ? [line('Anonymous file access (FTP) is open', 'Anyone can connect with no password', 't-bad')] : []),
      ...Object.entries(r.tls || {}).flatMap(([p, t]) => {
        const bad = []; if (t.cert_expired) bad.push('expired certificate'); if (t.self_signed) bad.push('self-signed certificate'); if (t.old_tls) bad.push('old ' + t.old_tls.join(' & '));
        return bad.length ? [line(`Weak secure page on port ${p}`, bad.join(', '), 't-warn')] : [];
      }),
      ...(r.reachable_holes || []).map(h => line(`${h.name} ${h.version} hole is reachable now`, 'A known hole in this software is open on the network', 't-bad')),
    ];
    return `<section class="card rise"><div class="card-head"><div><div class="mono label">${esc(r.kind)}</div><h3 class="serif">${esc(r.name)}</h3></div><span class="mono t-link">${esc(r.ip)}</span></div>
      <div class="mono label">Open ports (${(r.open_ports || []).length})</div>${ports}
      ${issues.length ? `<div class="mono label">What the active test found</div><div class="svc">${issues.join('')}</div>` : '<div class="hint t-good">Nothing stood out on the active test.</div>'}
      ${Object.keys(r.banners || {}).length ? `<div class="mono label">Service banners</div><div class="svc">${Object.entries(r.banners).map(([p, b]) => `<div class="s"><div><b>Port ${p}</b></div><div class="sub">${esc(b)}</div></div>`).join('')}</div>` : ''}</section>`;
  };
  return crumb(7) + head('Pentest', `${plural(pt.tested, 'device')} actively tested · ${pt.issues} thing${pt.issues === 1 ? '' : 's'} to look at · ${esc(pt.checked_at)}`,
    pentestBtn('Run again')) + scanBox() + `<div class="plist">${pt.devices.map(card).join('')}</div>`;
}

/* ---------------------------------------------------------- reports --- */
const CHECKLIST = [
  ['router_password', 'Router admin password changed from the factory one', 'Sign in to the router and check it isn\'t the one printed on its sticker.'],
  ['router_firmware', 'Router firmware is up to date', 'The router\'s admin page shows its firmware version and whether an update is available.'],
  ['guest_wifi', 'Guest Wi-Fi has a password and is kept apart from staff devices', ''],
  ['mfa_email', '2-step sign-in is on for every email account', 'Microsoft 365 or Google Workspace admin centre lists who has it.'],
  ['mfa_money', '2-step sign-in is on for banking, domain and cloud admin logins', ''],
  ['backups', 'Backups run by themselves, and a restore was tested in the last 3 months', ''],
  ['offsite', 'A copy of the backup is kept off-site or in the cloud', ''],
  ['leavers', 'Former staff accounts are switched off everywhere', 'Email, cloud apps, Wi-Fi password, door codes.'],
  ['passwords', 'Staff use a password manager, not a notebook or one shared password', ''],
  ['phones', 'Work phones and tablets have a passcode and automatic updates', ''],
  ['iot', 'Cameras, printers and smart devices have their default passwords changed', ''],
];
function reports() {
  const kinds = [['full', 'Full technical report'], ['summary', 'Client summary'], ['checklist', 'Checklist']];
  const tabs = kinds.map(([k, l]) => `<button class="tab ${sel.report === k ? 'on' : ''}" data-report="${k}">${l}</button>`).join('');
  if (!M.has_scan) return crumb(M.pentest_enabled ? 8 : 7) + head('Reports', 'Client-ready audit summaries · Run a scan first') + scanBox() + welcome();
  const s = M.score;
  const hist = M.history.map((h, i) => `<div class="ritem ${i === 0 ? 'sel' : ''}" style="animation-delay:${i * 50}ms"><b>${i === 0 ? 'Latest scan' : 'Earlier scan'}</b><div>${esc(h.date)} · Score ${h.score}${M.pcs.length > 1 ? ' · ' + esc(h.computer) : ''}</div></div>`).join('');
  const inReport = M.findings.filter(f => !f.fixed && f.in_report);
  const top = inReport.slice(0, 4);
  const diff = M.prev_score == null ? '—' : `${s.score - M.prev_score >= 0 ? '+' : ''}${s.score - M.prev_score}`;
  const headBlock = `<div style="display:flex;justify-content:space-between;gap:20px"><div><div class="mono label">${sel.report === 'summary' ? 'Security summary' : sel.report === 'checklist' ? 'Security checklist' : 'Security audit report'}</div><h2 class="serif">${esc(M.client.name)}</h2>
    <div class="muted" style="margin-top:10px">Full audit · ${esc(M.scanned_date)} · Prepared by ${esc(M.business || 'you')}</div></div>
    <div style="text-align:right"><div style="font-size:64px;font-weight:700;color:var(--blue);line-height:1">${s.score}</div><div class="mono label" style="margin-top:8px">Out of 100</div></div></div>`;
  let body;
  if (sel.report === 'checklist') {
    const ck = M.client.checklist || {};
    body = headBlock + `<h4 class="serif">Check by hand</h4><div class="muted">These can't be read by a scan. Tick each one once you've confirmed it.</div>
      ${CHECKLIST.map(([k, t, sub]) => `<div class="check-row ${ck[k] ? 'on' : ''}" data-check="${k}"><span class="box">${ck[k] ? '✓' : ''}</span><div><div>${esc(t)}</div>${sub ? `<div class="sub">${esc(sub)}</div>` : ''}</div></div>`).join('')}
      <h4 class="serif">From the scan</h4>${M.findings.filter(f => f.in_report).map(f => `<div class="check-row ${f.fixed ? 'on' : ''}" data-fix="${esc(f.id)}"><span class="box">${f.fixed ? '✓' : ''}</span><div><div>${esc(f.title)}</div><div class="sub">${esc(f.where)}</div></div></div>`).join('')}`;
  } else {
    const good = (M.devices.find(d => d.this_pc) || {checks: []}).checks.filter(c => c.tone === 'good').map(c => c.label);
    body = headBlock + `<div class="three"><div><span class="mono label">Open findings</span><b>${inReport.length}</b></div><div><span class="mono label">Critical</span><b class="${s.counts.critical ? 't-bad' : ''}">${s.counts.critical}</b></div><div><span class="mono label">Change since last</span><b>${diff}</b></div></div>
      <h4 class="serif">Summary</h4><div class="why">${esc(M.summary)}</div>
      ${sel.report === 'summary' && good.length ? `<h4 class="serif">Already working well</h4><div class="why">${esc(good.join(' · '))}</div>` : ''}
      <h4 class="serif">Top actions</h4>${top.map((f, i) => `<div class="act"><span>${String(i + 1).padStart(2, '0')}</span><span>${esc(f.title)}</span>${chip(f.sev)}</div>`).join('') || '<div class="why">Nothing open.</div>'}
      ${sel.report === 'full' ? `<h4 class="serif">Inside the full report</h4><div class="why">Devices (${M.devices.length}) · Network and Wi-Fi · Open ports · Accounts (${M.accounts.length}) · Email domain · Every finding with fix steps · Checklist · Sign-off page</div>` : ''}`;
  }
  return crumb(M.pentest_enabled ? 8 : 7) + head('Reports', 'Client-ready audit summaries · Export saves a PDF and opens it',
    `<button class="btn" data-act="reportsFolder">Open reports folder</button><button class="btn pri" data-act="pdf" id="pdfBtn">Export PDF</button>`) +
    `<div class="tabs">${tabs}</div><div class="split"><div class="rlist">${hist}</div><div class="preview" key="${sel.report}">${body}</div></div>`;
}

/* ------------------------------------------------------------ modal --- */
const emailRow = v => `<div class="em"><input type="email" value="${esc(v)}" placeholder="name@example.com"><button class="x" data-act="dropEmail" aria-label="Remove">×</button></div>`;
function addEmail() {
  const box = $('f-emails');
  box.insertAdjacentHTML('beforeend', emailRow(''));
  box.lastElementChild.querySelector('input').focus();
}
function openModal(kind) {
  const c = M.client;
  let html = '';
  if (kind === 'client') {
    const emails = (c.emails || []).length ? c.emails : [''];
    html = `<h3 class="serif">Who's this audit for?</h3>
      <div class="field"><label>Name</label><input id="f-name" value="${esc(c.name)}" placeholder="e.g. Harbour Dental or Sam Lee"></div>
      <div class="field"><label>Domain, if they own one</label><input id="f-domain" value="${esc(c.email_domain)}" placeholder="e.g. harbourdental.com.au"><div class="help">Checks the records that stop fake emails being sent in their name.</div></div>
      <div class="field"><label>Email addresses</label><div id="f-emails" class="emails">${emails.map(emailRow).join('')}</div>
        <button class="addrow" data-act="addEmail">+ Add email</button><div class="help">Checked against known data breaches. Only the addresses are sent, nothing else.</div></div>
      <div class="field"><label>Your name on reports</label><input id="f-business" value="${esc(M.business)}" placeholder="e.g. Mike's Modding Workshop"></div>
      ${M.clients.filter(n => n !== c.name).length ? `<div class="field"><label>Or open an earlier audit</label><div class="actions" style="justify-content:flex-start">${M.clients.filter(n => n !== c.name).map(n => `<button class="btn small" data-switch="${esc(n)}">${esc(n)}</button>`).join('')}</div></div>` : ''}
      <div class="actions"><button class="btn" data-act="closeModal">Cancel</button><button class="btn pri" data-act="saveClient">Save</button></div>`;
  } else if (kind === 'addpc') {
    html = `<h3 class="serif">Add another PC</h3>
      <p>Each Windows PC is checked by running this app on it. The easy way at a client's site:</p>
      <div class="steps" style="gap:12px"><div><span>01</span><span>Copy the whole Security Audit folder to a USB stick.</span></div><div><span>02</span><span>On each PC, run Security Audit.exe from the stick and press Run scan.</span></div><div><span>03</span><span>Results collect in the stick's Audit data folder and show up here as extra devices.</span></div></div>
      <p>Got a results file some other way? Import it.</p>
      <div class="actions"><button class="btn" data-act="closeModal">Close</button><button class="btn" data-act="openData">Open Audit data folder</button><button class="btn pri" data-act="import">Import results file</button></div>`;
  }
  $('modal').innerHTML = html;
  $('veil').classList.add('on');
  const first = $('modal').querySelector('input');
  if (first) first.focus();
}
const closeModal = () => $('veil').classList.remove('on');

/* ------------------------------------------------------------ guide --- */
const GUIDE = [
  {key: 'client', title: 'Name who you\'re auditing', text: 'Press here and type who the audit is for. Their domain and email addresses are optional. Only scan networks you own or have permission to check.',
    target: () => $('auditing'), done: () => !!M.client.name},
  {key: 'scan', title: 'Run the scan', text: 'Press Run scan. It takes a minute or two. Nothing on the PC or network is changed.', page: 'overview',
    target: () => $('scanBtn'), done: () => M.has_scan},
  {key: 'score', title: 'Here\'s the score', text: 'Higher is safer. Critical items keep it under 75 until they\'re fixed. Below it, the top risks are listed in order.', page: 'overview',
    target: () => $('scoreCard'), done: () => false, next: 'Next'},
  {key: 'findings', title: 'See how to fix each one', text: 'Open Findings. Each one explains why it matters and gives the steps. Press Mark as fixed when it\'s done.',
    target: () => $('nav-findings'), done: () => page === 'findings'},
  {key: 'fix', title: 'Mark things off as you go', text: 'After fixing something, press Mark as fixed. Run the scan again later to confirm it\'s really gone.', page: 'findings',
    target: () => $('fixBtn'), done: () => false, next: 'Next'},
  {key: 'report', title: 'Export the client report', text: 'Open Reports, pick the kind of report, and press Export PDF. It saves the PDF and opens it.',
    target: () => page === 'reports' ? $('pdfBtn') : $('nav-reports'), done: () => !!(M.guide_step === 'pdf'), next: 'Finish'},
];
let guideOn = false;
let guideSkip = new Set();
function guideStep() { return GUIDE.find(s => !guideSkip.has(s.key) && !s.done()); }
function guideTick() {
  const ring = $('ring'), bub = $('bubble');
  if (!guideOn || !M) { ring.style.display = 'none'; bub.style.display = 'none'; return; }
  const step = guideStep();
  if (!step) { guideFinish(); return; }
  const n = GUIDE.indexOf(step) + 1;
  bub.innerHTML = `<div class="n mono">Step ${n} of ${GUIDE.length}</div><div class="h">${step.title}</div><div class="b">${scan && step.key === 'scan' ? 'Scanning now. The bar shows what it\'s checking.' : step.text}</div>
    <div class="bt"><button class="q" data-guide="hide">Hide guide</button>${step.next ? `<button class="go" data-guide="next">${step.next}</button>` : ''}</div>`;
  const t = step.target();
  bub.style.display = 'flex';
  const W = window.innerWidth, H = window.innerHeight, bw = 340, bh = bub.offsetHeight;
  if (t && t.offsetParent) {
    const r = t.getBoundingClientRect();
    ring.style.display = 'block';
    Object.assign(ring.style, {left: `${r.left - 6}px`, top: `${r.top - 6}px`, width: `${r.width + 12}px`, height: `${r.height + 12}px`});
    let x = r.left, y = r.bottom + 16;
    if (r.left < 300) { x = r.right + 18; y = Math.max(12, r.top - 10); }           // sidebar: to the right
    else if (y + bh > H - 10) { y = r.top - bh - 16; }
    if (x + bw > W - 12) x = W - bw - 12;
    if (y + bh > H - 12) y = H - bh - 12;   // keep it on screen
    if (y < 10) y = 10;
    bub.style.left = `${x}px`; bub.style.top = `${y}px`;
  } else {
    ring.style.display = 'none';
    bub.style.left = `${W - bw - 30}px`; bub.style.top = '90px';
  }
}
function guideFinish() {
  guideOn = false;
  guideTick();
  api && api.guide('done');
}
setInterval(guideTick, 500);

/* ----------------------------------------------------------- events --- */
document.addEventListener('click', (e) => {
  const el = e.target.closest('[data-go],[data-act],[data-tab],[data-device],[data-account],[data-finding],[data-select-finding],[data-close],[data-fix],[data-inreport],[data-report],[data-check],[data-switch],[data-guide]');
  if (!el) return;
  const d = el.dataset;
  if (d.guide === 'hide') return guideFinish();
  if (d.guide === 'next') { const s = guideStep(); if (s) { if (s.key === 'report') return guideFinish(); guideSkip.add(s.key); const nx = guideStep(); if (nx && nx.page) go(nx.page); } return guideTick(); }
  if (d.go) return go(d.go);
  if (d.tab) { const [p, k] = d.tab.split(':'); tab[p] = k; return render(); }
  if (d.device) { if (d.goto) return go('devices', {device: d.device}); sel.device = sel.device === d.device ? null : d.device; return render(); }
  if (d.account) { sel.account = sel.account === d.account ? null : d.account; return render(); }
  if (d.finding) { tab.findings = 'all'; const f = M.findings.find(x => x.id === d.finding); if (f && f.fixed) tab.findings = 'fixed'; return go('findings', {finding: d.finding}); }
  if (d.selectFinding) { sel.finding = d.selectFinding; return render(); }
  if (d.close) { sel[d.close] = null; return render(); }
  if (d.fix) { const f = M.findings.find(x => x.id === d.fix); return api.markFixed(d.fix, !(f && f.fixed)); }
  if (d.inreport) { const f = M.findings.find(x => x.id === d.inreport); return api.setInReport(d.inreport, !(f && f.in_report)); }
  if (d.report) { sel.report = d.report; return render(); }
  if (d.check) { const ck = M.client.checklist || {}; return api.setChecklist(d.check, !ck[d.check]); }
  if (d.switch) { closeModal(); return api.switchClient(d.switch); }
  switch (d.act) {
    case 'scan': justDone = ''; return api.runScan();
    case 'pentest': justDone = ''; return api.runPentest();
    case 'pentestConsent': return api.pentestConsent();
    case 'outside': return api.checkOutside();
    case 'breaches': if (!(M.client.emails || []).length) return openModal('client'); return api.checkBreaches();
    case 'client': return openModal('client');
    case 'addpc': return openModal('addpc');
    case 'closeModal': return closeModal();
    case 'addEmail': return addEmail();
    case 'dropEmail': { const row = el.closest('.em'); if (row.parentElement.children.length > 1) row.remove(); else row.querySelector('input').value = ''; return; }
    case 'saveClient': {
      const name = $('f-name').value.trim();
      if (!name) { $('f-name').focus(); return; }
      api.saveClient(JSON.stringify({name, email_domain: $('f-domain').value.trim(), business: $('f-business').value.trim(),
        emails: [...$('f-emails').querySelectorAll('input')].flatMap(i => i.value.split(/[\s,;]+/)).map(s => s.trim()).filter(s => s.includes('@'))}));
      return closeModal();
    }
    case 'pdf': return api.exportPdf(sel.report);
    case 'reportsFolder': return api.openFolder('reports');
    case 'openData': return api.openFolder('data');
    case 'import': closeModal(); return api.importScan();
  }
});
$('auditing').addEventListener('click', () => openModal('client'));
$('guideBtn').addEventListener('click', () => { guideSkip = new Set(); guideOn = true; api.guide('restart'); guideTick(); });
$('folderBtn').addEventListener('click', () => api.openFolder('data'));
$('openVaultBtn').addEventListener('click', () => api.openVault());
$('veil').addEventListener('click', (e) => { if (e.target.id === 'veil') closeModal(); });
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') closeModal();
  if (e.key === 'Enter' && e.target.closest && e.target.closest('.em')) { e.preventDefault(); addEmail(); }
});
window.addEventListener('resize', guideTick);

function toast(msg) {
  const t = document.createElement('div');
  t.className = 'toast';
  t.textContent = msg;
  document.body.appendChild(t);
  setTimeout(() => t.remove(), 4200);
}

function setModel(json) {
  const first = !M;
  M = JSON.parse(json);
  render();
  if (first && !M.guide_done) { guideOn = true; }
  guideTick();
}

/* ---------------------------------------------------------- updates --- */
/* Kept apart from scanning: this only asks for the newest version number, and installs it when Update now is pressed. */
function showUpdate(json) {
  const u = JSON.parse(json), box = $('update');
  box.hidden = !u.text;
  box.innerHTML = u.text ? `<span>${esc(u.text)}</span>${u.later ? `<button class="btn small" id="updLater">${esc(u.later)}</button>` : ''}${u.go ? `<button class="btn small pri" id="updGo">${esc(u.go)}</button>` : ''}` : '';
  if (u.later) $('updLater').onclick = () => { box.hidden = true; };
  if (u.go) $('updGo').onclick = () => updates.updateNow();
  if (u.text && !updateShown) $('main').scrollTop = 0;
  updateShown = !!u.text;
}
let updates = null, updateShown = false;

/* ----------------------------------------------------------- start --- */
$('logo').innerHTML = logo();
$('wave').innerHTML = wave();
window.__demo = (json) => setModel(json);   // used by tests without Python
if (window.qt && window.QWebChannel) {
  new QWebChannel(qt.webChannelTransport, (ch) => {
    api = ch.objects.bridge;
    api.modelChanged.connect(setModel);
    api.progress.connect((text, pct) => { scan = pct >= 0 ? {text, pct} : null; render(); });
    api.finished.connect((msg) => { scan = null; justDone = msg; render(); setTimeout(() => { justDone = ''; if (page === 'overview') render(); }, 12000); });
    api.toast.connect(toast);
    api.getModel(setModel);
    updates = ch.objects.updates;
    updates.changed.connect(showUpdate);
    updates.pressGo.connect(() => $('updGo').click());
    $('updateBtn').onclick = () => { updateShown = false; updates.check(); };
    updates.opened();
  });
}

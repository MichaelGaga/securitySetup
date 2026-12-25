/* Vault screens. Talks to Python through Qt's web channel (api). In --shots mode a demo
   model fills the screens so each can be drawn without a real vault. */
'use strict';

let api = null;              // the Python bridge
let S = {};                 // last state() from Python
let DEMO = false;           // shots mode: render from demo data, no bridge
let cache = [];             // logins in memory while open
let sel = null;             // selected login id
let reveal = {};            // which passwords are shown in the detail pane
let page = 'passwords';     // current vault sub-page
let gen = {length: 20, lower: true, upper: true, digits: true, symbols: true};

const root = () => document.getElementById('root');
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
const host = (u) => { try { return new URL(/:\/\//.test(u) ? u : 'https://' + u).hostname.replace(/^www\./, ''); } catch (e) { return u || ''; } };

const ICONS = {
  shield: '<path d="M12 3l8 3v6c0 5-3.4 8.3-8 9-4.6-.7-8-4-8-9V6l8-3z"/>',
  key: '<circle cx="8" cy="15" r="4"/><path d="M11 13l9-9M18 6l2 2M15 7l2 2"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  copy: '<rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h10"/>',
  eye: '<path d="M1.5 12S5 5 12 5s10.5 7 10.5 7-3.5 7-10.5 7S1.5 12 1.5 12z"/><circle cx="12" cy="12" r="3"/>',
  eyeoff: '<path d="M3 3l18 18M10.5 6.2A10 10 0 0 1 12 6c7 0 10.5 6 10.5 6a17 17 0 0 1-3.6 4M6.3 7.8A17 17 0 0 0 1.5 12S5 18 12 18a10 10 0 0 0 3.3-.6"/><path d="M9.5 10.5a3 3 0 0 0 4 4"/>',
  edit: '<path d="M4 20h4L19 9l-4-4L4 16v4z"/><path d="M14.5 5.5l4 4"/>',
  trash: '<path d="M4 7h16M9 7V4h6v3M6 7l1 14h10l1-14"/>',
  device: '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/>',
  laptop: '<rect x="4" y="5" width="16" height="10" rx="1.5"/><path d="M2 19h20"/>',
  cloud: '<path d="M7 18a4 4 0 0 1 0-8 5 5 0 0 1 9.6-1.3A3.5 3.5 0 0 1 18 18H7z"/>',
  chip: '<rect x="6" y="6" width="12" height="12" rx="1.5"/><path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4"/>',
  gen: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
  search: '<circle cx="11" cy="11" r="7"/><path d="M20 20l-4-4"/>',
  go: '<path d="M9 6l6 6-6 6"/>',
  check: '<path d="M4 12l5 5L20 6"/>',
  warn: '<path d="M12 3l10 18H2L12 3z"/><path d="M12 10v4M12 18h.01"/>',
  lock: '<rect x="4" y="10" width="16" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/>',
  plus2: '<path d="M12 5v14M5 12h14"/>',
  back: '<path d="M15 6l-6 6 6 6"/>',
};
const svg = (name, cls = 'ic') => `<svg class="${cls}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICONS[name] || ''}</svg>`;
const MARK = `<svg class="mark" viewBox="0 0 48 48" fill="none" aria-hidden="true"><path d="M24 4l16 6v11c0 10-6.8 16.6-16 18-9.2-1.4-16-8-16-18V10l16-6z" fill="#1550e8"/><path d="M17 24l5 5 10-11" stroke="#fff" stroke-width="3.2" stroke-linecap="round" stroke-linejoin="round"/></svg>`;

function toast(msg) {
  const t = document.getElementById('toast');
  t.textContent = msg; t.hidden = false;
  clearTimeout(toast._t); toast._t = setTimeout(() => t.hidden = true, 1800);
}

/* ---- talking to Python ------------------------------------------------ */
function call(method, arg, cb) {
  if (DEMO) { return demoCall(method, arg, cb); }
  if (arg === undefined) api[method]((r) => cb && cb(JSON.parse(r)));
  else api[method](arg, (r) => cb && cb(JSON.parse(r)));
}

/* Canned answers so the real screens are clickable in a plain browser (no Python). */
function demoCall(method, arg, cb) {
  const rand = () => { const a = 'abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%&*'; let s = ''; for (let i = 0; i < gen.length; i++) s += a[Math.floor(Math.random() * a.length)]; return s; };
  const CODE = 'K7PM-4QX9-2WVB-8HRC-5NTD-6YFG-3JKL-9ZQW';
  const R = {
    createVault: {ok: true, recovery: CODE}, unlock: {ok: true}, lock: {ok: true},
    logins: {ok: true, logins: DEMO_DATA.logins}, saveLogin: {ok: true, id: 'new'}, deleteLogin: {ok: true},
    generate: {ok: true, password: rand()}, copy: {ok: true},
    devices: {ok: true, devices: DEMO_DATA.devices}, removeDevice: {ok: true}, rotateRecovery: {ok: true, recovery: CODE},
    pending: {ok: true, requests: [{req_id: 'r1', name: "Mike's laptop", fingerprint: 'KP7M-9QX2-4VBN'}]},
    approve: {ok: true, vaultCode: 'T4HM-8KPQ-2WZX'},
    startJoin: {ok: true, fingerprint: 'KP7M-9QX2-4VBN'}, finishJoin: {ok: true},
    recoveryPreview: {ok: true, devices: ["Mike's studio PC", "Mike's laptop"]}, recover: {ok: true},
    chooseFolder: {ok: true, path: 'C:\\Users\\Mike\\Google Drive\\Vault'}, openSyncFolder: {ok: true}, openVault: {ok: true},
  };
  if (cb) setTimeout(() => cb(R[method] || {ok: true}), 10);
}

function refresh() {
  call('state', undefined, (st) => { S = st; route(st.screen); });
}

function route(screen) {
  if (screen === 'welcome') return renderWelcome();
  if (screen === 'unlock') return renderUnlock();
  if (screen === 'vault') { loadLogins(() => renderShell()); return; }
  renderWelcome();
}

/* ---- welcome / first run ---------------------------------------------- */
function renderWelcome() {
  root().innerHTML = `<div class="full"><div class="panel">
    <div class="logo">${MARK}<div><div class="name serif">Vault</div><div class="tag mono">Part of Security Audit</div></div></div>
    <h1 class="title">Your passwords, locked to this&nbsp;PC.</h1>
    <p class="lede">Vault keeps your logins in one scrambled file in your Google Drive. It opens only with your password on a PC you've set up, so a copy of the file alone is useless to anyone else.</p>
    <div class="choices">
      <button class="choice" data-go="create">${svg('plus', 'ic')}<div><div class="t">Start a new vault</div><div class="d">You're setting this up for the first time.</div></div></button>
      <button class="choice" data-go="join">${svg('device', 'ic')}<div><div class="t">Add this PC to a vault I already have</div><div class="d">You've set Vault up on another PC and want this one in too.</div></div></button>
      <button class="choice" data-go="recover">${svg('key', 'ic')}<div><div class="t">I've lost all my PCs</div><div class="d">Open it again with your printed recovery key.</div></div></button>
    </div>
  </div></div>`;
}

/* ---- create a new vault ----------------------------------------------- */
function renderCreate() {
  root().innerHTML = formShell('Start a new vault',
    'Pick a strong password you\'ll remember. There\'s no way to reset it, but your recovery key can always get you back in.', `
    <div id="err"></div>
    ${field('device_name', 'A name for this PC', 'e.g. Mike\'s studio PC', deviceGuess())}
    ${field('password', 'Vault password', '', '', 'password')}
    ${field('password2', 'Type it again', '', '', 'password')}
    <label class="f"><span class="lab">Where to keep the vault file</span>
      <div class="row"><input id="sync_dir" placeholder="Your Google Drive folder" readonly><button class="btn" id="pick" type="button">Choose…</button></div>
      <p class="hint">Point this at a folder Google Drive syncs, and your other PCs see the same vault.</p></label>
    ${driveNote()}<div id="drivewarn"></div>
    <div class="btns"><button class="btn pri" id="go">Create vault</button><button class="btn" data-go="welcome">Back</button></div>`);
  wirePick();
  byId('go').onclick = () => {
    const pw = val('password'), pw2 = val('password2');
    if (val('device_name').trim().length < 2) return showErr('Give this PC a name.');
    if (pw.length < 8) return showErr('Use a password of at least 8 characters.');
    if (pw !== pw2) return showErr('The two passwords don\'t match.');
    if (!val('sync_dir')) return showErr('Choose the folder for the vault file.');
    call('createVault', JSON.stringify({password: pw, device_name: val('device_name'), sync_dir: val('sync_dir')}), (r) => {
      if (!r.ok) return showErr(r.error);
      renderRecovery(r.recovery, 'vault');
    });
  };
}

/* ---- show the recovery key once --------------------------------------- */
function renderRecovery(code, next) {
  root().innerHTML = formShell('Save your recovery key',
    'This is the only way back in if you lose every PC. Write it on paper and keep it somewhere safe. It\'s shown once and never again.', `
    <div class="codebox">${esc(code)}</div>
    <div class="note">${svg('warn')}<div>Don't save this in the vault or anywhere online. Paper in a drawer beats a screenshot.</div></div>
    <label class="tog"><input type="checkbox" id="saved"> I've written it down</label>
    <div class="btns" style="margin-top:16px"><button class="btn pri" id="done" disabled>Done</button><button class="btn" id="copy">Copy</button></div>`);
  byId('saved').onchange = (e) => byId('done').disabled = !e.target.checked;
  byId('copy').onclick = () => { call('copy', code, () => {}); toast('Copied — now write it down and clear your clipboard'); };
  byId('done').onclick = () => { if (next === 'vault') { page = 'passwords'; loadLogins(renderShell); } else refresh(); };
}

/* ---- unlock ----------------------------------------------------------- */
function renderUnlock() {
  root().innerHTML = formShell('Welcome back',
    `Unlock the vault on ${esc(S.device_name || 'this PC')}.`, `
    <div id="err"></div>
    ${field('password', 'Vault password', '', '', 'password')}
    <div class="btns"><button class="btn pri" id="go">Unlock</button></div>
    <p class="hint" style="margin-top:18px">Lost this password? <button class="link" data-go="recover">Use your recovery key</button></p>`);
  const submit = () => call('unlock', val('password'), (r) => {
    if (r.ok) { page = 'passwords'; loadLogins(renderShell); return; }
    if (r.needsRecovery) return renderRecover(r.error);
    showErr(r.error);
  });
  byId('go').onclick = submit;
  byId('password').onkeydown = (e) => { if (e.key === 'Enter') submit(); };
  setTimeout(() => byId('password') && byId('password').focus(), 50);
}

/* ---- the main vault shell --------------------------------------------- */
function renderShell() {
  const chipS = S.chip || '';
  const chip = chipS === 'chip'
    ? `<div class="chip">${svg('chip')}<div>This PC's security chip is guarding your vault.</div></div>`
    : chipS === 'windows'
    ? `<div class="chip">${svg('shield')}<div>Windows is guarding your vault on this PC (no security chip found).</div></div>`
    : chipS === 'plain'
    ? `<div class="chip warn">${svg('warn')}<div>Your vault key is in a plain file (test build only).</div></div>`
    : `<div class="chip warn">${svg('warn')}<div>Vault couldn't check how this PC is protected.</div></div>`;
  const nav = [['passwords', 'key', 'Passwords'], ['generator', 'gen', 'Generator'],
               ['devices', 'device', 'Devices'], ['sync', 'cloud', 'Sync'], ['security', 'shield', 'Security']];
  root().innerHTML = `
    <nav class="side">
      <div class="brand">${MARK}<div><div class="name serif">Vault</div><div class="tag mono">${esc(S.device_name || '')}</div></div></div>
      ${nav.map(([id, ic, label]) => `<button class="nav ${id === page ? 'on' : ''}" data-page="${id}">${svg(ic)}<span>${label}</span></button>`).join('')}
      <button class="nav" data-page="lock" style="margin-top:4px">${svg('lock')}<span>Lock</span></button>
      <div class="side-foot">${chip}</div>
    </nav>
    <main id="main"></main>`;
  renderPage();
}

function renderPage() {
  const m = byId('main'); if (!m) return;
  if (page === 'passwords') return renderPasswords(m);
  if (page === 'generator') return renderGenerator(m);
  if (page === 'devices') return renderDevices(m);
  if (page === 'sync') return renderSync(m);
  if (page === 'security') return renderSecurity(m);
}

/* ---- passwords -------------------------------------------------------- */
function loadLogins(then) {
  if (DEMO) { cache = DEMO_DATA.logins.slice(); return then && then(); }
  call('logins', undefined, (r) => { cache = r.ok ? r.logins : []; then && then(); });
}

function renderPasswords(m, q = '') {
  const items = cache.filter(x => !q || (x.name + ' ' + (x.username || '') + ' ' + (x.url || '')).toLowerCase().includes(q.toLowerCase()));
  const cur = cache.find(x => x.id === sel);
  m.innerHTML = `
    <div class="head"><div><h1>Passwords</h1><p>${cache.length} saved on this vault.</p></div>
      <div class="btns"><button class="btn pri" id="add">${svg('plus')}<span>Add login</span></button></div></div>
    <div class="search">${svg('search')}<input id="q" placeholder="Search by site or username" value="${esc(q)}"></div>
    <div class="split">
      <div class="list">${items.length ? items.map(rowHtml).join('') :
        `<div class="empty"><div class="big">${q ? 'Nothing matches' : 'No logins yet'}</div>${q ? 'Try another word.' : 'Add your first login to get started.'}</div>`}</div>
      ${cur ? detailHtml(cur) : ''}
    </div>`;
  byId('q').oninput = (e) => renderPasswords(m, e.target.value);
  byId('add').onclick = () => editModal(null);
  m.querySelectorAll('.item').forEach(b => b.onclick = () => { sel = b.dataset.id; reveal = {}; renderPasswords(m, q); });
  wireDetail(m, cur);
}
function rowHtml(x) {
  return `<button class="item ${x.id === sel ? 'on' : ''}" data-id="${esc(x.id)}">
    <span class="fav">${esc((x.name || '?')[0])}</span>
    <span><span class="nm">${esc(x.name)}</span><span class="un">${esc(x.username || host(x.url) || '—')}</span></span>
    ${svg('go', 'go')}</button>`;
}
function detailHtml(x) {
  const shown = reveal[x.id];
  return `<div class="detail">
    <div style="display:flex;gap:14px;align-items:center"><span class="fav" style="width:46px;height:46px;flex:0 0 46px;font-size:20px">${esc((x.name || '?')[0])}</span><h3>${esc(x.name)}</h3></div>
    ${x.url ? kv('Website', `<span class="txt">${esc(x.url)}</span>`) : ''}
    ${kv('Username', `<span class="txt">${esc(x.username || '—')}</span>` + iconbtn('copy', 'c-user'))}
    ${kv('Password', `<span class="txt pw">${shown ? esc(x.password || '') : '••••••••••••'}</span>` + iconbtn(shown ? 'eyeoff' : 'eye', 'c-eye') + iconbtn('copy', 'c-pw'))}
    ${x.notes ? kv('Notes', `<span class="txt">${esc(x.notes)}</span>`) : ''}
    ${kv('Updated', esc((x.updated_at || '').replace('T', ' ')))}
    <div class="btns" style="margin-top:6px"><button class="btn sm" id="d-edit">${svg('edit')}<span>Edit</span></button><button class="btn sm danger" id="d-del">${svg('trash')}<span>Delete</span></button></div>
  </div>`;
}
function kv(k, v) { return `<div class="kv"><div class="k">${k}</div><div class="v">${v}</div></div>`; }
function iconbtn(ic, id) { return `<button class="iconbtn" data-act="${id}">${svg(ic)}</button>`; }
function wireDetail(m, cur) {
  if (!cur) return;
  const copy = (t) => { call('copy', t, () => {}); toast('Copied'); };
  const q = (s) => m.querySelector(s);
  q('[data-act=c-user]') && (q('[data-act=c-user]').onclick = () => copy(cur.username || ''));
  q('[data-act=c-pw]') && (q('[data-act=c-pw]').onclick = () => copy(cur.password || ''));
  q('[data-act=c-eye]') && (q('[data-act=c-eye]').onclick = () => { reveal[cur.id] = !reveal[cur.id]; renderPasswords(m, byId('q').value); });
  byId('d-edit').onclick = () => editModal(cur);
  byId('d-del').onclick = () => {
    call('deleteLogin', cur.id, (r) => { if (!r.ok) return toast(r.error); sel = null; loadLogins(() => renderPage()); });
  };
}

function editModal(x) {
  const e = x || {name: '', username: '', password: '', url: '', notes: ''};
  openModal(`${x ? 'Edit login' : 'Add login'}`, `
    ${field('m_name', 'Name', 'e.g. Gmail', e.name)}
    ${field('m_url', 'Website', 'example.com', e.url)}
    ${field('m_user', 'Username or email', '', e.username)}
    <label class="f"><span class="lab">Password</span>
      <div class="row"><input id="m_pw" type="text" value="${esc(e.password)}"><button class="btn" id="m_gen" type="button">${svg('gen')}<span>Generate</span></button></div></label>
    <label class="f"><span class="lab">Notes</span><textarea id="m_notes">${esc(e.notes || '')}</textarea></label>
    <div class="btns"><button class="btn pri" id="m_save">Save</button><button class="btn" id="m_cancel">Cancel</button></div>`);
  byId('m_gen').onclick = () => call('generate', JSON.stringify(gen), (r) => r.ok && (byId('m_pw').value = r.password));
  byId('m_cancel').onclick = closeModal;
  byId('m_save').onclick = () => {
    if (!val('m_name').trim()) return toast('Give it a name.');
    const item = {id: x ? x.id : '', name: val('m_name'), url: val('m_url'), username: val('m_user'), password: val('m_pw'), notes: val('m_notes')};
    if (DEMO) { closeModal(); return; }
    call('saveLogin', JSON.stringify(item), (r) => { if (!r.ok) return toast(r.error); sel = r.id; closeModal(); loadLogins(() => renderPage()); });
  };
}

/* ---- generator -------------------------------------------------------- */
function renderGenerator(m) {
  m.innerHTML = `<div class="head"><div><h1>Generator</h1><p>Make a strong password to use anywhere.</p></div></div>
    <div class="gen">
      <div class="out"><span class="val" id="gval">${esc(DEMO ? DEMO_DATA.gen : "")}</span>
        <button class="iconbtn" id="gnew" title="New">${svg('gen')}</button>
        <button class="iconbtn" id="gcopy" title="Copy">${svg('copy')}</button></div>
      <div class="slider"><span class="lab mono" style="color:var(--blue)">Length</span>
        <input type="range" id="glen" min="8" max="48" value="${gen.length}"><span class="num" id="gnum">${gen.length}</span></div>
      <div class="toggles">
        ${tog('upper', 'A-Z')}${tog('lower', 'a-z')}${tog('digits', '0-9')}${tog('symbols', '!@#$')}
      </div>
    </div>`;
  const redo = () => { call('generate', JSON.stringify(gen), (r) => r.ok && (byId('gval').textContent = r.password)); };
  byId('glen').oninput = (e) => { gen.length = +e.target.value; byId('gnum').textContent = gen.length; redo(); };
  m.querySelectorAll('[data-tog]').forEach(c => c.onchange = (e) => { gen[e.target.dataset.tog] = e.target.checked; redo(); });
  byId('gnew').onclick = redo;
  byId('gcopy').onclick = () => { call('copy', byId('gval').textContent, () => {}); toast('Copied'); };
  redo();
}
function tog(k, label) { return `<label class="tog"><input type="checkbox" data-tog="${k}" ${gen[k] ? 'checked' : ''}> ${label}</label>`; }

/* ---- devices ---------------------------------------------------------- */
function renderDevices(m) {
  const load = (list) => {
    m.innerHTML = `<div class="head"><div><h1>Devices</h1><p>PCs that can open this vault.</p></div>
      <div class="btns"><button class="btn pri" id="pending">Approve a new PC</button></div></div>
      <div class="maxw">${list.map(d => `<div class="card">${svg('laptop')}<div class="grow"><div class="t">${esc(d.name)}</div><div class="s">${d.this ? 'This PC' : 'Can open the vault'}</div></div>
        ${d.this ? '<span class="tag-this">This PC</span>' : `<button class="btn sm danger" data-rm="${esc(d.id)}">Remove</button>`}</div>`).join('')}
      <div class="note" style="margin-top:14px">${svg('shield')}<div>Removing a PC changes the vault's key, so it can't open anything you save from then on. A copy it already had still opens, so change the passwords that matter.</div></div></div>`;
    m.querySelectorAll('[data-rm]').forEach(b => b.onclick = () => {
      if (DEMO) return;
      call('removeDevice', b.dataset.rm, (r) => { if (!r.ok) return toast(r.error); call('devices', undefined, (x) => load(x.devices)); });
    });
    byId('pending').onclick = () => approveModal();
  };
  if (DEMO) return load(DEMO_DATA.devices);
  call('devices', undefined, (r) => load(r.ok ? r.devices : []));
}
function approveModal() {
  call('pending', undefined, (r) => {
    const reqs = (r && r.requests) || [];
    openModal('Approve a new PC', reqs.length ? `
      <p class="hint" style="margin-bottom:16px">On the new PC, check the code below matches what it shows, then approve it.</p>
      ${reqs.map(q => `<div class="card"><div class="grow"><div class="t">${esc(q.name)}</div><div class="fp">${esc(q.fingerprint)}</div></div>
        <button class="btn pri sm" data-ap="${esc(q.req_id)}">Codes match — approve</button></div>`).join('')}
      <div class="btns" style="margin-top:8px"><button class="btn" id="m_cancel">Close</button></div>` : `
      <p class="lede">No PC is waiting. On the other PC, choose "Add this PC to a vault I already have", and it'll show up here.</p>
      <div class="btns"><button class="btn" id="m_cancel">Close</button></div>`);
    byId('m_cancel').onclick = closeModal;
    document.querySelectorAll('[data-ap]').forEach(b => b.onclick = () => call('approve', b.dataset.ap, (x) => {
      if (!x.ok) return toast(x.error);
      openModal('Read this code to the new PC', `
        <p class="hint" style="margin-bottom:14px">Type this on the new PC to finish. It proves both PCs see the same vault.</p>
        <div class="codebox">${esc(x.vaultCode)}</div>
        <div class="btns"><button class="btn pri" id="m_cancel">Done</button></div>`);
      byId('m_cancel').onclick = closeModal;
    }));
  });
}

/* ---- sync ------------------------------------------------------------- */
function renderSync(m) {
  m.innerHTML = `<div class="head"><div><h1>Sync</h1><p>Your vault file lives in a synced folder.</p></div></div>
    <div class="maxw">
      <div class="card">${svg('cloud')}<div class="grow"><div class="t">Vault folder</div><div class="s">${esc(S.sync_dir || (DEMO ? DEMO_DATA.sync : '—'))}</div></div>
        <button class="btn sm" id="openf">Open folder</button></div>
      <div class="note good">${svg('check')}<div>Google Drive for Desktop syncs this folder to your other PCs. There's no Google sign-in for Vault to set up — the file just travels with the folder.</div></div>
      <div class="note">${svg('shield')}<div>The file is scrambled. Anyone who gets a copy, Google included, sees only random bytes without your password on an approved PC.</div></div>
    </div>`;
  byId('openf').onclick = () => call('openSyncFolder', undefined, () => {});
}

/* ---- security --------------------------------------------------------- */
function renderSecurity(m) {
  const chipS = S.chip || (DEMO ? 'chip' : '');
  const chipLine = chipS === 'chip' ? 'Your PC\'s security chip (TPM) is holding this PC\'s secret.'
    : chipS === 'windows' ? 'Windows is protecting this PC\'s secret (no security chip found).'
    : chipS === 'plain' ? 'No hardware protection on this PC, so the key sits in a plain file (test build only).'
    : 'Vault couldn\'t check how this PC is protected.';
  m.innerHTML = `<div class="head"><div><h1>Security</h1><p>How this vault is protected.</p></div></div>
    <div class="maxw">
      <div class="card">${svg('chip')}<div class="grow"><div class="t">This PC's lock</div><div class="s">${esc(chipLine)}</div></div></div>
      <div class="card">${svg('key')}<div class="grow"><div class="t">Recovery key</div><div class="s">The way back in if you lose every PC.</div></div>
        <button class="btn sm" id="newrec">New recovery key</button></div>
      <div class="note">${svg('warn')}<div>A new recovery key replaces the old one and changes the vault's key. Make one if you think the printed key was seen.</div></div>
    </div>`;
  byId('newrec').onclick = () => {
    openModal('Make a new recovery key?', `<p class="lede">This replaces your current recovery key. The old one stops working.</p>
      <div class="btns"><button class="btn pri" id="y">Make one</button><button class="btn" id="n">Cancel</button></div>`);
    byId('n').onclick = closeModal;
    byId('y').onclick = () => call('rotateRecovery', undefined, (r) => { if (!r.ok) return toast(r.error); renderRecovery(r.recovery, 'back'); });
  };
}

/* ---- join (this PC joining an existing vault) ------------------------- */
function renderJoin() {
  root().innerHTML = formShell('Add this PC to your vault',
    'Point this at the same Google Drive folder as your other PC. This PC will ask to join, and you approve it from the PC that\'s already set up.', `
    <div id="err"></div>
    ${field('device_name', 'A name for this PC', 'e.g. Mike\'s laptop', deviceGuess())}
    <label class="f"><span class="lab">The vault folder</span>
      <div class="row"><input id="sync_dir" placeholder="Your Google Drive folder" readonly><button class="btn" id="pick" type="button">Choose…</button></div></label>
    ${driveNote()}<div id="drivewarn"></div>
    <div class="btns"><button class="btn pri" id="go">Ask to join</button><button class="btn" data-go="welcome">Back</button></div>`);
  wirePick();
  byId('go').onclick = () => {
    if (val('device_name').trim().length < 2) return showErr('Give this PC a name.');
    if (!val('sync_dir')) return showErr('Choose the vault folder.');
    call('startJoin', JSON.stringify({sync_dir: val('sync_dir'), device_name: val('device_name')}), (r) => {
      if (!r.ok) return showErr(r.error);
      joinWait(r.fingerprint);
    });
  };
}
function joinWait(fp) {
  root().innerHTML = formShell('Approve this PC from your other one',
    'On the PC that already has the vault, open Devices, choose "Approve a new PC", and check this code matches.', `
    <div class="fp">${esc(fp)}</div>
    <div class="note good">${svg('check')}<div>Once you approve it there, it'll show a short vault code. Type that code below with your password to finish.</div></div>
    ${field('vault_code', 'Vault code from the other PC', '', '')}
    ${field('password', 'Your vault password', '', '', 'password')}
    <div id="err"></div>
    <div class="btns"><button class="btn pri" id="go">Finish setup</button></div>`);
  byId('go').onclick = () => call('finishJoin', JSON.stringify({password: val('password'), vault_code: val('vault_code')}), (r) => {
    if (!r.ok) return showErr(r.error);
    page = 'passwords'; loadLogins(renderShell);
  });
}

/* ---- recover (lost every PC, or chip wiped) --------------------------- */
function renderRecover(msg) {
  root().innerHTML = formShell('Open with your recovery key',
    msg || 'Enter the recovery key you printed when you set the vault up. We\'ll show you the PCs on the vault so you can check it\'s really yours before this PC trusts it.', `
    <div id="err"></div>
    ${field('key', 'Recovery key', 'XXXXX-XXXXX-XXXXX-…', '')}
    <label class="f"><span class="lab">The vault folder</span>
      <div class="row"><input id="sync_dir" placeholder="Your Google Drive folder" readonly><button class="btn" id="pick" type="button">Choose…</button></div></label>
    ${driveNote()}<div id="drivewarn"></div>
    <div class="btns"><button class="btn pri" id="go">Open vault</button><button class="btn" data-go="welcome">Back</button></div>`);
  wirePick();
  byId('go').onclick = () => {
    if (!val('key').trim()) return showErr('Enter your recovery key.');
    if (!val('sync_dir')) return showErr('Choose the vault folder.');
    call('recoveryPreview', JSON.stringify({sync_dir: val('sync_dir'), key: val('key')}), (r) => {
      if (!r.ok) return showErr(r.error);
      recoverConfirm(r.devices);
    });
  };
}
function recoverConfirm(devices) {
  const key = val('key'), sync = val('sync_dir');
  openModal('Do you recognise these PCs?', `
    <p class="hint" style="margin-bottom:14px">Your recovery key opened a vault listing these PCs. If any look wrong, stop — the file may have been tampered with.</p>
    ${devices.map(n => `<div class="card">${svg('laptop')}<div class="grow"><div class="t">${esc(n)}</div></div></div>`).join('')}
    ${field('r_name', 'A name for THIS PC', 'e.g. New laptop', deviceGuess())}
    ${field('r_pw', 'Set a vault password for this PC', '', '', 'password')}
    <div id="merr"></div>
    <div class="btns"><button class="btn pri" id="y">Yes, set this PC up</button><button class="btn" id="n">Stop</button></div>`);
  byId('n').onclick = closeModal;
  byId('y').onclick = () => {
    if (val('r_pw').length < 8) { byId('merr').innerHTML = `<div class="err">Use a password of at least 8 characters.</div>`; return; }
    call('recover', JSON.stringify({key, sync_dir: sync, device_name: val('r_name'), password: val('r_pw')}), (r) => {
      if (!r.ok) { byId('merr').innerHTML = `<div class="err">${esc(r.error)}</div>`; return; }
      closeModal(); page = 'passwords'; loadLogins(renderShell);
    });
  };
}

/* ---- small helpers ---------------------------------------------------- */
function byId(id) { return document.getElementById(id); }
function val(id) { const e = byId(id); return e ? e.value : ''; }
function field(id, lab, ph, value, type) {
  return `<label class="f"><span class="lab">${lab}</span><input id="${id}" type="${type || 'text'}" placeholder="${esc(ph || '')}" value="${esc(value || '')}"></label>`;
}
function formShell(title, lede, body) {
  return `<div class="full"><div class="panel">
    <div class="logo">${MARK}<div><div class="name serif">Vault</div><div class="tag mono">Part of Security Audit</div></div></div>
    <h1 class="title">${esc(title)}</h1><p class="lede">${lede}</p>${body}</div></div>`;
}
function showErr(msg) { const e = byId('err'); if (e) e.innerHTML = `<div class="err">${esc(msg)}</div>`; }
function deviceGuess() { return (DEMO ? 'Mike\'s studio PC' : ''); }
function driveNote() {
  return `<div class="note">${svg('cloud')}<div>Google Drive for Desktop must be installed and syncing the folder you pick, or your other PCs won't see this vault. Point it at a folder inside your Google Drive.</div></div>`;
}
function wirePick() {
  const b = byId('pick'); if (!b) return;
  b.onclick = () => call('chooseFolder', undefined, (r) => {
    if (!r.ok || !r.path) return;
    byId('sync_dir').value = r.path;
    const warn = byId('drivewarn');
    if (warn) warn.innerHTML = /drive/i.test(r.path) ? '' :
      `<div class="note" style="margin-top:10px">${svg('warn')}<div>That folder doesn't look like a Google Drive folder. If it isn't the one Drive syncs, your other PCs won't see the vault.</div></div>`;
  });
}
function openModal(title, body) {
  let v = document.getElementById('veil');
  if (!v) { v = document.createElement('div'); v.id = 'veil'; v.className = 'veil'; document.body.appendChild(v); }
  v.innerHTML = `<div class="modal"><h2>${esc(title)}</h2>${body}</div>`;
  v.onclick = (e) => { if (e.target.id === 'veil') closeModal(); };
}
function closeModal() { const v = document.getElementById('veil'); if (v) v.remove(); }

document.addEventListener('click', (e) => {
  const g = e.target.closest('[data-go]'); if (g) handleGo(g.dataset.go);
  const n = e.target.closest('[data-page]'); if (n) { const p = n.dataset.page; if (p === 'lock') { if (!DEMO) call('lock', undefined, refresh); } else { page = p; sel = null; document.querySelectorAll('.nav').forEach(b => b.classList.toggle('on', b.dataset.page === page)); renderPage(); } }
});
function handleGo(where) {
  if (where === 'welcome') return renderWelcome();
  if (where === 'create') return renderCreate();
  if (where === 'join') return renderJoin();
  if (where === 'recover') return renderRecover();
}

/* ---- shots mode: draw a named screen with demo data ------------------- */
const DEMO_DATA = {
  sync: 'C:\\Users\\Mike\\Google Drive\\Vault',
  gen: 'r7$Kp2mWqz!9Lx4Bv0T',
  logins: [
    {id: '1', name: 'Gmail', username: 'mikesmoddingworkshop@gmail.com', url: 'mail.google.com', password: 'r7$Kp2mWqz!9Lx4', notes: 'Main account', updated_at: '2026-12-24T09:12'},
    {id: '2', name: 'GitHub', username: 'MichaelGaga', url: 'github.com', password: 'Qv8!zN3dLp#2xK', notes: '', updated_at: '2026-12-20T14:03'},
    {id: '3', name: 'YouTube Studio', username: 'mikesmoddingworkshop', url: 'studio.youtube.com', password: 'Tm5#qWp9!vZ2', notes: '', updated_at: '2026-12-18T08:40'},
    {id: '4', name: 'Render', username: 'mike@mmw.dev', url: 'render.com', password: 'Bn2$kLq8!wX5', notes: 'Hosting', updated_at: '2026-12-11T19:55'},
    {id: '5', name: 'Namecheap', username: 'mikesmodding', url: 'namecheap.com', password: 'Zx9!pQ2mLv#7', notes: 'Domains', updated_at: '2026-11-30T11:20'},
  ],
  devices: [{id: 'a', name: 'Mike\'s studio PC', this: true}, {id: 'b', name: 'Mike\'s laptop', this: false}],
};
window.shot = function (name) {
  DEMO = true; S = {device_name: 'Mike\'s studio PC', sync_dir: DEMO_DATA.sync, chip: 'chip', version: '1.2.0'};
  cache = DEMO_DATA.logins.slice();
  closeModal();
  if (name === 'welcome') return renderWelcome();
  if (name === 'create') return renderCreate();
  if (name === 'recovery') return renderRecovery('K7PM-4QX9-2WVB-8HRC-5NTD-6YFG-3JKL-9ZQW', 'back');
  if (name === 'unlock') return renderUnlock();
  if (name === 'join') return renderJoin();
  if (name === 'recover') return renderRecover();
  // vault sub-pages
  page = name === 'detail' ? 'passwords' : name;
  if (name === 'detail') { sel = '1'; reveal = {'1': true}; }
  renderShell();
};

/* ---- boot ------------------------------------------------------------- */
if (window.qt && window.QWebChannel) {
  new QWebChannel(qt.webChannelTransport, (ch) => {
    api = ch.objects.bridge;
    if (api.locked) api.locked.connect(() => { toast('Locked after 5 minutes idle'); refresh(); });
    refresh();
  });
} else {
  // Plain browser (the shareable preview): no Python, so run on demo answers.
  DEMO = true;
  S = {device_name: "Mike's studio PC", sync_dir: DEMO_DATA.sync, chip: 'chip', version: '1.2.0'};
  cache = DEMO_DATA.logins.slice();
  renderWelcome();
}

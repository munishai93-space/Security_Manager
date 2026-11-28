'use strict';
/* Security Manager UI. Safety rules for this file (also enforced by tests):
   - DOM is built with textContent / createElement only (never innerHTML).
   - Nothing is written to localStorage/sessionStorage/cookies/URLs.
   - Revealed secret values live only in a closure + one DOM node and are cleared on timeout,
     hide, navigation, or when the tab is hidden. */

const root = document.getElementById('app');
const state = { user: null };
const ENVS = ['development', 'test', 'staging', 'production'];
const TYPES = ['password', 'database', 'api_key', 'access_token', 'ssh', 'private_key',
  'certificate', 'service_account', 'custom'];
const MULTILINE = new Set(['ssh', 'private_key', 'certificate', 'service_account']);
const UUID = '([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})';

class ApiError extends Error {
  constructor(status, data) { super('api error'); this.status = status; this.data = data; }
}

function h(tag, props = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v === false || v == null) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? '' : String(v));
  }
  for (const c of kids.flat()) if (c != null && c !== false) el.append(c.nodeType ? c : String(c));
  return el;
}
const fmt = (s) => (s ? new Date(s).toLocaleString() : '—');
const toLocalInput = (s) => {
  if (!s) return '';
  const d = new Date(s); const p = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;
};
const toIso = (v) => (v ? new Date(v).toISOString() : null);

function errText(e) {
  if (!(e instanceof ApiError)) return 'Something went wrong.';
  const d = e.data && e.data.detail;
  if (e.status === 429) return 'Too many attempts. Please wait and try again.';
  if (Array.isArray(d)) return d.map((x) => `${x.loc.slice(1).join('.')}: ${x.msg}`).join('; ');
  if (typeof d === 'string') return d;
  return `Request failed (${e.status}).`;
}
const note = (kind, text) => h('div', { class: `msg ${kind}`, role: kind === 'error' ? 'alert' : 'status' }, text);

async function api(method, path, body) {
  const opt = { method, credentials: 'same-origin', headers: {} };
  if (body !== undefined) { opt.headers['Content-Type'] = 'application/json'; opt.body = JSON.stringify(body); }
  const r = await fetch(path, opt);
  let data = null;
  try { data = await r.json(); } catch (_) { /* no body */ }
  if (r.status === 403 && data && data.detail === 'ACCESS DENIED') { showDenied(); throw new ApiError(403, data); }
  if (r.status === 401 && !path.startsWith('/auth/login') && !path.startsWith('/auth/step-up')) {
    state.user = null; clearReveal(); if (location.hash !== '#/login') location.hash = '#/login';
  }
  if (!r.ok) throw new ApiError(r.status, data);
  return data;
}

function showDenied() {
  clearReveal();
  root.replaceChildren(h('main', { class: 'denied' },
    h('h1', {}, 'ACCESS DENIED'),
    h('p', {}, 'This device is not registered, or it has been revoked.'),
    h('p', { class: 'muted' }, 'To register a new device, create an enrollment code on the server and open the '),
    h('a', { href: '/ui/enroll.html' }, 'enrollment page'), '.'));
}

/* ---------- secret reveal handling ---------- */
let revealTick = null;
function clearReveal() {
  if (revealTick) { clearInterval(revealTick); revealTick = null; }
  const box = document.getElementById('reveal-box');
  if (box) box.replaceChildren(h('p', { class: 'muted' }, 'Value hidden.'));
}
document.addEventListener('visibilitychange', () => { if (document.hidden) clearReveal(); });
window.addEventListener('pagehide', clearReveal);

function showValue(box, value, seconds) {
  let left = seconds; let held = value; // `held` is the only JS reference; nulled on clear
  const pre = h('pre', {}, held);
  const timer = h('span', { class: 'muted' }, `Hides in ${left}s`);
  const stop = () => { held = null; clearReveal(); };
  const copy = h('button', { type: 'button', onclick: async () => {
    try { await navigator.clipboard.writeText(held || ''); timer.textContent = 'Copied. Clipboard is cleared when this hides.'; } catch (_) { timer.textContent = 'Copy not available.'; }
  } }, 'Copy');
  box.replaceChildren(h('div', { class: 'reveal' }, h('strong', {}, 'Secret value'), pre,
    h('div', { class: 'row' }, timer, copy, h('button', { type: 'button', onclick: async () => {
      try { await navigator.clipboard.writeText(''); } catch (_) { /* ignore */ } stop();
    } }, 'Hide now'))));
  revealTick = setInterval(async () => {
    left -= 1; timer.textContent = `Hides in ${left}s`;
    if (left <= 0) { try { await navigator.clipboard.writeText(''); } catch (_) { /* ignore */ } stop(); }
  }, 1000);
}

function revealPanel(secret) {
  const box = h('div', { id: 'reveal-box' }, h('p', { class: 'muted' }, 'Value is masked: ••••••••••'));
  const out = h('div');
  async function doReveal() {
    out.replaceChildren();
    try {
      const r = await api('POST', `/secrets/${secret.id}/reveal`);
      showValue(box, r.value, r.reveal_seconds);
    } catch (e) {
      if (e.status === 403 && e.data && e.data.detail === 'step_up_required') return askPassword();
      out.replaceChildren(note('error', e.status === 409 ? 'This secret is revoked.' : errText(e)));
    }
  }
  function askPassword() {
    const pw = h('input', { type: 'password', autocomplete: 'current-password', required: true, id: 'stepup-pw' });
    const form = h('form', { onsubmit: async (ev) => {
      ev.preventDefault();
      try { await api('POST', '/auth/step-up', { password: pw.value }); pw.value = ''; await doReveal(); }
      catch (e) { pw.value = ''; out.replaceChildren(form, note('error', e.status === 401 ? 'Wrong password.' : errText(e))); }
    } }, h('label', { for: 'stepup-pw' }, 'Confirm your password to reveal'), pw,
    h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Confirm and reveal')));
    out.replaceChildren(form); pw.focus();
  }
  return h('div', { class: 'card' }, h('h2', {}, 'Reveal'),
    h('p', { class: 'muted' }, 'Every reveal is audited. The value is shown for 30 seconds, then cleared.'),
    h('button', { class: 'primary', disabled: secret.status !== 'active', onclick: doReveal }, 'Reveal value'),
    out, box);
}

/* ---------- shared widgets ---------- */
function table(headers, rows, empty = 'Nothing here yet.') {
  if (!rows.length) return h('p', { class: 'muted' }, empty);
  return h('div', { class: 'table-wrap' }, h('table', {},
    h('thead', {}, h('tr', {}, headers.map((x) => h('th', { scope: 'col' }, x)))),
    h('tbody', {}, rows.map((r) => h('tr', {}, r.map((c) => h('td', {}, c)))))));
}
const link = (href, text) => h('a', { href }, text);
const badge = (t, cls = '') => h('span', { class: `badge ${cls}` }, t);
function field(label, control, id) {
  control.id = id; return h('div', {}, h('label', { for: id }, label), control);
}
const select = (opts, value, extra = {}) => h('select', extra,
  opts.map((o) => { const [v, t] = Array.isArray(o) ? o : [o, o]; return h('option', { value: v, selected: v === value }, t); }));
const input = (props = {}) => h('input', props);

const ICONS = {
  logo: 'M12 3l8 3v6c0 5-3.4 8-8 9-4.6-1-8-4-8-9V6z',
  dashboard: 'M3 3h8v8H3z M13 3h8v5h-8z M13 10h8v11h-8z M3 13h8v8H3z',
  vms: 'M3 4h18v6H3z M3 14h18v6H3z M7 7h.01 M7 17h.01',
  secrets: 'M15 7a4 4 0 1 1-7.5 2L3 13.5V17h3.5l.5-1.5H9V14l1.2-1.2A4 4 0 0 1 15 7z',
  devices: 'M4 5h16v11H4z M2 19h20',
  audit: 'M7 3h10v18H7z M10 8h4 M10 12h4 M10 16h2',
};
function icon(name) {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('viewBox', '0 0 24 24'); svg.setAttribute('fill', 'none'); svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '2'); svg.setAttribute('stroke-linecap', 'round'); svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('aria-hidden', 'true');
  const path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
  path.setAttribute('d', ICONS[name]); svg.append(path);
  return svg;
}
const brand = () => h('div', { class: 'brand' }, h('span', { class: 'logo' }, icon('logo')), 'Security Manager');

function layout(title, ...content) {
  const here = (location.hash || '#/').split('?')[0];
  const nav = [['#/', 'Dashboard', 'dashboard'], ['#/vms', 'VMs', 'vms'], ['#/secrets', 'Secrets', 'secrets'],
    ['#/devices', 'Devices', 'devices'], ['#/audit', 'Audit log', 'audit']];
  root.replaceChildren(h('div', { class: 'shell' },
    h('aside', { class: 'sidebar' }, brand(),
      h('nav', { 'aria-label': 'Main' }, nav.map(([href, t, ic]) => h('a', { class: 'nav-link', href,
        onclick: (ev) => { const cur = location.hash || '#/'; if (cur === href || (href === '#/' && cur === '#')) { ev.preventDefault(); render(); } },  /* clicking the current section reloads it */
        'aria-current': (href === '#/' ? here === '#/' || here === '#' : here.startsWith(href)) ? 'page' : false }, icon(ic), t))),
      h('div', { class: 'side-foot' },
        h('div', { class: 'who' }, 'Signed in as', h('b', {}, state.user ? state.user.email : '')),
        h('button', { onclick: async () => { try { await api('POST', '/auth/logout'); } catch (_) { /* already out */ } state.user = null; location.hash = '#/login'; } }, 'Log out'))),
    h('main', { class: 'content' }, h('div', { class: 'page-head' }, h('h1', {}, title)), ...content)));
}

/* ---------- views ---------- */
function viewLogin() {
  const msgBox = h('div');
  const email = input({ type: 'text', required: true, autocomplete: 'username', id: 'email', maxlength: 320,
    spellcheck: 'false', autocapitalize: 'off', placeholder: 'name@company.com' });
  const pw = input({ type: 'password', required: true, autocomplete: 'current-password', id: 'pw', maxlength: 1024 });
  const form = h('form', { onsubmit: async (ev) => {
    ev.preventDefault();
    try {
      await api('POST', '/auth/login', { email: email.value, password: pw.value }); pw.value = '';
      state.user = await api('GET', '/auth/me'); location.hash = '#/';
    } catch (e) {
      pw.value = '';
      msgBox.replaceChildren(note('error', e.status === 401 ? 'Invalid credentials.' : errText(e)));
    }
  } }, h('label', { for: 'email' }, 'Login ID'), email,
  h('p', { class: 'muted' }, 'Your email, or your domain ID such as CORP\\name.'),
  h('label', { for: 'pw' }, 'Password'), pw,
  h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Sign in')), msgBox);
  root.replaceChildren(h('div', { class: 'login-wrap' }, h('main', { class: 'card narrow' }, brand(), h('h1', {}, 'Sign in'), form)));
}

async function viewDashboard() {
  const [vms, secrets, devices] = await Promise.all([
    api('GET', '/vms?limit=200'), api('GET', '/secrets?limit=200'), api('GET', '/devices')]);
  const soon = Date.now() + 14 * 86400000;
  const attention = secrets.filter((s) => s.status === 'active' && (s.expired ||
    (s.expires_at && new Date(s.expires_at) < soon) || (s.rotation_due_at && new Date(s.rotation_due_at) < soon)));
  const stat = (href, n, t) => h('a', { class: 'card stat', href }, h('b', {}, n), h('span', { class: 'muted' }, t));
  layout('Dashboard', h('div', { class: 'grid' },
    stat('#/vms', vms.filter((v) => v.status === 'active').length, 'active VMs'),
    stat('#/secrets', secrets.filter((s) => s.status === 'active').length, 'active secrets'),
    stat('#/secrets', attention.length, 'secrets needing attention'),
    stat('#/devices', devices.filter((d) => d.status === 'trusted').length, 'trusted devices')),
  h('div', { class: 'card' }, h('h2', {}, 'Expiring or due for rotation (14 days)'),
    table(['Secret', 'Expires', 'Rotation due'], attention.map((s) => [link(`#/secrets/${s.id}`, s.name),
      s.expired ? badge('expired', 'bad') : fmt(s.expires_at), fmt(s.rotation_due_at)]), 'Nothing needs attention.')));
}

async function viewVms() {
  const params = new URLSearchParams(location.hash.split('?')[1] || '');
  const q = new URLSearchParams();
  for (const k of ['environment', 'status']) if (params.get(k)) q.set(k, params.get(k));
  const list = await api('GET', `/vms?limit=200&${q}`);
  const filter = h('form', { class: 'row', onsubmit: (ev) => {
    ev.preventDefault(); const f = new FormData(ev.target); const n = new URLSearchParams();
    for (const k of ['environment', 'status']) if (f.get(k)) n.set(k, f.get(k));
    location.hash = `#/vms?${n}`;
  } }, field('Environment', select([['', 'All'], ...ENVS], params.get('environment') || '', { name: 'environment' }), 'f-env'),
  field('Status', select([['', 'All'], 'active', 'disabled'], params.get('status') || '', { name: 'status' }), 'f-status'),
  h('button', { type: 'submit' }, 'Filter'));
  const msgBox = h('div');
  const f = {
    name: input({ required: true, maxlength: 100 }), hostname: input({ required: true, maxlength: 253 }),
    ip_address: input({ required: true, maxlength: 45 }), environment: select(ENVS, 'development'),
    os: input({ maxlength: 100 }), application: input({ maxlength: 100 }), owner_team: input({ maxlength: 100 }),
    notes: h('textarea', { maxlength: 2000 }),
  };
  const add = h('form', { onsubmit: async (ev) => {
    ev.preventDefault();
    const body = {}; for (const [k, el] of Object.entries(f)) if (el.value.trim()) body[k] = el.value.trim();
    try { const r = await api('POST', '/vms', body); location.hash = `#/vms/${r.id}`; }
    catch (e) { msgBox.replaceChildren(note('error', errText(e))); }
  } }, h('div', { class: 'row' }, field('Name', f.name, 'v-name'), field('Hostname', f.hostname, 'v-host'), field('IP address', f.ip_address, 'v-ip')),
  h('div', { class: 'row' }, field('Environment', f.environment, 'v-env'), field('OS', f.os, 'v-os'), field('Application', f.application, 'v-app'), field('Owner / team', f.owner_team, 'v-team')),
  field('Notes (never put passwords here: use Secrets)', f.notes, 'v-notes'),
  h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Add VM')), msgBox);
  layout('Virtual machines', h('div', { class: 'card' }, filter,
    table(['Name', 'Hostname', 'IP', 'Environment', 'Status'], list.map((v) => [link(`#/vms/${v.id}`, v.name), v.hostname, v.ip_address,
      v.environment, badge(v.status, v.status === 'active' ? 'ok' : 'warn')]), 'No VMs match.')),
  h('details', { class: 'card' }, h('summary', {}, 'Add a VM'), add));
}

async function viewVm(id) {
  const [vm, hist, secrets] = await Promise.all([api('GET', `/vms/${id}`), api('GET', `/vms/${id}/ip-history`), api('GET', `/secrets?vm_id=${id}&limit=200`)]);
  const msgBox = h('div');
  const f = {
    name: input({ value: vm.name, maxlength: 100 }), hostname: input({ value: vm.hostname, maxlength: 253 }),
    ip_address: input({ value: vm.ip_address, maxlength: 45 }), environment: select(ENVS, vm.environment),
    os: input({ value: vm.os || '', maxlength: 100 }), application: input({ value: vm.application || '', maxlength: 100 }),
    owner_team: input({ value: vm.owner_team || '', maxlength: 100 }), notes: h('textarea', { maxlength: 2000 }, vm.notes || ''),
  };
  const reason = input({ maxlength: 200, placeholder: 'Why is the IP changing? (recorded)' });
  const save = h('form', { onsubmit: async (ev) => {
    ev.preventDefault(); const body = {};
    for (const [k, el] of Object.entries(f)) { const cur = vm[k] == null ? '' : vm[k]; if (el.value !== cur) body[k] = el.value; }
    if (body.ip_address && reason.value.trim()) body.ip_change_reason = reason.value.trim();
    if (!Object.keys(body).length) return msgBox.replaceChildren(note('good', 'No changes.'));
    try { const r = await api('PATCH', `/vms/${id}`, body); await viewVm(id);
      if (r.warnings && r.warnings.length) root.querySelector('main').prepend(note('error', 'Warning: this IP is also used by another VM.')); }
    catch (e) { msgBox.replaceChildren(note('error', errText(e))); }
  } }, h('div', { class: 'row' }, field('Name', f.name, 'e-name'), field('Hostname', f.hostname, 'e-host'), field('IP address', f.ip_address, 'e-ip'), field('IP change reason', reason, 'e-reason')),
  h('div', { class: 'row' }, field('Environment', f.environment, 'e-env'), field('OS', f.os, 'e-os'), field('Application', f.application, 'e-app'), field('Owner / team', f.owner_team, 'e-team')),
  field('Notes', f.notes, 'e-notes'),
  h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Save changes'),
    h('button', { type: 'button', onclick: async () => { try { await api('POST', `/vms/${id}/${vm.status === 'active' ? 'disable' : 'enable'}`); await viewVm(id); } catch (e) { msgBox.replaceChildren(note('error', errText(e))); } } }, vm.status === 'active' ? 'Disable' : 'Enable'),
    h('button', { type: 'button', class: 'danger', onclick: async () => {
      if (!confirm('Delete this VM? Its history is kept for the audit trail.')) return;
      try { await api('DELETE', `/vms/${id}`); location.hash = '#/vms'; } catch (e) { msgBox.replaceChildren(note('error', errText(e))); } } }, 'Delete')), msgBox);
  layout(vm.name, h('p', {}, link('#/vms', '← All VMs'), ' ', badge(vm.status, vm.status === 'active' ? 'ok' : 'warn')),
    h('div', { class: 'card' }, save),
    h('div', { class: 'card' }, h('h2', {}, 'IP address history'),
      table(['When', 'Previous', 'New', 'Context'], hist.slice().reverse().map((x) => [fmt(x.changed_at), x.previous_ip || '—', x.new_ip, x.context]))),
    h('div', { class: 'card' }, h('h2', {}, 'Secrets for this VM'),
      table(['Name', 'Type', 'Status'], secrets.map((s) => [link(`#/secrets/${s.id}`, s.name), s.type, s.status]), 'No secrets linked.'),
      h('p', {}, link(`#/secrets?new=${id}`, 'Add a secret for this VM'))));
}

function valueControl(type, id) {
  return MULTILINE.has(type)
    ? h('textarea', { id, required: true, autocomplete: 'off', spellcheck: 'false', maxlength: 65536 })
    : h('input', { id, type: 'password', required: true, autocomplete: 'new-password', maxlength: 65536 });
}

async function viewSecrets() {
  const params = new URLSearchParams(location.hash.split('?')[1] || '');
  const q = new URLSearchParams();
  for (const k of ['environment', 'type']) if (params.get(k)) q.set(k, params.get(k));
  const [list, vms] = await Promise.all([api('GET', `/secrets?limit=200&${q}`), api('GET', '/vms?limit=200')]);
  const filter = h('form', { class: 'row', onsubmit: (ev) => {
    ev.preventDefault(); const fd = new FormData(ev.target); const n = new URLSearchParams();
    for (const k of ['environment', 'type']) if (fd.get(k)) n.set(k, fd.get(k));
    location.hash = `#/secrets?${n}`;
  } }, field('Environment', select([['', 'All'], ...ENVS], params.get('environment') || '', { name: 'environment' }), 'sf-env'),
  field('Type', select([['', 'All'], ...TYPES], params.get('type') || '', { name: 'type' }), 'sf-type'), h('button', { type: 'submit' }, 'Filter'));
  const msgBox = h('div');
  const f = { name: input({ required: true, maxlength: 100 }), type: select(TYPES, 'password'), environment: select(ENVS, 'development'),
    vm: select([['', '(none)'], ...vms.map((v) => [v.id, v.name])], params.get('new') || ''),
    expires: input({ type: 'datetime-local' }), rotation: input({ type: 'number', min: 1, max: 3650 }) };
  let val = valueControl('password', 's-value');
  const valueHolder = h('div', {}, h('label', { for: 's-value' }, 'Secret value'), val);
  f.type.addEventListener('change', () => { val = valueControl(f.type.value, 's-value'); valueHolder.replaceChildren(h('label', { for: 's-value' }, 'Secret value'), val); });
  const add = h('form', { onsubmit: async (ev) => {
    ev.preventDefault();
    const body = { name: f.name.value.trim(), type: f.type.value, environment: f.environment.value, value: val.value };
    if (f.vm.value) body.vm_id = f.vm.value;
    if (f.expires.value) body.expires_at = toIso(f.expires.value);
    if (f.rotation.value) body.rotation_interval_days = Number(f.rotation.value);
    try { const r = await api('POST', '/secrets', body); val.value = ''; location.hash = `#/secrets/${r.id}`; }
    catch (e) { msgBox.replaceChildren(note('error', errText(e))); }
    finally { val.value = ''; }
  } }, h('div', { class: 'row' }, field('Name', f.name, 's-name'), field('Type', f.type, 's-type'), field('Environment', f.environment, 's-env'), field('VM', f.vm, 's-vm')),
  h('div', { class: 'row' }, field('Expires (optional)', f.expires, 's-exp'), field('Rotate every N days (optional)', f.rotation, 's-rot')),
  valueHolder, h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Save secret')), msgBox);
  layout('Secrets', h('div', { class: 'card' }, filter,
    table(['Name', 'Type', 'Environment', 'Status', 'Version', 'Flags'], list.map((s) => [link(`#/secrets/${s.id}`, s.name), s.type, s.environment,
      badge(s.status, s.status === 'active' ? 'ok' : 'warn'), `v${s.current_version}`, s.expired ? badge('expired', 'bad') : ''])), 'No secrets yet.'),
  h('details', Object.assign({ class: 'card' }, params.get('new') ? { open: true } : {}), h('summary', {}, 'Add a secret'), add));
}

async function viewSecret(id) {
  const [s, versions, vms] = await Promise.all([api('GET', `/secrets/${id}`), api('GET', `/secrets/${id}/versions`), api('GET', '/vms?limit=200')]);
  const msgBox = h('div');
  const f = { name: input({ value: s.name, maxlength: 100 }), environment: select(ENVS, s.environment),
    vm: select([['', '(none)'], ...vms.map((v) => [v.id, v.name])], s.vm_id || ''),
    expires: input({ type: 'datetime-local', value: toLocalInput(s.expires_at) }),
    rotation: input({ type: 'number', min: 1, max: 3650, value: s.rotation_interval_days || '' }) };
  const save = h('form', { onsubmit: async (ev) => {
    ev.preventDefault();
    try { await api('PATCH', `/secrets/${id}`, { name: f.name.value.trim(), environment: f.environment.value, vm_id: f.vm.value || null,
      expires_at: toIso(f.expires.value), rotation_interval_days: f.rotation.value ? Number(f.rotation.value) : null }); await viewSecret(id); }
    catch (e) { msgBox.replaceChildren(note('error', errText(e))); }
  } }, h('div', { class: 'row' }, field('Name', f.name, 'd-name'), field('Environment', f.environment, 'd-env'), field('VM', f.vm, 'd-vm')),
  h('div', { class: 'row' }, field('Expires', f.expires, 'd-exp'), field('Rotate every N days', f.rotation, 'd-rot')),
  h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Save details')), msgBox);
  let rotVal = valueControl(s.type, 'r-value');
  const rotHolder = h('div', {}, h('label', { for: 'r-value' }, 'New secret value'), rotVal);
  const rotMsg = h('div');
  const rotate = h('form', { onsubmit: async (ev) => {
    ev.preventDefault();
    try { await api('POST', `/secrets/${id}/rotate`, { value: rotVal.value }); rotVal.value = ''; await viewSecret(id); }
    catch (e) { rotMsg.replaceChildren(note('error', errText(e))); }
    finally { rotVal.value = ''; }
  } }, rotHolder, h('div', { class: 'actions' }, h('button', { type: 'submit' }, 'Save as new version')), rotMsg);
  layout(s.name, h('p', {}, link('#/secrets', '← All secrets'), ' ', badge(s.status, s.status === 'active' ? 'ok' : 'warn'), ' ', badge(s.type),
    s.expired ? badge('expired', 'bad') : '', ` version ${s.current_version}`, s.rotation_due_at ? ` · rotation due ${fmt(s.rotation_due_at)}` : ''),
  revealPanel(s),
  h('div', { class: 'card' }, h('h2', {}, 'Details'), save),
  h('div', { class: 'card' }, h('h2', {}, 'Rotate value'), rotate),
  h('div', { class: 'card' }, h('h2', {}, 'Versions'),
    table(['Version', 'Created', 'State'], versions.slice().reverse().map((v) => [`v${v.version}`, fmt(v.created_at), v.revoked_at ? badge('revoked', 'warn') : v.version === s.current_version ? badge('current', 'ok') : 'previous']))),
  h('div', { class: 'card' }, h('h2', {}, 'Danger zone'), h('div', { class: 'actions' },
    h('button', { class: 'danger', disabled: s.status !== 'active', onclick: async () => { if (!confirm('Revoke this secret? It can no longer be revealed until rotated.')) return;
      try { await api('POST', `/secrets/${id}/revoke`); await viewSecret(id); } catch (e) { msgBox.replaceChildren(note('error', errText(e))); } } }, 'Revoke'),
    h('button', { class: 'danger', onclick: async () => { if (!confirm('Delete this secret?')) return;
      try { await api('DELETE', `/secrets/${id}`); location.hash = '#/secrets'; } catch (e) { msgBox.replaceChildren(note('error', errText(e))); } } }, 'Delete'))));
}

let codeTimer = null;
function clearCode() {
  if (codeTimer) { clearTimeout(codeTimer); codeTimer = null; }
  const box = document.getElementById('code-box');
  if (box) box.replaceChildren();
}

function addDeviceCard() {
  const name = input({ id: 'dev-name', maxlength: 100, required: true, placeholder: 'e.g. Office laptop', autocomplete: 'off' });
  const out = h('div'); const box = h('div', { id: 'code-box' });
  function showCode(r) {
    let code = r.enrollment_code; const stop = () => { code = null; clearCode(); };
    out.replaceChildren();
    box.replaceChildren(h('div', { class: 'reveal' }, h('strong', {}, `One-time enrollment code for "${r.name}"`), h('pre', {}, code),
      h('p', { class: 'muted' }, 'Shown only now. Valid for 15 minutes, works once.'),
      h('ol', { class: 'steps' },
        h('li', {}, 'The new device needs its certificate installed first (see the deployment guide).'),
        h('li', {}, 'On the new device open ', h('code', {}, `${location.origin}/ui/enroll.html`), ' and enter this code.'),
        h('li', {}, 'Then sign in there. It appears below as trusted.')),
      h('div', { class: 'actions' },
        h('button', { type: 'button', onclick: async () => { try { await navigator.clipboard.writeText(code || ''); } catch (_) { /* ignore */ } } }, 'Copy code'),
        h('button', { type: 'button', class: 'primary', onclick: async () => { stop(); await viewDevices(); } }, 'Done'))));
    codeTimer = setTimeout(stop, 15 * 60 * 1000);
  }
  async function create() {
    out.replaceChildren(); clearCode();
    try { showCode(await api('POST', '/devices', { name: name.value.trim() })); }
    catch (e) {
      if (e.status === 403 && e.data && e.data.detail === 'step_up_required') return askPassword();
      out.replaceChildren(note('error', errText(e)));
    }
  }
  function askPassword() {
    const pw = h('input', { type: 'password', autocomplete: 'current-password', required: true, id: 'dev-stepup' });
    const form = h('form', { onsubmit: async (ev) => {
      ev.preventDefault();
      try { await api('POST', '/auth/step-up', { password: pw.value }); pw.value = ''; await create(); }
      catch (e) { pw.value = ''; out.replaceChildren(form, note('error', e.status === 401 ? 'Wrong password.' : errText(e))); }
    } }, h('label', { for: 'dev-stepup' }, 'Confirm your password to add a device'), pw,
    h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Confirm')));
    out.replaceChildren(form); pw.focus();
  }
  return h('div', { class: 'card' }, h('h2', {}, 'Add a device'),
    h('p', { class: 'muted' }, 'Create a one-time code for a new trusted device. You can add as many devices as you need.'),
    h('form', { onsubmit: (ev) => { ev.preventDefault(); create(); } },
      h('div', { class: 'row' }, field('Device name', name, 'dev-name-field'),
        h('button', { type: 'submit', class: 'primary' }, 'Create enrollment code'))), out, box);
}

async function viewDevices() {
  clearCode();
  const list = await api('GET', '/devices'); const msgBox = h('div');
  layout('Devices', h('div', { class: 'card' }, table(['Name', 'Status', 'Registered', 'Last seen', ''], list.map((d) => [d.name,
    badge(d.status, d.status === 'trusted' ? 'ok' : d.status === 'revoked' ? 'bad' : 'warn'), fmt(d.registered_at), fmt(d.last_seen_at),
    d.status === 'revoked' ? '' : h('button', { class: 'danger', onclick: async () => {
      const pending = d.status === 'pending';
      if (!confirm(pending ? `Cancel the pending device "${d.name}"?` : `Revoke "${d.name}"? It loses access immediately.`)) return;
      try { await api('POST', `/devices/${d.id}/revoke`, { reason: pending ? 'cancelled from the UI' : 'revoked from the UI' }); await viewDevices(); }
      catch (e) { msgBox.replaceChildren(note('error', errText(e))); } } }, d.status === 'pending' ? 'Cancel' : 'Revoke')])), msgBox),
  addDeviceCard());
}

async function viewAudit() {
  const params = new URLSearchParams(location.hash.split('?')[1] || '');
  const q = new URLSearchParams({ limit: '50' });
  for (const k of ['action', 'result', 'before_id']) if (params.get(k)) q.set(k, params.get(k));
  const r = await api('GET', `/audit?${q}`);
  const filter = h('form', { class: 'row', onsubmit: (ev) => {
    ev.preventDefault(); const fd = new FormData(ev.target); const n = new URLSearchParams();
    for (const k of ['action', 'result']) if (fd.get(k)) n.set(k, fd.get(k));
    location.hash = `#/audit?${n}`;
  } }, field('Action', input({ name: 'action', value: params.get('action') || '', maxlength: 64, pattern: '[a-z_]+', placeholder: 'e.g. secret_reveal' }), 'a-action'),
  field('Result', select([['', 'All'], 'success', 'failure', 'denied', 'attempt'], params.get('result') || '', { name: 'result' }), 'a-result'), h('button', { type: 'submit' }, 'Filter'));
  const older = new URLSearchParams(params); if (r.next_before_id) older.set('before_id', r.next_before_id);
  layout('Audit log', h('div', { class: 'card' }, h('p', { class: 'muted' }, 'Append-only. Secret values are never recorded.'), filter,
    table(['Time', 'Action', 'Result', 'Resource', 'Source'], r.events.map((e) => [fmt(e.ts), e.action,
      badge(e.result, e.result === 'success' ? 'ok' : e.result === 'attempt' ? '' : 'bad'), e.resource_type ? `${e.resource_type} ${(e.resource_id || '').slice(0, 8)}` : '', e.source_ip || ''])),
    r.next_before_id ? h('p', {}, link(`#/audit?${older}`, 'Older events →')) : ''));
}

/* ---------- router ---------- */
const routes = [
  [/^#\/login$/, viewLogin], [/^#\/?$/, viewDashboard], [/^#\/vms$/, viewVms], [new RegExp(`^#/vms/${UUID}$`), viewVm],
  [/^#\/secrets$/, viewSecrets], [new RegExp(`^#/secrets/${UUID}$`), viewSecret], [/^#\/devices$/, viewDevices], [/^#\/audit$/, viewAudit],
];
async function render() {
  clearReveal();
  clearCode();
  const [path] = (location.hash || '#/').split('?');
  try {
    if (!state.user && path !== '#/login') {
      try { state.user = await api('GET', '/auth/me'); } catch (e) { if (e.status === 401) { location.hash = '#/login'; return; } throw e; }
    }
    if (state.user && path === '#/login') { location.hash = '#/'; return; }
    for (const [re, fn] of routes) { const m = path.match(re); if (m) return await fn(m[1]); }
    location.hash = '#/';
  } catch (e) {
    if (e instanceof ApiError && e.status === 403 && e.data && e.data.detail === 'ACCESS DENIED') return;
    if (e instanceof ApiError && e.status === 401) return;
    if (state.user) layout('Error', note('error', errText(e)));
  }
}
window.addEventListener('hashchange', render);
render();

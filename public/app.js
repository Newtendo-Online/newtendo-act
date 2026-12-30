const el = id => document.getElementById(id);
let token = sessionStorage.getItem('newtendo-token') || '';
const message = text => { el('message').textContent = text; };
function clearSession() {
  token = ''; sessionStorage.removeItem('newtendo-token');
  el('dashboard').hidden = true; el('auth').hidden = false;
}
async function api(path, method = 'GET', body) {
  const headers = {};
  if (token) headers.Authorization = 'Bearer ' + token;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const response = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  const result = await response.json();
  if (!response.ok) throw new Error(result.error || 'Server error.');
  return result;
}
async function perform(fn) {
  message('');
  try { await fn(); } catch (error) { message(error.message); }
}
function form(id, fn) {
  el(id).addEventListener('submit', event => {
    event.preventDefault();
    const button = el(id).querySelector('button');
    button.disabled = true;
    perform(async () => { try { await fn(Object.fromEntries(new FormData(el(id)))); }
      finally { button.disabled = false; } });
  });
}
function authTab(register, navigate = true) {
  el('login').hidden = register; el('register').hidden = !register;
  el('show-login').setAttribute('aria-pressed',String(!register));
  el('show-register').setAttribute('aria-pressed',String(register));
  el('forgot').hidden = true;
  if (navigate) history.pushState(null,'',(register ? '/register' : '/login') + (location.hash === '#friends' ? '#friends' : ''));
  message('');
}
el('show-login').onclick = () => authTab(false);
el('show-register').onclick = () => authTab(true);
el('forgot-toggle').onclick = () => { el('forgot').hidden = !el('forgot').hidden; };
form('forgot',async body => {
  await api('/api/email/forgot','POST',body);
  message('If the account exists, a link is created in the local outbox.');
  el('forgot').reset();
});
async function enter(account) {
  el('auth').hidden = true; el('dashboard').hidden = false;
  el('greeting').textContent = 'Hello, ' + account.username;
  el('account-email').textContent = account.email;
  el('account-id').textContent = 'ID · ' + account.id;
  await panel(location.hash === '#friends' ? 'friends' : 'profile');
}
for (const name of ['login','register']) form(name,async body => {
  const result = await api('/api/' + name,'POST',body);
  token = result.token; sessionStorage.setItem('newtendo-token',token);
  el(name).reset(); history.pushState(null,'','/account' + (location.hash === '#friends' ? '#friends' : ''));
  await enter(result.account);
});
function entry(container, label, actions = []) {
  const row = document.createElement('div'); row.className = 'entry';
  const text = document.createElement('span'); text.textContent = label; row.append(text);
  const buttons = document.createElement('div'); buttons.className = 'actions';
  for (const [title, fn] of actions) {
    const button = document.createElement('button'); button.textContent = title;
    button.onclick = () => { button.disabled = true; perform(fn).finally(() => { button.disabled = false; }); };
    buttons.append(button);
  }
  row.append(buttons); el(container).append(row);
}
function list(container, items, render) {
  el(container).replaceChildren();
  if (!items.length) { const p = document.createElement('p'); p.className = 'muted'; p.textContent = 'No items.'; el(container).append(p); }
  items.forEach(render);
}
async function friends() {
  const data = await api('/api/friends');
  const act = (path,id,extra = {}) => async () => { await api(path,'POST',{ id, ...extra }); await friends(); };
  list('incoming',data.incoming,p => entry('incoming',p.username,[
    ['Accept',act('/api/friends/accept',p.id)],['Decline',act('/api/friends/decline',p.id)]]));
  list('friend-list',data.friends,p => entry('friend-list',p.username + (p.game ? ' · ' + p.game : ' · offline'),[
    [p.favorite ? 'Remove ★' : 'Favorite ★',act('/api/friends/favorite',p.id,{ favorite:!p.favorite })],
    ['Remove',act('/api/friends/remove',p.id)],['Block',act('/api/blocks/add',p.id)]]));
  list('outgoing',data.outgoing,p => entry('outgoing',p.username));
  list('blocked',data.blocked,p => entry('blocked',p.username,[['Unblock',act('/api/blocks/remove',p.id)]]));
}
form('search-form',async body => {
  const data = await api('/api/players?q=' + encodeURIComponent(body.q));
  list('search-results',data.players,p => entry('search-results',p.username,[
    ['Add',async () => { await api('/api/friends/request','POST',{ id:p.id }); await friends(); message('Request sent.'); }],
    ['Block',async () => { await api('/api/blocks/add','POST',{ id:p.id }); await friends(); message('Account blocked.'); }]]));
});
async function activity() {
  const [history,games] = await Promise.all([api('/api/history'),api('/api/games')]);
  list('history-list',history.history,p => entry('history-list',p.game + ' · ' + new Date(p.played_at).toLocaleString('en-US')));
  list('games-list',games.games,p => entry('games-list',p.title + (p.description ? ' · ' + p.description : '')));
}
form('presence-form',async body => { await api('/api/presence','PUT',body); message('Status updated.'); });
el('offline').onclick = () => perform(async () => { await api('/api/presence','PUT',{ game:'' }); message('Offline.'); });
form('history-form',async body => { await api('/api/history','POST',body); el('history-form').reset(); await activity(); });
async function saves() {
  const data = await api('/api/saves');
  list('save-list',data.saves,p => entry('save-list',p.title + ' · ' + p.bytes + ' bytes',[
    ['Download',async () => {
      const result = await api('/api/save?title=' + encodeURIComponent(p.title));
      const bytes = Uint8Array.from(atob(result.data),c => c.charCodeAt(0));
      const url = URL.createObjectURL(new Blob([bytes]));
      const a = document.createElement('a'); a.href = url; a.download = p.title; a.click();
      setTimeout(() => URL.revokeObjectURL(url),1000);
    }],
    ['Delete',async () => { if (!confirm('Delete this save?')) return;
      await api('/api/save?title=' + encodeURIComponent(p.title),'DELETE'); await saves(); }]
  ]));
}
form('save-form',async body => {
  if (body.file.size > 5*1024*1024) throw new Error('File too large.');
  const bytes = new Uint8Array(await body.file.arrayBuffer());
  let binary = '';
  for (let i=0;i<bytes.length;i+=8192) binary += String.fromCharCode(...bytes.subarray(i,i+8192));
  await api('/api/saves','PUT',{ title:body.title, data:btoa(binary) });
  el('save-form').reset(); await saves(); message('Save uploaded.');
});
async function sessions() {
  const data = await api('/api/sessions');
  list('session-list',data.sessions,p => entry('session-list',
    (p.current ? 'Current session' : 'Other session') + ' · expires ' + new Date(p.expiresAt).toLocaleDateString('en-US'),
    [['Revoke',async () => {
      await api('/api/sessions/revoke','POST',{ id:p.id });
      if (p.current) { clearSession(); authTab(false); } else await sessions();
    }]]));
}
el('verify').onclick = () => perform(async () => {
  await api('/api/email/verify-request','POST',{});
  message('Link created in the local outbox.');
});
form('delete-form',async body => {
  if (!confirm('Permanently delete your account and its data?')) return;
  await api('/api/account/delete','POST',body); clearSession(); authTab(false); message('Account deleted.');
});
form('report-form',async body => { await api('/api/reports','POST',body); el('report-form').reset(); message('Report submitted.'); });
form('profile-form',async body => {
  const { profile } = await api('/api/profile','PUT',body);
  el('greeting').textContent = 'Hello, ' + profile.username;
  message('Profile saved.');
});
async function panel(name) {
  for (const p of document.querySelectorAll('.panel')) p.hidden = p.id !== name;
  for (const b of document.querySelectorAll('[data-panel]')) b.classList.toggle('active',b.dataset.panel === name);
  if (name === 'profile') {
    const { profile } = await api('/api/profile');
    el('profile-form').elements.username.value = profile.username;
    el('profile-form').elements.bio.value = profile.bio;
    el('profile-form').elements.country.value = profile.country;
  }
  if (name === 'friends') await friends();
  if (name === 'activity') await activity();
  if (name === 'saves') await saves();
  if (name === 'security') await sessions();
}
for (const button of document.querySelectorAll('[data-panel]'))
  button.onclick = () => perform(() => panel(button.dataset.panel));
el('logout').onclick = () => perform(async () => {
  try { await api('/api/logout','POST',{}); } finally { clearSession(); authTab(false); }
});
authTab(location.pathname === '/register',false);
window.addEventListener('popstate',() => {
  if (!token) authTab(location.pathname === '/register',false);
});
if (token) perform(async () => {
  try { const result = await api('/api/me'); await enter(result.account); }
  catch (error) { clearSession(); throw error; }
});

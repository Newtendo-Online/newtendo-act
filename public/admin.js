const el = id => document.getElementById(id);
let key = '';
async function api(path,method='GET',body) {
  const headers = { 'X-Admin-Key':key };
  if (body !== undefined) headers['Content-Type']='application/json';
  const r = await fetch(path,{ method,headers,body:body === undefined ? undefined : JSON.stringify(body) });
  const result = await r.json();
  if (!r.ok) throw new Error(result.error || 'Error.');
  return result;
}
async function run(fn) {
  el('message').textContent='';
  try { await fn(); } catch (e) { el('message').textContent=e.message; }
}
function row(container,text,buttonText,action) {
  const div=document.createElement('div'); div.className='entry';
  const span=document.createElement('span'); span.textContent=text; div.append(span);
  const button=document.createElement('button'); button.textContent=buttonText;
  button.onclick=()=>run(async()=>{ await action(); await refresh(); }); div.append(button); el(container).append(div);
}
async function refresh() {
  const [stats,users,reports]=await Promise.all([api('/api/admin/stats'),api('/api/admin/users'),api('/api/admin/reports')]);
  el('stats').textContent=stats.accounts+' accounts · '+stats.online+' online · '+stats.openReports+' open reports';
  el('users').replaceChildren(); el('reports').replaceChildren();
  for (const u of users.users) row('users',u.username+' · '+u.email,u.disabled ? 'Reactivate' : 'Disable',async()=>{
    if (confirm('Change access for this account?')) await api('/api/admin/disable','POST',{ id:u.id,disabled:!u.disabled });
  });
  for (const r of reports.reports) row('reports',r.message,r.resolved ? 'Resolved' : 'Mark resolved',async()=>{
    if (!r.resolved) await api('/api/admin/resolve','POST',{ id:r.id });
  });
}
el('key-form').onsubmit=e=>{ e.preventDefault(); key=e.currentTarget.elements.key.value;
  run(async()=>{ await refresh(); el('console').hidden=false; el('key-form').reset(); el('key-form').hidden=true; }); };
el('game-form').onsubmit=e=>{ e.preventDefault(); const f=e.currentTarget;
  run(async()=>{ await api('/api/admin/games','POST',Object.fromEntries(new FormData(f))); f.reset(); el('message').textContent='Game saved.'; }); };
el('remove-form').onsubmit=e=>{ e.preventDefault(); const id=e.currentTarget.elements.id.value;
  run(async()=>{ await api('/api/admin/games?id='+encodeURIComponent(id),'DELETE'); e.target.reset(); el('message').textContent='Game removed.'; }); };
el('close').onclick=()=>{ key=''; el('console').hidden=true; el('key-form').hidden=false; el('message').textContent=''; };

const signin = document.getElementById('signin');
const consent = document.getElementById('consent');
const message = document.getElementById('message');
let token = sessionStorage.getItem('newtendo-token') || '';
async function api(path, body) {
  const headers = {};
  if (body) headers['Content-Type'] = 'application/json';
  if (token) headers.Authorization = 'Bearer ' + token;
  const response = await fetch(path, { method: body ? 'POST' : 'GET', headers, body: body ? JSON.stringify(body) : undefined });
  const result = await response.json();
  if (!response.ok) throw new Error(result.error || 'Error.');
  return result;
}
function show(account) {
  signin.hidden = true;
  consent.hidden = false;
  document.getElementById('identity').textContent = 'Signed in as ' + account.username;
}
signin.onsubmit = async event => {
  event.preventDefault();
  try {
    const result = await api('/api/login', Object.fromEntries(new FormData(signin)));
    token = result.token;
    sessionStorage.setItem('newtendo-token', token);
    signin.reset();
    show(result.account);
    message.textContent = '';
  } catch (error) { message.textContent = error.message; }
};
document.getElementById('approve').onclick = async () => {
  try {
    const result = await api('/api/oauth/approve', { params: location.search.slice(1) });
    location.assign(result.redirect);
  } catch (error) { message.textContent = error.message; }
};
if (token) api('/api/me').then(result => show(result.account)).catch(() => {
  token = ''; sessionStorage.removeItem('newtendo-token');
});

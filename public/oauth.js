const requestedScopes = (new URLSearchParams(location.search).get('scope') || 'identity').split(/\s+/);
if (requestedScopes.includes('friends')) {
  document.getElementById('permissions').textContent =
    'Allow access to your Newtendo identity and friend list, including their current game status.';
}
if (requestedScopes.includes('social') || requestedScopes.includes('activity') || requestedScopes.includes('reports') || requestedScopes.includes('game')) {
  const permissions = ['Read your identity and account email'];
  if (requestedScopes.includes('friends')) permissions.push('view your friends and their game status');
  if (requestedScopes.includes('social')) permissions.push('manage your friend requests and favorites');
  if (requestedScopes.includes('activity')) permissions.push('update your playing status and save your play history');
  if (requestedScopes.includes('reports')) permissions.push('submit reports you choose to send');
  if (requestedScopes.includes('game')) permissions.push('request short-lived game login tokens');
  document.getElementById('permissions').textContent = permissions.join(', ') + '.';
}
const signin = document.getElementById('signin');
const signup = document.getElementById('signup');
const switchAuth = document.getElementById('switch-auth');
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
  signup.hidden = true;
  switchAuth.hidden = true;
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
switchAuth.onclick = () => {
  signup.hidden = !signup.hidden;
  signin.hidden = !signup.hidden;
  switchAuth.textContent = signup.hidden ? 'Create an account' : 'Back to sign in';
  message.textContent = '';
};
signup.onsubmit = async event => {
  event.preventDefault();
  try {
    const result = await api('/api/register', Object.fromEntries(new FormData(signup)));
    token = result.token;
    sessionStorage.setItem('newtendo-token', token);
    signup.reset();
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

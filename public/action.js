const params = new URLSearchParams(location.search);
const purpose = params.get('purpose'), token = params.get('token');
history.replaceState(null,'','/action');
const form = document.getElementById('action-form');
const message = document.getElementById('message');
if (!token || !['verify','reset'].includes(purpose)) {
  form.hidden = true; message.textContent = 'Invalid link.';
} else {
  document.getElementById('title').textContent = purpose === 'verify' ? 'Verify my email' : 'Reset password';
  document.getElementById('password-label').hidden = purpose !== 'reset';
  form.elements.password.required = purpose === 'reset';
}
form.onsubmit = async event => {
  event.preventDefault();
  try {
    const response = await fetch('/api/email/' + purpose,{ method:'POST', headers:{ 'Content-Type':'application/json' },
      body:JSON.stringify({ token, password:form.elements.password.value }) });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error);
    form.hidden = true; message.textContent = 'Action completed.';
  } catch (error) { message.textContent = error.message; }
};

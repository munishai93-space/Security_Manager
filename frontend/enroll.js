'use strict';
document.getElementById('enroll-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const msg = document.getElementById('enroll-msg');
  const input = document.getElementById('code');
  msg.textContent = 'Working...';
  try {
    const r = await fetch('/devices/enroll', {
      method: 'POST', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ code: input.value }),
    });
    input.value = '';
    if (r.ok) {
      msg.textContent = 'This device is now trusted. ';
      const a = document.createElement('a');
      a.href = '/ui/';
      a.textContent = 'Continue to sign in';
      msg.append(a);
    } else if (r.status === 429) {
      msg.textContent = 'Too many attempts. Try again later.';
    } else {
      msg.textContent = 'That code is not valid or has expired.';
    }
  } catch (e) {
    msg.textContent = 'Could not reach the server.';
  }
});

const notice = document.querySelector('#notice');
let csrfToken;

function show(message, error = false) {
  notice.textContent = message;
  notice.className = error ? 'error' : '';
}

async function csrf() {
  if (csrfToken) return csrfToken;
  const response = await fetch('/api/csrf-token', { credentials: 'same-origin' });
  const result = await response.json();
  if (!response.ok || !result.csrf_token) throw new Error(result.error || 'Unable to establish a secure session.');
  csrfToken = result.csrf_token;
  return csrfToken;
}

async function post(endpoint, data) {
  const response = await fetch(endpoint, {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': await csrf() },
    body: JSON.stringify(data),
  });
  return { response, result: await response.json() };
}

const signup = document.querySelector('#signup-form');
if (signup) signup.addEventListener('submit', async event => {
  event.preventDefault();
  try {
    const { response, result } = await post('/api/auth/signup', Object.fromEntries(new FormData(signup)));
    if (!response.ok) return show(result.error || 'Unable to create account.', true);
    show('Account created. Check your email for the verification code.');
    setTimeout(() => { window.location.href = '/verify-otp'; }, 1200);
  } catch (error) {
    show(error.message || 'Unable to create account.', true);
  }
});

const login = document.querySelector('#login-form');
if (login) login.addEventListener('submit', async event => {
  event.preventDefault();
  try {
    // This dedicated browser sign-in route is deliberately outside guarded
    // API/auth prefixes, while retaining CSRF protection and rate limiting.
    const { response, result } = await post('/signin', Object.fromEntries(new FormData(login)));
    if (!response.ok) {
      if (response.status === 403 && result.error === 'Verify your email before logging in.') {
        show('Your email still needs verification. Opening the code page…');
        setTimeout(() => { window.location.href = '/verify-otp'; }, 700);
        return;
      }
      return show(result.error || 'Unable to log in.', true);
    }
    window.location.href = '/';
  } catch (error) {
    show(error.message || 'Unable to log in.', true);
  }
});

const otp = document.querySelector('#otp-form');
if (otp) otp.addEventListener('submit', async event => {
  event.preventDefault();
  try {
    const { response, result } = await post('/api/auth/verify-otp', Object.fromEntries(new FormData(otp)));
    if (!response.ok) return show(result.error || 'Unable to verify code.', true);
    window.location.href = '/';
  } catch (error) {
    show(error.message || 'Unable to verify code.', true);
  }
});

const resendOtp = document.querySelector('#resend-otp');
if (resendOtp) resendOtp.addEventListener('click', async () => {
  resendOtp.disabled = true;
  try {
    const { response, result } = await post('/api/auth/resend-otp', {});
    show(result.message || result.error || 'Unable to send a new code.', !response.ok);
  } catch (error) {
    show(error.message || 'Unable to send a new code.', true);
  } finally {
    setTimeout(() => { resendOtp.disabled = false; }, 60000);
  }
});

const forgotPassword = document.querySelector('#forgot-password-form');
if (forgotPassword) forgotPassword.addEventListener('submit', async event => {
  event.preventDefault();
  try {
    const { response, result } = await post('/api/auth/forgot-password', Object.fromEntries(new FormData(forgotPassword)));
    if (!response.ok) return show(result.error || 'Unable to send a reset code.', true);
    show(result.message);
    setTimeout(() => { window.location.href = '/reset-password/verify'; }, 900);
  } catch (error) {
    show(error.message || 'Unable to send a reset code.', true);
  }
});

const resetOtp = document.querySelector('#reset-otp-form');
if (resetOtp) resetOtp.addEventListener('submit', async event => {
  event.preventDefault();
  try {
    const { response, result } = await post('/api/auth/forgot-password/verify', Object.fromEntries(new FormData(resetOtp)));
    if (!response.ok) return show(result.error || 'Unable to verify code.', true);
    window.location.href = '/reset-password';
  } catch (error) {
    show(error.message || 'Unable to verify code.', true);
  }
});

const resetPassword = document.querySelector('#reset-password-form');
if (resetPassword) resetPassword.addEventListener('submit', async event => {
  event.preventDefault();
  try {
    const { response, result } = await post('/api/auth/reset-password', Object.fromEntries(new FormData(resetPassword)));
    if (!response.ok) return show(result.error || 'Unable to reset the password.', true);
    show(result.message);
    setTimeout(() => { window.location.href = '/login'; }, 1200);
  } catch (error) {
    show(error.message || 'Unable to reset the password.', true);
  }
});

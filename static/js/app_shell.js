(() => {
  let csrfToken;

  window.csrf = async () => {
    if (!csrfToken) {
      const response = await fetch('/api/csrf-token', { credentials: 'same-origin' });
      const data = await response.json();
      if (!response.ok || !data.csrf_token) throw new Error(data.error || 'Unable to establish a secure session.');
      csrfToken = data.csrf_token;
    }
    return csrfToken;
  };

  document.addEventListener('DOMContentLoaded', () => {
    const logout = document.querySelector('#logout-link');
    if (!logout) return;
    logout.addEventListener('click', async event => {
      event.preventDefault();
      try {
        await fetch('/api/auth/logout', { method: 'POST', headers: { 'X-CSRF-Token': await window.csrf() } });
      } finally {
        window.location.assign('/login');
      }
    });
  });
})();

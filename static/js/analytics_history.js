const escapeHtml = value => String(value ?? '').replace(/[&<>'"]/g, char => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', "'": '&#39;', '"': '&quot;' }[char]));

async function loadHistory() {
  try {
    const response = await fetch('/api/combined-history');
    const history = await response.json();
    if (!response.ok) throw new Error();
    document.querySelector('#history').innerHTML = history.length ? history.map(item => `<tr><td>${escapeHtml(item.timestamp)}</td><td>${escapeHtml(item.analysis_type)}<small>${escapeHtml(item.source_ip || '')}</small></td><td>${escapeHtml(item.attack_type || item.prediction || item.status || 'No threats detected')}</td><td>${escapeHtml(item.risk_score ?? '—')}</td><td>${escapeHtml(item.severity || '—')}</td></tr>`).join('') : '<tr><td colspan="5">No data available.</td></tr>';
  } catch {
    document.querySelector('#history').innerHTML = '<tr><td colspan="5">History is temporarily unavailable.</td></tr>';
  }
}

loadHistory();
window.setInterval(loadHistory, 30000);

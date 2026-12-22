const escapeHtml = value => String(value ?? '').replace(/[&<>'"]/g, char => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', "'": '&#39;', '"': '&quot;' }[char]));

async function loadReports() {
  try {
    const response = await fetch('/api/reports');
    const reports = await response.json();
    if (!response.ok) throw new Error();
    document.querySelector('#reports').innerHTML = reports.length ? reports.map(report => {
      const method = report.assessment_method || 'Historic report; method not recorded';
      const version = report.rule_set_version ? `Rules: ${report.rule_set_version}` : '';
      return `<tr><td>${escapeHtml(report.id)}<small>${escapeHtml(report.created_at)}</small></td><td>${escapeHtml(report.platform)}<small>${escapeHtml(report.account_url)}</small></td><td>${escapeHtml(report.threat_type)}<small>${escapeHtml(report.decision)}</small></td><td>${escapeHtml(method)}${version ? `<small>${escapeHtml(version)}</small>` : ''}</td><td>${escapeHtml(report.risk_score)}% · ${escapeHtml(report.risk_level)}</td><td><a class="action secondary" target="_blank" rel="noopener" href="/api/reports/${encodeURIComponent(report.id)}/view">Preview</a> <a class="action secondary" href="/api/reports/${encodeURIComponent(report.id)}/download/pdf">PDF</a> <a class="action secondary" href="/api/reports/${encodeURIComponent(report.id)}/download/csv">CSV</a> <a class="action secondary" href="/api/reports/${encodeURIComponent(report.id)}/download/json">JSON</a></td></tr>`;
    }).join('') : '<tr><td colspan="6">No data available. Complete a social-media assessment to create an evidence report.</td></tr>';
  } catch {
    document.querySelector('#reports').innerHTML = '<tr><td colspan="6">Reports are temporarily unavailable.</td></tr>';
  }
}

loadReports();

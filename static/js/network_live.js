const escapeHtml = value => String(value ?? '').replace(/[&<>'"]/g, char => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', "'": '&#39;', '"': '&quot;' }[char]));
let monitorTimer;

function setNotice(selector, message, isError = false) {
  const element = document.querySelector(selector);
  element.textContent = message;
  element.className = isError ? 'notice error' : 'notice';
}

async function readJson(response) {
  try {
    return await response.json();
  } catch {
    throw new Error('The service returned an invalid response.');
  }
}

async function csrfToken() {
  // Preserve collector controls if the browser is temporarily holding an
  // earlier navigation-shell asset after a deployment.
  if (typeof window.csrf === 'function') return window.csrf();
  const response = await fetch('/api/csrf-token', { credentials: 'same-origin', cache: 'no-store' });
  const data = await readJson(response);
  if (!response.ok || !data.csrf_token) throw new Error(data.error || 'Unable to establish a secure session.');
  return data.csrf_token;
}

function renderLatest(data) {
  const detection = data.detection || {};
  const risk = data.risk_assessment || {};
  const traffic = data.live_traffic || {};
  const summary = detection.feature_summary || {};
  const modelInputs = summary.total_bytes == null ? 'Not available' : `${summary.protocol || '—'} · ${summary.total_packets} packets · ${summary.total_bytes} bytes · ${summary.duration_ms} ms`;
  const assessment = assessmentLabel(detection, risk.severity, data.status);
  document.querySelector('#result').innerHTML = `<div class="result-panel"><article class="result-item"><span>ASSESSMENT</span><strong>${escapeHtml(assessment)}</strong><small>Model result: ${escapeHtml(detection.prediction || '—')}</small></article><article class="result-item"><span>RAW MODEL CONFIDENCE</span><strong>${escapeHtml(detection.confidence == null ? 'Not available' : `${detection.confidence}%`)}</strong><small>Not a real-world certainty</small></article><article class="result-item"><span>MODEL INPUT SUMMARY</span><strong>${escapeHtml(modelInputs)}</strong></article><article class="result-item"><span>NETWORK PATH</span><strong>${escapeHtml(traffic.source_ip || data.source_ip || '—')} → ${escapeHtml(traffic.destination_ip || data.destination_ip || '—')}</strong></article><article class="result-item"><span>ASSESSMENT SCOPE</span><strong>${escapeHtml(traffic.assessment_scope || 'Saved network assessment')}</strong></article></div>`;
}

function assessmentLabel(detection, severity, fallback) {
  if (detection.display_label) return detection.display_label;
  if (detection.is_attack || detection.prediction === 'Attack') {
    if (String(severity).toLowerCase() === 'low') return 'Potential attack - low-priority review';
    if (['medium', 'high', 'critical'].includes(String(severity).toLowerCase())) return 'Potential attack - review required';
    return 'Potential attack - review';
  }
  if (detection.prediction === 'Normal') return 'No suspicious pattern found';
  return fallback || 'Unavailable';
}

async function loadLatest() {
  try {
    const response = await fetch('/api/latest-result', { cache: 'no-store' });
    const data = await readJson(response);
    if (!response.ok) throw new Error(data.error || 'Latest assessment is unavailable.');
    setNotice('#latest-notice', data.message || 'Latest saved assessment loaded.');
    document.querySelector('#result').innerHTML = data.detection ? '' : '';
    if (data.detection) renderLatest(data);
  } catch (error) {
    setNotice('#latest-notice', error.message || 'Latest result is temporarily unavailable.', true);
  }
}

function collectorState(collector) {
  if (collector.revoked_at) return 'Revoked';
  if (collector.runtime_state === 'error') return 'Capture error';
  if (collector.runtime_state === 'disconnected') return 'Agent disconnected';
  if (collector.desired_state === 'stopped' && collector.runtime_state === 'capturing' && collector.connected) return 'Stop requested — waiting for agent';
  if (collector.desired_state === 'running' && collector.runtime_state === 'capturing') return 'Capturing live traffic';
  if (collector.desired_state === 'running') return 'Start requested — waiting for agent';
  if (collector.runtime_state === 'awaiting_agent') return 'Awaiting agent connection';
  return 'Stopped';
}

function renderCollectors(collectors) {
  const root = document.querySelector('#collector-status');
  if (!collectors.length) {
    root.innerHTML = '<p>No collector is configured. Create a credential for an authorized sensor to begin.</p>';
    return;
  }
  const rows = collectors.map(collector => {
    const active = !collector.revoked_at;
    const command = collector.desired_state === 'running' ? 'stop' : 'start';
    const commandLabel = command === 'start' ? 'Start capture' : 'Stop capture';
    const controls = active ? `<button type="button" class="button secondary collector-command" data-collector-id="${escapeHtml(collector.id)}" data-command="${command}">${commandLabel}</button><button type="button" class="button secondary revoke-collector" data-collector-id="${escapeHtml(collector.id)}">Revoke</button>` : '—';
    return `<tr><td>${escapeHtml(collector.name)}</td><td>${escapeHtml(collectorState(collector))}</td><td>${escapeHtml(collector.last_event_at || 'No accepted events')}</td><td>${controls}</td></tr>`;
  }).join('');
  root.innerHTML = `<div class="table-wrap"><table><thead><tr><th>Sensor</th><th>Actual state</th><th>Last event</th><th>Controls</th></tr></thead><tbody>${rows}</tbody></table></div>`;
  root.querySelectorAll('.collector-command').forEach(button => button.addEventListener('click', () => setCollectorCommand(button.dataset.collectorId, button.dataset.command)));
  root.querySelectorAll('.revoke-collector').forEach(button => button.addEventListener('click', () => revokeCollector(button.dataset.collectorId)));
}

function renderEvents(events) {
  const root = document.querySelector('#events');
  if (!events.length) {
    root.innerHTML = '<p>No accepted live events yet. Start a connected collector and generate authorized network traffic.</p>';
    return;
  }
  const rows = events.map(event => {
    const traffic = event.live_traffic || {};
    const detection = event.detection || {};
    const risk = event.risk_assessment || {};
    const display = assessmentLabel(detection, risk.severity, event.prediction || 'Unavailable');
    const rawResult = detection.prediction || event.prediction || '—';
    const review = detection.review_recommended ? 'Review recommended; this is not a confirmed intrusion.' : 'No review requested by this binary screen.';
    const savedReview = event.review ? `Reviewed: ${String(event.review.disposition).replace('_', ' ')}` : '';
    const reviewControls = detection.review_recommended && !event.review
      ? `<button type="button" class="button secondary live-review" data-analysis-id="${escapeHtml(event.analysis_id)}" data-disposition="true_positive">Correct detection</button><button type="button" class="button secondary live-review" data-analysis-id="${escapeHtml(event.analysis_id)}" data-disposition="false_positive">False positive</button><button type="button" class="button secondary live-review" data-analysis-id="${escapeHtml(event.analysis_id)}" data-disposition="uncertain">Unsure</button>`
      : escapeHtml(savedReview || '—');
    return `<tr><td>${escapeHtml(event.timestamp || traffic.timestamp || '—')}</td><td>${escapeHtml(traffic.source_ip || event.source_ip || '—')}:${escapeHtml(traffic.source_port || event.source_port || '—')}<small>→ ${escapeHtml(traffic.destination_ip || event.destination_ip || '—')}:${escapeHtml(traffic.destination_port || event.destination_port || '—')}</small></td><td>${escapeHtml(traffic.protocol || event.protocol || '—')}</td><td>${escapeHtml(traffic.source_packets ?? '—')} / ${escapeHtml(traffic.destination_packets ?? '—')}<small>${escapeHtml(traffic.source_bytes ?? '—')} / ${escapeHtml(traffic.destination_bytes ?? '—')} bytes</small></td><td>${escapeHtml(display)}<small>Model result: ${escapeHtml(rawResult)} · ${escapeHtml(detection.confidence == null ? 'No confidence' : `${detection.confidence}% raw confidence`)}</small><small>${escapeHtml(review)}</small></td><td>${reviewControls}</td></tr>`;
  }).join('');
  root.innerHTML = `<div class="table-wrap"><table><thead><tr><th>Accepted at</th><th>Flow</th><th>Protocol</th><th>Packets / bytes</th><th>Live-flow review</th><th>Human review</th></tr></thead><tbody>${rows}</tbody></table></div>`;
  root.querySelectorAll('.live-review').forEach(button => button.addEventListener('click', () => saveLiveReview(button.dataset.analysisId, button.dataset.disposition)));
}

async function saveLiveReview(analysisId, disposition) {
  try {
    const response = await fetch(`/api/network/analyses/${encodeURIComponent(analysisId)}/review`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': await csrfToken() },
      body: JSON.stringify({ disposition }),
    });
    const data = await readJson(response);
    if (!response.ok) throw new Error(data.error || 'Unable to save the review.');
    setNotice('#monitor-notice', `Saved human review: ${String(data.review.disposition).replace('_', ' ')}. This does not retrain the model automatically.`);
    await loadMonitorStatus();
  } catch (error) {
    setNotice('#monitor-notice', error.message || 'Unable to save the review.', true);
  }
}

async function loadMonitorStatus() {
  try {
    const response = await fetch('/api/monitor/status', { cache: 'no-store' });
    const data = await readJson(response);
    if (response.status === 401 || response.status === 403) {
      setNotice('#monitor-notice', 'Sign in to manage a collector owned by your account.', true);
      document.querySelector('#collector-status').innerHTML = '<p>This page shows only collectors created by your signed-in account.</p>';
      document.querySelector('#events').innerHTML = '<p>Sign in to view your live events.</p>';
      return;
    }
    if (!response.ok) throw new Error(data.error || 'Collector status is unavailable.');
    document.querySelector('#management-card').hidden = false;
    setNotice('#monitor-notice', data.message || 'Collector status loaded.');
    renderCollectors(data.collectors || []);
    renderEvents(data.recent_observations || []);
  } catch (error) {
    setNotice('#monitor-notice', error.message || 'Collector status is temporarily unavailable.', true);
  }
}

async function setCollectorCommand(collectorId, command) {
  try {
    const response = await fetch('/api/monitor/collector-state', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': await csrfToken() },
      body: JSON.stringify({ collector_id: collectorId, command }),
    });
    const data = await readJson(response);
    if (!response.ok) throw new Error(data.error || 'The collector command failed.');
    setNotice('#monitor-notice', data.message || 'Collector command accepted.');
    await loadMonitorStatus();
  } catch (error) {
    setNotice('#monitor-notice', error.message || 'The collector command could not be sent.', true);
  }
}

async function revokeCollector(collectorId) {
  if (!window.confirm('Revoke this collector credential? Its connected agent will immediately lose access.')) return;
  try {
    const response = await fetch('/api/monitor/revoke', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': await csrfToken() },
      body: JSON.stringify({ collector_id: collectorId }),
    });
    const data = await readJson(response);
    if (!response.ok) throw new Error(data.error || 'The collector could not be revoked.');
    setNotice('#monitor-notice', data.message || 'Collector credential revoked.');
    await loadMonitorStatus();
  } catch (error) {
    setNotice('#monitor-notice', error.message || 'The collector could not be revoked.', true);
  }
}

function downloadSetupFile(setupFile) {
  const content = new Blob([JSON.stringify(setupFile, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(content);
  const link = document.createElement('a');
  link.href = url;
  link.download = `CyberDefenseAI-${setupFile.collector_id}-setup.json`;
  document.body.append(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 0);
  setNotice('#enrollment-notice', 'Private setup file downloaded. Open start_live_collector.cmd from this project folder and approve the Windows permission request.');
}

async function enrollCollector(event) {
  event.preventDefault();
  const name = document.querySelector('#collector-name').value.trim();
  try {
    const response = await fetch('/api/monitor/enrollment', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': await csrfToken() },
      body: JSON.stringify({ name, start_capture: true }),
    });
    const data = await readJson(response);
    if (!response.ok) throw new Error(data.error || 'The collector credential could not be created.');
    downloadSetupFile({
      format: 'cyberdefenseai-live-collector-v1',
      api_url: data.api_url,
      collector_id: data.collector_id,
      collector_token: data.token,
      allow_insecure_http: /^http:\/\/(localhost|127\.0\.0\.1|\[::1\])(?::\d+)?$/i.test(data.api_url),
    });
    document.querySelector('#credential').hidden = false;
    event.target.reset();
    await loadMonitorStatus();
  } catch (error) {
    setNotice('#enrollment-notice', error.message || 'The collector credential could not be created.', true);
  }
}

document.querySelector('#enrollment-form').addEventListener('submit', enrollCollector);
async function refresh() {
  await Promise.all([loadMonitorStatus(), loadLatest()]);
}
refresh();
monitorTimer = window.setInterval(refresh, 5000);
window.addEventListener('beforeunload', () => window.clearInterval(monitorTimer));

const escapeHtml = value => String(value ?? '').replace(/[&<>'"]/g, char => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', "'": '&#39;', '"': '&quot;' }[char]));
const formatCount = value => new Intl.NumberFormat('en-US').format(Number(value) || 0);

async function responseJson(response) {
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || data.message || 'The service is temporarily unavailable.');
  return data;
}

function metricCard(label, value, detail, tone = '') {
  return `<article class="soc-metric ${tone}"><span class="metric-corner" aria-hidden="true"></span><small>${escapeHtml(label)}</small><strong>${escapeHtml(value)}</strong><p>${escapeHtml(detail)}</p></article>`;
}

function runtimeCard(label, value, type = '') {
  return `<article class="runtime-card ${type}"><span class="runtime-indicator" aria-hidden="true"></span><div><small>${escapeHtml(label)}</small><strong>${escapeHtml(value || 'Not configured')}</strong></div></article>`;
}

function displayTime() {
  return new Intl.DateTimeFormat(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit' }).format(new Date());
}

function setDashboardState(status) {
  const systemState = document.querySelector('#system-state');
  const isAvailable = String(status.status || '').toLowerCase() === 'available';
  systemState.textContent = isAvailable ? 'AI DEFENCE SYSTEM ONLINE' : 'AI DEFENCE SYSTEM DEGRADED';
  systemState.parentElement.classList.toggle('degraded', !isAvailable);
  document.querySelector('#refresh-time').textContent = displayTime();
}

function renderMetrics(stats) {
  const network = stats.network || {};
  const social = stats.social_media || {};
  document.querySelector('#soc-metrics').innerHTML = [
    metricCard('Total Investigations', formatCount(stats.total_analyses), `${formatCount(network.total_analyses)} network · ${formatCount(social.total_analyses)} social`, 'metric-primary'),
    metricCard('Attack Detections', formatCount(network.attacks_detected), 'Detected by the network security pipeline', 'metric-alert'),
    metricCard('Social Threat Cases', formatCount(social.total_threats), 'Social findings marked for review', 'metric-social'),
    metricCard('Threat Intelligence Matches', '—', 'Aggregate match count is not exposed by the current API', 'metric-unavailable'),
    metricCard('MCP Tool Requests', '—', 'Aggregate request count is not exposed by the current API', 'metric-unavailable'),
    metricCard('Generated Reports', formatCount(social.total_analyses), 'One evidence report is created per social assessment', 'metric-report'),
  ].join('');
}

function renderRuntime(components) {
  const services = [
    ['Network detector', components.manual_binary_detector],
    ['Full-flow classifier', components.full_flow_attack_classifier],
    ['Explainability', components.full_flow_explainability],
    ['Social assessment', components.social_assessment],
    ['Live telemetry', components.live_monitor],
    ['Response policy', components.firewall_enforcement],
  ];
  document.querySelector('#runtime-services').innerHTML = services.map(([label, value], index) => runtimeCard(label, value, index < 4 ? 'active' : '')).join('');
}

async function loadOverview() {
  const notice = document.querySelector('#notice');
  try {
    const [stats, status] = await Promise.all([
      fetch('/api/combined-statistics').then(responseJson),
      fetch('/api/status').then(responseJson),
    ]);
    notice.textContent = status.message || 'Services are available.';
    notice.classList.remove('error');
    setDashboardState(status);
    renderMetrics(stats);
    renderRuntime(status.components || {});
  } catch (error) {
    notice.textContent = error.message || 'Dashboard data is temporarily unavailable.';
    notice.classList.add('error');
    document.querySelector('#system-state').textContent = 'STATUS UNAVAILABLE';
    document.querySelector('#soc-metrics').innerHTML = '<article class="soc-metric metric-loading">Dashboard metrics are unavailable. Refresh to retry.</article>';
    document.querySelector('#runtime-services').innerHTML = '<article class="runtime-card">Component status is temporarily unavailable.</article>';
  }
}

loadOverview();
window.setInterval(loadOverview, 30000);

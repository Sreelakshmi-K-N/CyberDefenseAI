function addCard(container, label, value) {
  const card = document.createElement('article');
  card.className = 'card';
  const labelNode = document.createElement('small');
  labelNode.textContent = label;
  const valueNode = document.createElement('h2');
  valueNode.textContent = value;
  card.append(labelNode, valueNode);
  container.append(card);
}

function renderMetricRows(containerId, labels, values) {
  const container = document.querySelector(`#${containerId}`);
  container.replaceChildren();
  const ceiling = Math.max(...values.map(value => Number(value) || 0), 1);
  labels.forEach((label, index) => {
    const value = Number(values[index]) || 0;
    const row = document.createElement('div');
    row.className = 'metric-row';
    const heading = document.createElement('div');
    heading.className = 'metric-label';
    const labelNode = document.createElement('span');
    labelNode.textContent = label;
    const valueNode = document.createElement('strong');
    valueNode.textContent = String(value);
    heading.append(labelNode, valueNode);
    const meter = document.createElement('progress');
    meter.max = ceiling;
    meter.value = value;
    meter.setAttribute('aria-label', `${label}: ${value}`);
    row.append(heading, meter);
    container.append(row);
  });
}

async function loadAnalytics() {
  const notice = document.querySelector('#notice');
  const summary = document.querySelector('#summary');
  try {
    const [statsResponse, historyResponse] = await Promise.all([
      fetch('/api/combined-statistics'),
      fetch('/api/combined-history'),
    ]);
    const stats = await statsResponse.json();
    const history = await historyResponse.json();
    if (!statsResponse.ok || !historyResponse.ok) throw new Error();

    summary.replaceChildren();
    [
      ['Total analyses', stats.total_analyses || 0],
      ['Threats detected', stats.attacks_detected || 0],
      ['High-risk social findings', stats.social_media?.high_risk_threats || 0],
      ['Average risk score', `${stats.average_risk_score || 0}%`],
    ].forEach(([label, value]) => addCard(summary, label, value));

    const total = Number(stats.total_analyses) || 0;
    const threats = Number(stats.attacks_detected) || 0;
    renderMetricRows('threatChart', ['Threats detected', 'No threats'], [threats, Math.max(0, total - threats)]);

    const severity = stats.severity_distribution || {};
    const severityLabels = Object.keys(severity);
    renderMetricRows('severityChart', severityLabels.length ? severityLabels : ['No data'], severityLabels.length ? Object.values(severity) : [0]);

    const days = {};
    (Array.isArray(history) ? history : []).forEach(item => {
      const day = String(item.timestamp || '').slice(0, 10);
      if (day) days[day] = (days[day] || 0) + 1;
    });
    const dayLabels = Object.keys(days).sort().slice(-7);
    renderMetricRows('activityChart', dayLabels.length ? dayLabels : ['No data'], dayLabels.length ? dayLabels.map(day => days[day]) : [0]);
    notice.textContent = total ? 'Analytics updated successfully.' : 'No data available yet. Complete an analysis to populate the charts.';
  } catch {
    notice.textContent = 'Analytics are temporarily unavailable.';
    notice.className = 'notice error';
  }
}

loadAnalytics();
window.setInterval(loadAnalytics, 30000);

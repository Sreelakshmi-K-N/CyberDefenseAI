const escapeHtml = value => String(value ?? '').replace(/[&<>'"]/g, char => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', "'": '&#39;', '"': '&quot;' }[char]));

async function readJson(response) {
  try {
    return await response.json();
  } catch {
    throw new Error('The assessment service returned an invalid response.');
  }
}

async function csrfToken() {
  // The shared shell normally supplies this helper. Keep the assessment
  // functional even if a browser is holding an older shell asset in cache.
  if (typeof window.csrf === 'function') return window.csrf();
  const response = await fetch('/api/csrf-token', { credentials: 'same-origin', cache: 'no-store' });
  const data = await readJson(response);
  if (!response.ok || !data.csrf_token) throw new Error(data.error || 'Unable to establish a secure session.');
  return data.csrf_token;
}

function resultItem(label, value, tone = '') {
  return `<article class="result-item ${tone}"><span>${escapeHtml(label)}</span><strong>${escapeHtml(value)}</strong></article>`;
}

function assessmentLabel(detection, severity) {
  if (!detection.is_attack) return 'No suspicious pattern found';
  if (String(severity).toLowerCase() === 'low') return 'Potential attack - low-priority review';
  if (['medium', 'high', 'critical'].includes(String(severity).toLowerCase())) return 'Potential attack - review required';
  return 'Potential attack - review';
}

function renderResult(result) {
  const detection = result.detection || {};
  const classification = result.classification || {};
  const risk = result.risk_assessment || {};
  const hasRisk = Number.isFinite(Number(risk.risk_score));
  const severity = risk.severity || 'Not available';
  const tone = severity.toLowerCase() === 'high' ? 'high' : (severity.toLowerCase() === 'medium' ? 'medium' : 'low');
  const scope = classification.availability || 'Binary assessment only; full-flow category classification is unavailable for manual input.';
  const probabilities = detection.probabilities || {};
  const rawProbability = detection.confidence == null ? 'Not available' : `${detection.confidence}%`;
  const classProbabilities = (probabilities['0'] == null || probabilities['1'] == null)
    ? 'Not available'
    : `Normal ${probabilities['0']}% · Attack ${probabilities['1']}%`;
  const assessment = assessmentLabel(detection, severity);
  document.querySelector('#result').innerHTML = `<div class="result-panel">${[
    resultItem('ASSESSMENT', assessment, detection.is_attack ? tone : 'low'),
    resultItem('RAW MODEL RESULT', detection.prediction || 'Unavailable', detection.is_attack ? 'high' : 'low'),
    resultItem('RAW MODEL VOTE PROBABILITY', rawProbability),
    resultItem('CLASS PROBABILITIES', classProbabilities),
    resultItem('ATTACK CATEGORY', classification.attack_type || 'Not available'),
    resultItem('RISK SCORE', hasRisk ? `${risk.risk_score}%` : 'Not available', tone),
    resultItem('SEVERITY', severity, tone),
    resultItem('SAVED ANALYSIS', result.analysis_id || 'Saved'),
    resultItem('SCOPE', scope),
  ].join('')}</div>`;
}

const analysisForm = document.querySelector('#analysis-form');
const analysisNotice = document.querySelector('#notice');

if (!analysisForm || !analysisNotice) {
  throw new Error('Manual assessment controls are unavailable. Reload the page and try again.');
}

analysisNotice.textContent = 'Ready to run and save a binary assessment.';

analysisForm.addEventListener('submit', async event => {
  event.preventDefault();
  const form = event.currentTarget;
  const notice = analysisNotice;
  const submit = form.querySelector('button[type="submit"]');
  if (!form.reportValidity()) return;
  submit.disabled = true;
  notice.className = 'notice';
  notice.textContent = 'Running the saved binary assessment…';
  try {
    const response = await fetch('/api/manual-analysis', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': await csrfToken() },
      body: JSON.stringify(Object.fromEntries(new FormData(form))),
    });
    const data = await readJson(response);
    if (!response.ok) throw new Error(data.error || 'The assessment could not be completed.');
    if (!data.result || typeof data.result !== 'object') throw new Error('The assessment did not return a result.');
    const alertStatus = data.result.email_alert_status;
    const alertMessage = alertStatus === 'Email sent'
      ? ' A high-risk alert was sent to your registered email.'
      : alertStatus === 'Email notification unavailable'
        ? ' The high-risk alert could not be emailed; check the mail configuration.'
        : '';
    notice.textContent = `Binary assessment completed and saved to your history.${alertMessage}`;
    renderResult(data.result);
  } catch (error) {
    notice.textContent = error.message || 'Assessment failed.';
    notice.className = 'notice error';
    document.querySelector('#result').innerHTML = '';
  } finally {
    submit.disabled = false;
  }
});

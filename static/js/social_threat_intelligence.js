const escapeHtml = value => String(value ?? '').replace(/[&<>'"]/g, char => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', "'": '&#39;', '"': '&quot;' }[char]));
const levelClass = level => `level-${String(level).toLowerCase()}`;
const evidenceList = items => (items || []).map(item => `<li>${escapeHtml(item)}</li>`).join('') || '<li>No evidence was recorded.</li>';
const percentage = value => `${Math.round(Number(value) * 10000) / 100}%`;

function moduleCard(title, lines) {
  return `<article class="module"><h3>${escapeHtml(title)}</h3><ul>${evidenceList(lines)}</ul></article>`;
}

function renderReviewFeedback(analysisId) {
  const panel = document.querySelector('#review-feedback');
  if (!analysisId) {
    panel.textContent = 'Feedback becomes available after an assessment is saved.';
    return;
  }
  panel.innerHTML = `
    <div class="review-actions">
      <button class="review-action" type="button" data-disposition="true_positive">Correct detection</button>
      <button class="review-action" type="button" data-disposition="false_positive">False positive</button>
      <button class="review-action" type="button" data-disposition="uncertain">Unsure</button>
    </div>
    <label>Optional reviewer notes<textarea id="review-notes" maxlength="1000"></textarea></label>
    <p class="review-status" id="review-status"></p>`;
  panel.querySelectorAll('[data-disposition]').forEach(button => button.addEventListener('click', async () => {
    const status = panel.querySelector('#review-status');
    const disposition = button.dataset.disposition;
    panel.querySelectorAll('button').forEach(control => { control.disabled = true; });
    status.textContent = 'Saving reviewer outcome…';
    try {
      const response = await fetch(`/api/social/analyses/${encodeURIComponent(analysisId)}/review`, {
        method: 'PUT', credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': await window.csrf() },
        body: JSON.stringify({ disposition, notes: panel.querySelector('#review-notes').value }),
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || 'Unable to save reviewer outcome.');
      status.textContent = `Saved: ${String(data.review.disposition).replace('_', ' ')}.`;
    } catch (error) {
      status.textContent = error.message || 'Unable to save reviewer outcome.';
    } finally {
      panel.querySelectorAll('button').forEach(control => { control.disabled = false; });
    }
  }));
}

function capabilityText(payload) {
  const model = payload.model || {};
  if (!model.available) return 'Rule evidence is active. The validated URL model is unavailable, so no ML URL predictions will be used.';
  const hybrid = model.evaluation?.hybrid;
  const measured = hybrid?.f1 == null ? '' : ` Held-out dataset F1: ${percentage(hybrid.f1)}.`;
  return `Validated hybrid URL model active${model.model_version ? ` (${model.model_version})` : ''}.${measured}`;
}

async function loadCapabilityStatus() {
  const notice = document.querySelector('#capability-status');
  try {
    const response = await fetch('/api/social/status', { credentials: 'same-origin' });
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.error || 'Social capability status is unavailable.');
    notice.textContent = capabilityText(payload);
    notice.className = 'notice capability-status';
  } catch (error) {
    notice.textContent = error.message || 'Social capability status is unavailable. You can still retry after refreshing.';
    notice.className = 'notice capability-status error';
  }
}

function render(result, response) {
  const box = document.querySelector('#results');
  const badge = document.querySelector('#level-badge');
  const model = result.model_status || {};
  const predictions = result.model_predictions || [];
  const usedModel = predictions.some(prediction => prediction.available);
  const likelihood = usedModel && result.confidence_score != null ? percentage(Number(result.confidence_score) / 100) : 'Not evaluated';
  const modelState = usedModel ? 'Validated hybrid URL model used' : (model.available ? 'Validated URL model available' : 'Rule evidence only');
  const method = result.assessment_method || 'Evidence-based social assessment';
  const evidence = result.evidence || [];
  const meta = [
    result.case_id ? `Case: ${result.case_id}` : null,
    response.analysis_id ? `Analysis: ${response.analysis_id}` : null,
    result.rule_set_version ? `Rules: ${result.rule_set_version}` : null,
    `${evidence.length} evidence item${evidence.length === 1 ? '' : 's'}`,
  ].filter(Boolean).join(' · ');

  box.hidden = false;
  badge.textContent = `${result.threat_level} risk`;
  badge.className = `level-badge ${levelClass(result.threat_level)}`;
  document.querySelector('#summary').innerHTML = `
    <article class="result-item ${result.risk_score >= 55 ? 'high' : result.risk_score >= 30 ? 'medium' : 'low'}"><span>RISK PRIORITY</span><strong>${escapeHtml(result.risk_score)} / 100</strong></article>
    <article class="result-item"><span>URL MODEL LIKELIHOOD</span><strong>${escapeHtml(likelihood)}</strong></article>
    <article class="result-item"><span>MODEL STATE</span><strong>${escapeHtml(modelState)}</strong></article>
    <article class="result-item"><span>THREAT CATEGORY</span><strong>${escapeHtml(result.threat_category)}</strong></article>
    <article class="result-item"><span>REVIEW STATUS</span><strong>${result.mandatory_human_review ? 'Human review required' : 'Human review recommended'}</strong></article>
    ${response.report_url ? `<a class="action" href="${escapeHtml(response.report_url)}">Download report (PDF)</a>` : ''}
    ${response.report_json_url ? `<a class="action" href="${escapeHtml(response.report_json_url)}">Download evidence (JSON)</a>` : ''}`;
  document.querySelector('#explanation').innerHTML = evidenceList(result.explanation);
  document.querySelector('#action').textContent = result.recommended_action || 'No additional action is required.';

  const tools = (result.tool_results || []).map(tool => `${tool.tool || 'Tool'}: ${tool.mode || 'unavailable'} — ${tool.message || 'No message.'}`);
  const predictionLines = predictions.flatMap(prediction => prediction.available
    ? [`${prediction.url}: ${prediction.prediction} (${percentage(prediction.hybrid_probability)} hybrid probability)`, ...(prediction.explanation?.signals || []).map(signal => `Model input: ${signal}`)]
    : `${prediction.url || 'URL model'}: ${prediction.reason || 'unavailable'}`);
  const correlations = (result.correlations || []).map(item => `${item.relation_type}: ${item.confidence} candidate (${item.evidence?.scope || 'submitted evidence'})`);
  const llm = result.llm_investigation || {};
  const hybrid = model.evaluation?.hybrid;
  const modelLines = model.available
    ? [`Model version: ${model.model_version || 'not reported'}`, `Feature contract: ${model.feature_contract || 'not reported'}`, model.integrity?.verified ? `Model integrity: verified${model.integrity.signed ? ' and signed' : ''}` : 'Model integrity: unavailable', hybrid?.f1 == null ? 'No held-out metric was reported.' : `Held-out hybrid F1: ${percentage(hybrid.f1)}`, result.confidence_status || 'No calibrated prediction available.']
    : [`Unavailable: ${model.reason || 'No validated model bundle.'}`, result.confidence_status || 'Rule evidence remains available.'];

  document.querySelector('#investigation').innerHTML = `
    <p class="investigation-meta">${escapeHtml(method)}. ${escapeHtml(meta)}</p>
    ${[
      moduleCard('URL model', modelLines),
      moduleCard('Authorised intelligence tools', tools.length ? tools : ['No URL intelligence tool was used.']),
      moduleCard('Decision policy', [
        `Policy: ${result.scoring?.policy_version || 'not reported'}`,
        `Content-rule priority: ${result.scoring?.components?.content_rule_risk ?? 0}`,
        `URL-intelligence priority: ${result.scoring?.components?.url_intelligence_risk ?? 0}`,
        `External-reputation priority: ${result.scoring?.components?.external_reputation_risk ?? 0}`,
        result.scoring?.note || 'Independent evidence is combined conservatively.',
      ]),
      moduleCard('Cross-platform candidates', correlations.length ? correlations : ['No same-user cross-platform candidate relationship was found.']),
      moduleCard('LLM investigation', [`Status: ${llm.status || 'not configured'}`, llm.explanation || 'No LLM explanation was used.']),
      moduleCard('URL predictions', predictionLines.length ? predictionLines : ['No complete HTTP(S) URL was supplied.']),
    ].join('')}`;
  document.querySelector('#modules').innerHTML = (result.modules || []).map(module => `<article class="module"><h3>${escapeHtml(module.module)}</h3><span class="module-score ${module.score ? 'detected' : 'clear'}">${module.score ? 'Indicator score: ' : 'No indicators: '}${escapeHtml(module.score)} / 100</span>${module.signals?.length ? `<ul>${module.signals.map(signal => `<li>${escapeHtml(signal)}</li>`).join('')}</ul>` : '<small>No configured indicators detected.</small>'}</article>`).join('');
  renderReviewFeedback(response.analysis_id);
  box.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

document.querySelector('#threat-form').addEventListener('submit', async event => {
  event.preventDefault();
  const form = new FormData(event.currentTarget);
  const payload = Object.fromEntries(form);
  payload.default_profile_picture = form.get('default_profile_picture') === 'on';
  payload.allow_external_reputation = form.get('allow_external_reputation') === 'on';
  for (const field of ['followers', 'following', 'account_age_days']) payload[field] = payload[field] === '' ? 0 : Number(payload[field]);

  const notice = document.querySelector('#notice');
  const button = document.querySelector('#investigate-button');
  button.disabled = true;
  button.setAttribute('aria-busy', 'true');
  notice.textContent = 'Investigating submitted evidence…';
  notice.className = 'notice';
  try {
    const response = await fetch('/api/social/threat-intelligence', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': await window.csrf() },
      body: JSON.stringify(payload),
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || 'Assessment failed.');
    notice.textContent = data.email_alert_status === 'Email sent'
      ? 'High-risk assessment complete. An alert was sent to your registered email and the report is ready.'
      : data.email_alert_status === 'Email notification unavailable'
        ? 'High-risk assessment complete. The report was saved, but the email alert is unavailable.'
        : 'Assessment complete. Your report is ready.';
    render(data.result, data);
  } catch (error) {
    notice.textContent = error.message || 'Unable to complete the assessment.';
    notice.className = 'notice error';
  } finally {
    button.disabled = false;
    button.removeAttribute('aria-busy');
  }
});

loadCapabilityStatus();

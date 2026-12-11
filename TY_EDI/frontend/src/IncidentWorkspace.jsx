import { useEffect, useState } from 'react';
import ShapExplanation from './ShapExplanation.jsx';

const STATUSES = {
  awaiting_review: 'Awaiting approval',
  dry_run_completed: 'Replay complete',
  dry_run_failed: 'Verification failed',
  rejected: 'Rejected',
  policy_active: 'Policy active',
  policy_rolled_back: 'Rolled back',
};

function Status({ value }) {
  return <span className={'case-status ' + value}>{STATUSES[value]}</span>;
}

function PolicyDetails({ policy }) {
  return policy && (
    <dl className="rehearsal-policy">
      <div><dt>Policy scope</dt><dd>{policy.match}</dd></div>
      <div><dt>Rule</dt><dd>{policy.rule}</dd></div>
    </dl>
  );
}

function SimulationResult({ incident }) {
  const result = incident.verification;
  const events = result?.events;
  const blocked = events?.filter(event => event.type === 'attack' && event.after === 'Blocked').length;
  return (
    <section className="case-section simulation-result" aria-labelledby="simulation-heading" aria-live="polite">
      <h3 id="simulation-heading">Policy replay result</h3>
      {!result ? <p>Rejected. No response was run.</p> : (
        <>
          {result.action && <p><strong>{result.action.title}</strong> · {result.action.setting_label}: {result.action.value}</p>}
          {incident.decision === 'approve_with_changes' && <PolicyDetails policy={result.policy} />}
          {events ? (
            <>
              <p className="simulation-summary"><strong>{blocked} of {result.before} mock attack attempts blocked</strong>
                {' · '}{result.control.allowed} of {result.control.total} benign requests allowed</p>
              <table className="simulation-events">
                <thead><tr><th scope="col">Replayed traffic</th><th scope="col">Before</th><th scope="col">After approval</th></tr></thead>
                <tbody>
                  {events.map(event => (
                    <tr key={event.label}>
                      <th scope="row">
                        {event.type === 'attack' ? 'Attack ' + event.label.toLowerCase() : 'Benign control'}
                        {event.traffic && <small>{event.time_ms} ms · {event.traffic}</small>}
                      </th>
                      <td>{event.before_status ? 'HTTP ' + event.before_status : event.before}</td>
                      <td>
                        <span className={'simulation-badge ' + event.after.toLowerCase()}>
                          {event.after_status ? 'HTTP ' + event.after_status + ' · ' : ''}{event.after}
                        </span>
                        {event.reason && <small>{event.reason}</small>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </>
          ) : <p>{result.detail}</p>}
          <p>{result.passed ? 'Verification passed in the rehearsal.' : 'Verification failed.'}</p>
        </>
      )}
      {incident.note && <p>Reviewer note: {incident.note}</p>}
    </section>
  );
}

function EndpointPolicy({ policy, requestPolicy, busy }) {
  const [checks, setChecks] = useState({});
  const [checking, setChecking] = useState(false);
  const [error, setError] = useState('');
  const active = policy.applied_at && !policy.rolled_back_at;
  const phase = active ? 'Policy active' : policy.rolled_back_at ? 'After rollback' : 'Before approval';

  async function checkEndpoint() {
    setChecking(true);
    setError('');
    try {
      const responses = await Promise.all(['health', 'a'.repeat(policy.max_query_length + 1)].map(q =>
        fetch(policy.path + '?' + new URLSearchParams({ q }), { cache: 'no-store' })));
      setChecks(current => ({ ...current, [phase]: responses.map(response => response.status) }));
    } catch {
      setError('Could not reach the search endpoint.');
    } finally {
      setChecking(false);
    }
  }

  return (
    <section className="case-section" aria-labelledby="endpoint-heading">
      <div className="case-section-heading">
        <h3 id="endpoint-heading">Enforce on the AEGIS search endpoint</h3>
        <span className="case-engine">Live application policy</span>
      </div>
      <p><code>{policy.path}</code> returns HTTP 403 for queries longer than {policy.max_query_length} characters while this rule is active.</p>
      <div className="review-actions">
        <button type="button" className="secondary-button" disabled={busy || checking} onClick={checkEndpoint}>Check endpoint</button>
        {policy.available && <button type="button" className="primary-button" disabled={busy || checking}
          onClick={() => requestPolicy('deploy-policy')}>Approve and apply rule</button>}
        {active && <button type="button" className="secondary-button" disabled={busy || checking}
          onClick={() => requestPolicy('rollback-policy')}>Roll back rule</button>}
      </div>
      {error && <p className="notice error" role="alert">{error}</p>}
      {Object.keys(checks).length > 0 && (
        <table className="simulation-events" aria-label="Search endpoint HTTP checks" aria-live="polite">
          <thead><tr><th scope="col">Stage</th><th scope="col">Normal query</th><th scope="col">Over-length query</th></tr></thead>
          <tbody>{Object.entries(checks).map(([stage, [normal, long]]) => (
            <tr key={stage}><th scope="row">{stage}</th><td>HTTP {normal}</td><td>HTTP {long}</td></tr>
          ))}</tbody>
        </table>
      )}
    </section>
  );
}

function IncidentDetail({ incident, review, requestPolicy, busy }) {
  const { investigation, prediction } = incident;
  const [note, setNote] = useState('');
  const [edit, setEdit] = useState(null);
  const options = incident.response_options ?? [];
  const proposed = options.find(option => option.id === investigation.playbook.id);
  const selected = options.find(option => option.id === edit?.playbook_id);
  const changed = selected && (selected.id !== proposed?.id || edit.value !== proposed?.setting.default);
  const awaitingReview = incident.status === 'awaiting_review';
  const proposedBy = investigation.response_source === 'Local language model' ? 'Qwen proposal'
    : investigation.response_source === 'Evidence rules' ? 'Rule-based proposal' : 'Proposed response';

  function chooseResponse(id) {
    const option = options.find(item => item.id === id);
    if (option) setEdit({ playbook_id: id, value: option.setting.default });
  }

  return (
    <article className="panel case-detail">
      <header className="case-header">
        <div>
          <p className="case-reference">Incident #{incident.id} · {incident.sample_name}</p>
          <h2>{prediction.prediction}</h2>
          <p className="case-confidence">{prediction.confidence}% LightGBM probability</p>
        </div>
        <Status value={incident.status} />
      </header>
      <div className="case-content">
        <ShapExplanation className="case-section" headingId="incident-shap" attributions={prediction.attributions}
          prediction={prediction.prediction} />
        <section className="case-section response-preview" aria-labelledby="proposal-heading">
          <div className="case-section-heading">
            <h3 id="proposal-heading">{proposedBy}</h3>
            <span className="case-engine">{incident.proposal_policy?.kind || 'Policy review'}</span>
          </div>
          <p className="proposed-action"><strong>{investigation.playbook.title}</strong></p>
          <p>{investigation.playbook.operation || investigation.playbook.preview}</p>
          {investigation.response_reason && <p><strong>Why this action?</strong> {investigation.response_reason}</p>}
          <PolicyDetails policy={incident.proposal_policy} />
          {!incident.proposal_policy && incident.proposal_setting && <p><strong>Proposed setting</strong> · {incident.proposal_setting.label} · {incident.proposal_setting.default}</p>}
        </section>
        {incident.endpoint_policy && (incident.endpoint_policy.available || incident.endpoint_policy.applied_at) && (
          <EndpointPolicy policy={incident.endpoint_policy} requestPolicy={action => requestPolicy(action, note)} busy={busy} />
        )}
        {awaitingReview ? (
          <section className="case-section" aria-labelledby="decision-heading">
            <h3 id="decision-heading">Analyst decision</h3>
            <details className="review-details">
              <summary>Add reviewer note</summary>
              <textarea aria-label="Reviewer note" value={note} onChange={event => setNote(event.target.value)}
                disabled={busy} maxLength={500} rows={2} />
            </details>
            {selected ? (
              <div className="response-editor">
                <div className="response-settings">
                  <label>Response
                    <select value={selected.id} onChange={event => chooseResponse(event.target.value)} disabled={busy}>
                      {options.map(option => <option key={option.id} value={option.id}>{option.title}</option>)}
                    </select>
                  </label>
                  <label>{selected.setting.label}
                    <select value={String(edit.value)} disabled={busy}
                      onChange={event => setEdit({ ...edit, value: selected.setting.choices[event.target.selectedIndex] })}>
                      {selected.setting.choices.map(value => <option key={value} value={String(value)}>{value}</option>)}
                    </select>
                  </label>
                </div>
                <div className="review-actions">
                  <button className="secondary-button" type="button" disabled={busy} onClick={() => setEdit(null)}>Cancel edits</button>
                  <button className="primary-button" type="button" disabled={busy || !changed}
                    onClick={() => review('approve_with_changes', note, edit)}>Approve with changes</button>
                </div>
              </div>
            ) : (
              <div className="review-actions">
                <button className="secondary-button" type="button" disabled={busy} onClick={() => review('reject', note)}>Reject</button>
                {proposed && <button className="secondary-button" type="button" disabled={busy}
                  onClick={() => chooseResponse(proposed.id)}>Edit response</button>}
                <button className="primary-button" type="button" disabled={busy}
                  onClick={() => review('approve', note)}>{busy ? 'Running replay…' : 'Approve replay'}</button>
              </div>
            )}
          </section>
        ) : incident.decision !== 'approve_policy' && <SimulationResult incident={incident} />}
        <details className="case-section case-audit">
          <summary>Incident details and report</summary>
          {prediction.mitre?.technique_id && <p>MITRE ATT&amp;CK · {prediction.mitre.technique_id} · {prediction.mitre.technique_name}</p>}
          <p><strong>Follow-up</strong> · {investigation.followup}</p>
          <ol className="case-timeline">
            {incident.events.map((event, index) => (
              <li key={index}>
                <div><strong>{event.stage}</strong><time dateTime={event.created_at}>{new Date(event.created_at).toLocaleString()}</time></div>
                <p>{event.detail}</p>
              </li>
            ))}
          </ol>
          <a className="report-link" href={'/api/incidents/' + incident.id + '/report'} download>Download report</a>
        </details>
      </div>
    </article>
  );
}

export default function IncidentWorkspace({ api, selectedId, select }) {
  const [incidents, setIncidents] = useState(null);
  const [incident, setIncident] = useState(null);
  const [attempt, setAttempt] = useState(0);
  const [listError, setListError] = useState('');
  const [detailError, setDetailError] = useState(null);
  const [reviewError, setReviewError] = useState(null);
  const [busyId, setBusyId] = useState(null);
  const chosen = selectedId ?? incidents?.[0]?.id;

  useEffect(() => {
    const controller = new AbortController();
    api('/incidents', { signal: controller.signal })
      .then(items => { if (!controller.signal.aborted) setIncidents(items); })
      .catch(failure => { if (!controller.signal.aborted) setListError(failure.message); });
    return () => controller.abort();
  }, [api, attempt]);

  useEffect(() => {
    if (!chosen) return;
    const controller = new AbortController();
    api('/incidents/' + chosen, { signal: controller.signal })
      .then(item => {
        if (!controller.signal.aborted) {
          setDetailError(null);
          setIncident(item);
        }
      })
      .catch(failure => {
        if (!controller.signal.aborted) setDetailError({ id: chosen, message: failure.message });
      });
    return () => controller.abort();
  }, [api, chosen, attempt]);

  async function submitIncidentAction(action, body) {
    const id = incident.id;
    setBusyId(id);
    setReviewError(null);
    try {
      const updated = await api('/incidents/' + id + '/' + action, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      setIncident(current => current?.id === id ? updated : current);
      setIncidents(items => items?.map(item => item.id === id ? { ...item, status: updated.status } : item));
    } catch (failure) {
      setReviewError({ id, message: failure.message });
    } finally {
      setBusyId(null);
    }
  }

  function retry() {
    setListError('');
    setDetailError(null);
    setAttempt(current => current + 1);
  }

  const activeError = listError || (detailError?.id === chosen ? detailError?.message : '');
  const activeReviewError = reviewError?.id === chosen ? reviewError?.message : '';

  return (
    <>
      <header className="page-heading">
        <div>
          <h1>Incidents</h1>
          
        </div>
        <span className="source-badge"><span className="indicator" aria-hidden="true" /> Simulation only</span>
      </header>
      {activeError && (
        <div className="notice error" role="alert">
          {activeError} <button className="text-button" onClick={retry}>Retry</button>
        </div>
      )}
      {!incidents && !listError && <p className="notice" role="status">Loading incident history…</p>}
      {incidents?.length === 0 && (
        <p className="notice">No incidents yet. Analyze a recorded attack in Detection and choose Investigate.</p>
      )}
      {incidents?.length > 0 && (
        <div className="incident-layout">
          <section className="panel incident-list" aria-labelledby="history-heading">
            <h2 id="history-heading">Incident history</h2>
            {incidents.map(item => (
              <button key={item.id} type="button" aria-current={item.id === chosen ? 'true' : undefined}
                disabled={busyId != null} onClick={() => select(item.id)}>
                <span><strong>#{item.id} · {item.label}</strong><small>{item.sample_name}</small></span>
                <Status value={item.status} />
              </button>
            ))}
          </section>
          <div className="incident-main">
            {activeReviewError && <p className="notice error" role="alert">{activeReviewError}</p>}
            {incident?.id === chosen && (
              <IncidentDetail key={incident.id} incident={incident} busy={busyId === incident.id}
                review={(decision, note, changes) => submitIncidentAction('review', { decision, note, changes })}
                requestPolicy={(action, note) => submitIncidentAction(action, { note })} />
            )}
            {incident?.id !== chosen && !activeError && <p className="notice" role="status">Loading incident details…</p>}
          </div>
        </div>
      )}
    </>
  );
}

import { useEffect, useRef, useState } from 'react';
import IncidentWorkspace from './IncidentWorkspace.jsx';
import ShapExplanation from './ShapExplanation.jsx';

const API_BASE = '/api';
const count = new Intl.NumberFormat('en');

async function api(path, options) {
  const response = await fetch(API_BASE + path, options);
  if (!response.headers.get('content-type')?.includes('application/json')) {
    throw new Error('The detection API is unavailable. Check that the backend is running.');
  }
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || 'The request failed.');
  return data;
}

function WorkspaceNav({ page, select }) {
  return (
    <aside className="sidebar">
      <div className="identity">
        <span className="brand-mark" aria-hidden="true">A</span>
        <div>
          <div className="brand-name">AEGIS</div>
          <div className="brand-description">Intrusion detection</div>
        </div>
      </div>
      <nav className="workspace-nav" aria-label="Workspace">
        <button type="button" aria-current={page === 'detection' ? 'page' : undefined}
          onClick={() => select('detection')}>
          <span className="nav-icon radar-icon" aria-hidden="true" /> Detection
        </button>
        <button type="button" aria-current={page === 'incidents' ? 'page' : undefined}
          onClick={() => select('incidents')}>
          <span className="nav-icon incident-icon" aria-hidden="true" /> Incidents
        </button>
        <button type="button" aria-current={page === 'evaluation' ? 'page' : undefined}
          onClick={() => select('evaluation')}>
          <span className="nav-icon chart-icon" aria-hidden="true" /> Model evaluation
        </button>
      </nav>
    </aside>
  );
}

function DetectionResult({ sample, prediction }) {
  const status = prediction.is_attack ? 'Potential attack' : 'Benign prediction';
  const score = prediction.confidence.toFixed(1);

  return (
    <section className="prediction" aria-label="Detection result" aria-live="polite">
      <div className="prediction-content">
        <div className="prediction-label">DETECTION RESULT</div>
        <div className={'verdict ' + (prediction.is_attack ? 'verdict-alert' : 'verdict-benign')}>
          <span className="indicator" aria-hidden="true" /> {status}
        </div>
        <h2>{prediction.prediction}</h2>
        <dl className="sample-details">
          <div><dt>Analyzed sample</dt><dd>{sample.sample_id}</dd></div>
          <div><dt>Dataset label</dt><dd>{sample.true_label}</dd></div>
        </dl>
      </div>
      <div className="score-panel">
        <div className="score-ring" style={{ '--score': score + '%' }}>
          <div className="score-inner"><strong>{score}<span>%</span></strong></div>
        </div>
        <span>LightGBM probability</span>
      </div>
    </section>
  );
}

function ResponseGuidance({ prediction, investigate, investigating, investigationError }) {
  return (
    <section className="panel response" aria-labelledby="response-title">
      <div className="panel-heading">
        <h2 id="response-title">Next action</h2>
        <p>{prediction.is_attack ? 'Investigate to see the proposed response and decide whether to run it.' : 'No response needed for this benign prediction.'}</p>
      </div>
      {prediction.is_attack && (
        <div className="investigation-action">
          <button className="primary-button" onClick={investigate} disabled={investigating}>
            {investigating ? 'Investigating…' : 'Investigate'}<span aria-hidden="true">→</span>
          </button>
          {investigationError && <p className="notice error" role="alert">{investigationError}</p>}
        </div>
      )}
    </section>
  );
}

function DetectionWorkspace({ openIncident }) {
  const [filter, setFilter] = useState('');
  const [request, setRequest] = useState({ label: '' });
  const [model, setModel] = useState(null);
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [investigating, setInvestigating] = useState(false);
  const [investigationError, setInvestigationError] = useState('');
  const investigationRequest = useRef(null);

  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    async function analyze() {
      try {
        const details = await api('/model', { signal });
        const selection = request.label || 'sample:' + details.demo_samples[0].id;
        const samplePath = selection.startsWith('sample:')
          ? '/sample?id=' + encodeURIComponent(selection.slice(7))
          : '/random-sample?class=' + encodeURIComponent(selection);
        const sample = await api(samplePath, { signal });
        const prediction = await api('/predict', {
          method: 'POST', signal,
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ features: sample.features }),
        });
        if (signal.aborted) return;
        setModel(details);
        if (!request.label) setFilter(selection);
        setResult({ sample, prediction });
        setLoading(false);
      } catch (failure) {
        if (!signal.aborted) {
          setLoading(false);
          setError(failure.message);
        }
      }
    }
    analyze();
    return () => controller.abort();
  }, [request]);

  function submit(event) {
    event.preventDefault();
    setError('');
    setInvestigationError('');
    setLoading(true);
    setRequest({ label: filter });
  }

  async function investigate() {
    const sampleId = result.sample.id;
    if (investigationRequest.current?.sampleId !== sampleId) {
      investigationRequest.current = { sampleId, requestId: crypto.randomUUID() };
    }
    setInvestigating(true);
    setInvestigationError('');
    try {
      const incident = await api('/incidents', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ sample_id: sampleId, request_id: investigationRequest.current.requestId }),
      });
      investigationRequest.current = null;
      openIncident(incident.id);
    } catch (failure) {
      setInvestigationError(failure.message);
    } finally {
      setInvestigating(false);
    }
  }

  return (
    <>
      <header className="page-heading">
        <div>
          <h1>Traffic detection</h1>
          <p>Classify test traffic and inspect the evidence behind each prediction.</p>
        </div>
        <span className="source-badge"><span className="indicator" aria-hidden="true" /> Recorded dataset</span>
      </header>
      <form className="sample-form panel" onSubmit={submit}>
        <div className="dataset-details">
          <span className="dataset-icon" aria-hidden="true" />
          <div>
            <strong>{model?.dataset || 'LSNM2024 v2'}</strong>
            <p>{model ? count.format(model.sample_count) + ' test packets · ' + model.classes.length + ' classes' : 'Test packet sampler'}</p>
          </div>
        </div>
        <div className="sample-controls">
          <label>
            Sample class
            <select value={filter} onChange={event => setFilter(event.target.value)}
              disabled={!model || loading || investigating}>
              <option value="" disabled>Choose a sample</option>
              {model && (
                <optgroup label="Recorded incidents">
                  {model.demo_samples.map(sample => (
                    <option key={sample.id} value={'sample:' + sample.id}>{sample.label} · recorded</option>
                  ))}
                </optgroup>
              )}
              <option value="ANY">All classes</option>
              {model?.classes.map(label => <option key={label} value={label}>{label}</option>)}
            </select>
          </label>
          <button type="submit" className="primary-button" disabled={loading || investigating}>
            {loading ? 'Analyzing…' : 'Analyze sample'}<span aria-hidden="true">→</span>
          </button>
        </div>
      </form>
      {error && <p className="notice error" role="alert">{error}</p>}
      {loading && <p className="notice" role="status">Analyzing a test packet…</p>}
      {!loading && !error && result && (
        <>
          <DetectionResult sample={result.sample} prediction={result.prediction} />
          <div className="detail-grid">
            <ShapExplanation className="panel shap-panel" headingId="detection-shap" attributions={result.prediction.attributions} prediction={result.prediction.prediction} />
            <ResponseGuidance prediction={result.prediction} investigate={investigate}
              investigating={investigating} investigationError={investigationError} />
          </div>
        </>
      )}
    </>
  );
}

function ModelEvaluation() {
  const [benchmarks, setBenchmarks] = useState(null);
  const [error, setError] = useState('');
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    api('/metrics', { signal: controller.signal })
      .then(data => { if (!controller.signal.aborted) setBenchmarks(data); })
      .catch(failure => { if (!controller.signal.aborted) setError(failure.message); });
    return () => controller.abort();
  }, [attempt]);

  return (
    <>
      <header className="page-heading">
        <div>
          <h1>Model evaluation</h1>
          <p>LightGBM performance across two LSNM2024 v2 test setups.</p>
        </div>
      </header>
      {error && (
        <div className="notice error" role="alert">
          {error}{' '}
          <button className="text-button" onClick={() => { setError(''); setAttempt(attempt + 1); }}>Retry</button>
        </div>
      )}
      {!error && !benchmarks && <p className="notice" role="status">Loading benchmarks…</p>}
      <div className="evaluation-grid">
        {benchmarks?.map((benchmark, index) => {
          const model = benchmark.models.LightGBM;
          return (
            <section key={benchmark.name} className="panel benchmark">
              <div className="panel-heading">
                <h2>{benchmark.name}</h2>
                <p>{benchmark.description}.</p>
              </div>
              <div className="benchmark-body">
                <span className="benchmark-label">{index === 0 ? 'Dashboard model' : 'Separate training run'}</span>
                <dl className="benchmark-metrics">
                  <div><dt>Test accuracy</dt><dd>{(model.accuracy * 100).toFixed(2)}%</dd></div>
                  <div><dt>Macro-F1</dt><dd>{model.macro_f1.toFixed(3)}</dd></div>
                  <div><dt>Benign false-positive rate</dt><dd>{(model.benign_false_positive_rate * 100).toFixed(2)}%</dd></div>
                  <div><dt>Test packets</dt><dd>{count.format(benchmark.test_count)}</dd></div>
                </dl>
                <details className="benchmark-details">
                  <summary>Dataset splits and per-class recall</summary>
                  <p>{count.format(benchmark.split_counts.train)} training · {count.format(benchmark.split_counts.validation)} validation · {count.format(benchmark.split_counts.test)} test</p>
                  <table>
                    <thead><tr><th scope="col">Class</th><th scope="col">Test packets</th><th scope="col">Recall</th></tr></thead>
                    <tbody>
                      {model.per_class.map(row => (
                        <tr key={row.label}><th scope="row">{row.label}</th><td>{count.format(row.test_count)}</td><td>{(row.recall * 100).toFixed(1)}%</td></tr>
                      ))}
                    </tbody>
                  </table>
                </details>
              </div>
            </section>
          );
        })}
      </div>
    </>
  );
}

export default function App() {
  const [page, setPage] = useState('detection');
  const [selectedIncident, setSelectedIncident] = useState(null);

  function openIncident(id) {
    setSelectedIncident(id);
    setPage('incidents');
  }

  return (
    <div className="workspace">
      <WorkspaceNav page={page} select={setPage} />
      <main className="main">
        <div className="main-content">
          <div hidden={page !== 'detection'}><DetectionWorkspace openIncident={openIncident} /></div>
          {page === 'incidents' && (
            <IncidentWorkspace api={api} selectedId={selectedIncident} select={setSelectedIncident} />
          )}
          {page === 'evaluation' && <ModelEvaluation />}
        </div>
      </main>
    </div>
  );
}

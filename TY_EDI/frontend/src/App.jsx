import { useEffect, useState } from 'react';

const API_BASE = '/api';
const FORMATS = {
  Length: ['Packet length', 'bytes'],
  flow_elapsed: ['Elapsed flow time', 's'],
  flow_gap: ['Gap between flow packets', 's'],
  service_port: ['Service port', ''],
};
const number = new Intl.NumberFormat('en', { maximumFractionDigits: 4 });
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

function featureName(key) {
  if (FORMATS[key]) return FORMATS[key][0];
  const name = key.replaceAll('_', ' ');
  return name[0].toUpperCase() + name.slice(1);
}

function featureValue(key, value) {
  if (value == null) return 'Missing';
  if (typeof value === 'string') return value;
  const unit = FORMATS[key]?.[1] || (key.endsWith('bytes') ? 'bytes' : '');
  return [number.format(value), unit].filter(Boolean).join(' ');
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
        <button type="button" aria-current={page === 'evaluation' ? 'page' : undefined}
          onClick={() => select('evaluation')}>
          <span className="nav-icon chart-icon" aria-hidden="true" /> Model evaluation
        </button>
      </nav>
      <div className="sidebar-footer"><span className="indicator" aria-hidden="true" /> LightGBM detector</div>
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

function Evidence({ attributions }) {
  return (
    <section className="panel" aria-labelledby="evidence-title">
      <div className="panel-heading">
        <h2 id="evidence-title">Detection evidence</h2>
        <p>LightGBM feature contributions to the predicted class.</p>
      </div>
      {attributions.length ? (
        <table className="evidence-table">
          <thead><tr><th scope="col">Feature</th><th scope="col">Packet input</th><th scope="col">Contribution</th></tr></thead>
          <tbody>
            {attributions.map(item => {
              const score = item.raw_score_contribution;
              return (
                <tr key={item.feature}>
                  <th scope="row">{featureName(item.feature)}</th>
                  <td>{featureValue(item.feature, item.value)}</td>
                  <td className="contribution">
                    <span className={score < 0 ? 'negative' : 'positive'}>
                      {score > 0 ? '+' : ''}{score.toFixed(3)}
                    </span>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      ) : <p className="panel-empty">No individual features contributed to this prediction.</p>}
    </section>
  );
}

function ResponseGuidance({ prediction }) {
  const mapping = prediction.mitre;
  const technique = mapping?.technique_id;
  return (
    <section className="panel response" aria-labelledby="response-title">
      <div className="panel-heading">
        <h2 id="response-title">Response guidance</h2>
        <p>Suggested actions for analyst review.</p>
      </div>
      {technique && (
        <div className="technique">
          <span className="technique-id">{technique}</span>
          <strong>{mapping.technique_name}</strong>
          <span className="technique-detail">MITRE ATT&amp;CK · {mapping.tactic}</span>
        </div>
      )}
      <div className="action">
        <h3>{prediction.is_attack ? 'Recommended action' : 'Monitoring'}</h3>
        <p>{mapping?.recommended_action || 'No playbook is configured for this class. Review the evidence before choosing a response.'}</p>
      </div>
    </section>
  );
}

function DetectionWorkspace() {
  const [filter, setFilter] = useState('ANY');
  const [request, setRequest] = useState({ label: 'ANY' });
  const [model, setModel] = useState(null);
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    async function analyze() {
      try {
        const [details, sample] = await Promise.all([
          api('/model', { signal }),
          api('/random-sample?class=' + encodeURIComponent(request.label), { signal }),
        ]);
        const prediction = await api('/predict', {
          method: 'POST', signal,
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ features: sample.features }),
        });
        if (signal.aborted) return;
        setModel(details);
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
    setLoading(true);
    setRequest({ label: filter });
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
            <select value={filter} onChange={event => setFilter(event.target.value)} disabled={!model}>
              <option value="ANY">All classes</option>
              {model?.classes.map(label => <option key={label} value={label}>{label}</option>)}
            </select>
          </label>
          <button type="submit" className="primary-button" disabled={loading}>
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
            <Evidence attributions={result.prediction.attributions} />
            <ResponseGuidance prediction={result.prediction} />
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
  return (
    <div className="workspace">
      <WorkspaceNav page={page} select={setPage} />
      <main className="main">
        <div className="main-content">
          <div hidden={page !== 'detection'}><DetectionWorkspace /></div>
          {page === 'evaluation' && <ModelEvaluation />}
        </div>
      </main>
    </div>
  );
}

import { useEffect, useState } from 'react';

export default function LiveMonitor({ api, openIncident }) {
  const [state, setState] = useState(null);
  const [address, setAddress] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    const controller = new AbortController();
    let timer;
    async function refresh() {
      try {
        const status = await api('/live-capture', { signal: controller.signal });
        if (!controller.signal.aborted) setState(status);
      } catch (failure) {
        if (!controller.signal.aborted) setError(failure.message);
      } finally {
        if (!controller.signal.aborted) timer = setTimeout(refresh, 1000);
      }
    }
    refresh();
    return () => { controller.abort(); clearTimeout(timer); };
  }, [api]);

  const interfaces = state?.interfaces ?? [];
  const chosen = interfaces.find(item => item.address === address)?.address
    ?? interfaces.find(item => item.address === state?.address)?.address
    ?? interfaces[0]?.address
    ?? '';
  const alerts = (state?.events ?? []).filter(item => item.incident);

  async function changeCapture(action) {
    setBusy(true);
    setError('');
    try {
      setState(await api('/live-capture/' + action, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(action === 'start' ? { address: chosen } : {}),
      }));
    } catch (failure) {
      setError(failure.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <header className="page-heading">
        <div><h1>Live Monitor</h1><p>Capture IPv4 packets on a local interface and investigate corroborated alerts.</p></div>
        <span className="source-badge"><span className="indicator" aria-hidden="true" />
          {state?.running ? 'Capturing' : 'Paused'}
        </span>
      </header>
      {state?.requires_admin && <p className="notice">Windows capture requires AEGIS to be running as administrator. Start it in Administrator PowerShell with <code>.\Start-Demo.ps1 -LiveCapture</code>.</p>}
      {(error || state?.error) && <p className="notice error" role="alert">{error || state.error}</p>}
      <section className="panel sample-form" aria-label="Packet capture controls">
        <div className="dataset-details"><div>
          <strong>{state?.packets ?? 0} packets observed</strong>
        </div></div>
        <div className="sample-controls">
          <label>Network interface
            <select value={chosen} onChange={event => { setAddress(event.target.value); setError(''); }} disabled={busy || state?.running}>
              {!interfaces.length && <option value="">No active IPv4 interface</option>}
              {interfaces.map(item => <option key={item.address} value={item.address}>{item.name} · {item.address}</option>)}
            </select>
          </label>
          <button className="primary-button" type="button" disabled={busy || !state || (!state.running && (!chosen || state.requires_admin))}
            onClick={() => changeCapture(state.running ? 'pause' : 'start')}>
            {state?.running ? 'Pause capture' : 'Start capture'}
          </button>
        </div>
      </section>
      <section className="panel evaluation-panel" aria-labelledby="live-activity">
        <div className="panel-heading"><h2 id="live-activity">Corroborated alerts</h2></div>
        {alerts.length ? (
          <table className="simulation-events">
            <thead><tr><th>Time</th><th>Traffic evidence</th><th>LightGBM alert</th><th>Investigation</th></tr></thead>
            <tbody>{alerts.map(item => <tr key={item.incident}>
              <td>{new Date(item.time).toLocaleTimeString()}</td>
              <td>{item.finding}</td>
              <td>{item.prediction} · {item.confidence.toFixed(1)}% model score</td>
              <td><button className="text-button" type="button"
                onClick={() => openIncident(item.incident)}>Open incident #{item.incident}</button></td>
            </tr>)}</tbody>
          </table>
        ) : <p className="notice">{state?.investigating ? 'Reviewing a candidate alert.' : state?.running
          ? 'No corroborated alerts yet.' : 'Start capture to watch for corroborated alerts.'}</p>}
      </section>
    </>
  );
}

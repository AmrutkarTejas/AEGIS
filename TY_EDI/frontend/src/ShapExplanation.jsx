const formats = {
  Length: ['Packet length', 'bytes'],
  flow_elapsed: ['Flow duration', 's'],
  flow_gap: ['Gap between packets', 's'],
  service_port: ['Service port', ''],
  window_bytes: ['Traffic volume in the time window', 'bytes'],
};
const number = new Intl.NumberFormat('en', { maximumFractionDigits: 4 });

export default function ShapExplanation({ attributions, prediction, headingId, className }) {
  const maximum = Math.max(1e-8, ...attributions.map(item => Math.abs(item.raw_score_contribution)));
  return (
    <section className={className} aria-labelledby={headingId}>
      <h3 id={headingId}>Why LightGBM predicted {prediction}</h3>
      <p className="shap-caption">SHAP shows which features pushed the model toward or away from this prediction.</p>
      {attributions.length ? (
        <ul className="shap-list">
          {attributions.map(({ feature, value, raw_score_contribution: score }) => {
            const [name, unit] = formats[feature] ?? [feature.replaceAll('_', ' '), feature.endsWith('bytes') ? 'bytes' : ''];
            const packetValue = typeof value === 'number' ? [number.format(value), unit].filter(Boolean).join(' ') : value ?? 'Missing';
            return (
              <li key={feature}>
                <div className="shap-feature"><strong>{name}</strong><span>{packetValue}</span></div>
                <div className={'shap-score ' + (score > 0 ? 'positive' : 'negative')}>
                  <div className="shap-track" aria-hidden="true"><i style={{ width: (Math.abs(score) / maximum * 100) + '%' }} /></div>
                  <span>{score > 0 ? 'Toward' : 'Away'} · {score > 0 ? '+' : ''}{score.toFixed(3)}</span>
                </div>
              </li>
            );
          })}
        </ul>
      ) : <p>No SHAP contributors were available for this sample.</p>}
    </section>
  );
}

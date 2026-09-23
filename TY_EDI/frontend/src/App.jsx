import React, { useState, useEffect } from 'react';

const API_BASE = '/api';

export default function App() {
  const [feedMode, setFeedMode] = useState('dataset'); // 'dataset' | 'live'
  const [selectedClassFilter, setSelectedClassFilter] = useState('ANY');
  const [currentPacket, setCurrentPacket] = useState(null);
  const [editableFeatures, setEditableFeatures] = useState({});
  const [prediction, setPrediction] = useState(null);
  const [loading, setLoading] = useState(false);
  const [isModified, setIsModified] = useState(false);
  const [attackTemplates, setAttackTemplates] = useState({});

  // Live Sniffer state
  const [sniffInterval, setSniffInterval] = useState(5);
  const [isSniffingPaused, setIsSniffingPaused] = useState(false);
  const [liveNetworkStats, setLiveNetworkStats] = useState(null);
  const [countdown, setCountdown] = useState(5);

  // Initial load
  useEffect(() => {
    fetchRandomSample('ANY');
    fetch(`${API_BASE}/samples`)
      .then(res => res.json())
      .then(samples => {
        const map = {};
        samples.forEach(s => {
          map[s.class_name.toUpperCase()] = s;
        });
        setAttackTemplates(map);
      })
      .catch(err => console.error("Error loading attack templates:", err));
  }, []);

  // Live Sniffer Auto-Polling Loop
  useEffect(() => {
    if (feedMode !== 'live' || isSniffingPaused) return;

    fetchLiveTraffic(sniffInterval);
    setCountdown(sniffInterval);

    const ticker = setInterval(() => {
      setCountdown(prev => {
        if (prev <= 1) {
          fetchLiveTraffic(sniffInterval);
          return sniffInterval;
        }
        return prev - 1;
      });
    }, 1000);

    return () => clearInterval(ticker);
  }, [feedMode, sniffInterval, isSniffingPaused]);

  const switchMode = (mode) => {
    setFeedMode(mode);
    setIsModified(false);
    if (mode === 'dataset') {
      fetchRandomSample(selectedClassFilter);
    } else {
      fetchLiveTraffic(sniffInterval);
    }
  };

  const fetchRandomSample = (targetClass = selectedClassFilter) => {
    setLoading(true);
    setIsModified(false);
    const clsParam = targetClass !== 'ANY' ? `?class=${encodeURIComponent(targetClass)}` : '';
    
    fetch(`${API_BASE}/random-sample${clsParam}`)
      .then(res => res.json())
      .then(sample => {
        setCurrentPacket(sample);
        setEditableFeatures(sample.features);
        runInference(sample.features);
      })
      .catch(err => {
        console.error("Error drawing sample:", err);
        setLoading(false);
      });
  };

  const fetchLiveTraffic = (interval = sniffInterval) => {
    setLoading(true);
    fetch(`${API_BASE}/live-traffic?interval=${interval}`)
      .then(res => res.json())
      .then(liveSample => {
        setCurrentPacket(liveSample);
        setEditableFeatures(liveSample.features);
        setLiveNetworkStats(liveSample.network_stats);
        runInference(liveSample.features);
      })
      .catch(err => {
        console.error("Live traffic capture error:", err);
        setLoading(false);
      });
  };

  const runInference = (featuresToEval) => {
    setLoading(true);
    fetch(`${API_BASE}/predict`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ features: featuresToEval })
    })
      .then(res => res.json())
      .then(result => {
        setPrediction(result);
        setLoading(false);
      })
      .catch(err => {
        console.error("Prediction error:", err);
        setLoading(false);
      });
  };

  const handleFilterClick = (cls) => {
    setSelectedClassFilter(cls);
    fetchRandomSample(cls);
  };

  const handleSliderChange = (featureName, value) => {
    const num = parseFloat(value);
    const updated = { ...editableFeatures, [featureName]: num };
    setEditableFeatures(updated);
    setIsModified(true);
  };

  const handleRunWhatIf = (e) => {
    if (e) e.preventDefault();
    runInference(editableFeatures);
  };

  const applyPreset = (type) => {
    // If in live sniffer mode, pause auto-polling so the simulated morph is not overwritten by the next tick
    if (feedMode === 'live') {
      setIsSniffingPaused(true);
    }

    const key = type.toUpperCase();
    const template = attackTemplates[key];
    if (template && template.features) {
      const updated = { ...template.features };
      setEditableFeatures(updated);
      setIsModified(true);
      setCurrentPacket(prev => ({
        ...(prev || {}),
        sample_id: `Morphed Simulation (${template.class_name})`,
        true_label: `Simulated: ${template.class_name}`,
        class_name: template.class_name,
        features: updated
      }));
      runInference(updated);
    } else {
      const updated = { ...editableFeatures };
      if (type === 'DOS') {
        updated['Flow Bytes/s'] = 3.8;
        updated['Flow Packets/s'] = 3.2;
        updated['Total Length of Bwd Packets'] = -0.74;
        updated['Total Backward Packets'] = -0.75;
        updated['Subflow Bwd Bytes'] = -0.74;
        updated['Flow Duration'] = -0.6;
      } else if (type === 'PORTSCAN') {
        updated['Total Length of Bwd Packets'] = -0.75;
        updated['Total Backward Packets'] = -0.92;
        updated['Total Fwd Packets'] = -0.98;
        updated['Flow Duration'] = -0.6;
        updated['Flow Bytes/s'] = -0.51;
      } else if (type === 'BRUTEFORCE') {
        updated['Total Fwd Packets'] = 2.4;
        updated['Flow Packets/s'] = 2.1;
        updated['Flow Duration'] = -0.5;
      } else if (type === 'BENIGN') {
        updated['Flow Bytes/s'] = -0.4;
        updated['Flow Packets/s'] = -0.4;
        updated['Total Length of Bwd Packets'] = 1.8;
        updated['Total Backward Packets'] = 1.5;
        updated['Subflow Bwd Bytes'] = 1.8;
        updated['Flow Duration'] = 1.2;
      }
      setEditableFeatures(updated);
      setIsModified(true);
      runInference(updated);
    }
  };

  const isAttack = prediction?.is_attack;
  const predLabel = prediction?.prediction || '...';
  const trueLabel = currentPacket?.true_label || '...';

  const benignProb = prediction?.class_breakdown?.find(c => c.label === 'BENIGN')?.ensemble_prob || 0;
  const attackCertainty = +(100.0 - benignProb).toFixed(1);
  const rawConfidence = prediction?.confidence || 0;

  const formatZScore = (val) => {
    const num = Number(val || 0);
    const prefix = num >= 0 ? '+' : '';
    let label = 'Normal';
    if (num > 3.0) label = 'Extreme Spike';
    else if (num > 1.5) label = 'Elevated';
    else if (num < -0.6) label = 'Near Zero / Closed';
    return `${prefix}${num.toFixed(2)}σ (${label})`;
  };

  return (
    <div className="app-container">
      {/* Sleek Top Header */}
      <header className="app-header">
        <div className="brand">
          <div className="brand-icon">🛡️</div>
          <div>
            <h1 className="brand-title">Agentic AI — Intrusion Detection & Response</h1>
            <p className="brand-subtitle">Autonomous Network Threat Intelligence & Incident Response</p>
          </div>
        </div>

        <div className="header-status">
          <div className="status-badge" style={{ 
            background: feedMode === 'live' ? 'rgba(239, 68, 68, 0.1)' : 'var(--color-green-bg)',
            borderColor: feedMode === 'live' ? '#fecdd3' : 'var(--color-green-border)',
            color: feedMode === 'live' ? '#e11d48' : 'var(--color-green)'
          }}>
            <div className="status-dot" style={{ 
              background: feedMode === 'live' ? '#e11d48' : 'var(--color-green)',
              boxShadow: feedMode === 'live' ? '0 0 6px #e11d48' : '0 0 6px var(--color-green)'
            }}></div>
            <span>{feedMode === 'live' ? 'LIVE WI-FI SNIFFER ACTIVE' : 'LIVE ENGINE ACTIVE'}</span>
          </div>
        </div>
      </header>

      {/* Top Mode Toggle Bar */}
      <div style={{ display: 'flex', justifyContent: 'center', marginBottom: '22px' }}>
        <div className="nav-tabs" style={{ background: '#e2e8f0', padding: '4px', borderRadius: '12px', boxShadow: 'var(--shadow-sm)' }}>
          <button 
            className={`tab-btn ${feedMode === 'dataset' ? 'active' : ''}`}
            onClick={() => switchMode('dataset')}
            style={{ padding: '9px 24px', fontSize: '13px', fontWeight: '700' }}
          >
            📂 Real Dataset Sampler (150k Pool)
          </button>
          <button 
            className={`tab-btn ${feedMode === 'live' ? 'active' : ''}`}
            onClick={() => switchMode('live')}
            style={{ padding: '9px 24px', fontSize: '13px', fontWeight: '700' }}
          >
            📡 Live Device Wi-Fi Sniffer
          </button>
        </div>
      </div>

      {/* MODE 1: DATASET FLOW SAMPLER */}
      {feedMode === 'dataset' && (
        <section className="sampler-section">
          <div className="sampler-header">
            <div className="sampler-controls" style={{ marginBottom: 0 }}>
              <span className="filter-label">Filter Traffic:</span>
              <div className="filter-chips">
                {['ANY', 'BENIGN', 'DoS', 'PortScan', 'BruteForce', 'DDoS', 'Bot'].map((cls) => (
                  <button
                    key={cls}
                    className={`filter-chip ${selectedClassFilter === cls ? 'active' : ''}`}
                    onClick={() => handleFilterClick(cls)}
                  >
                    {cls === 'ANY' ? 'Any' : cls === 'BENIGN' ? 'Normal (BENIGN)' : cls}
                  </button>
                ))}
              </div>
            </div>

            <button 
              className="draw-btn" 
              onClick={() => fetchRandomSample()} 
              disabled={loading}
            >
              <span>🎲</span>
              <span>{loading ? 'Evaluating...' : 'Draw Random Flow'}</span>
            </button>
          </div>

          <div className="current-record-bar">
            <div className="record-badge">
              <strong>Flow ID:</strong> {currentPacket?.sample_id || 'Dataset Record'}
            </div>
            <div className="record-badge">
              <strong>Ground Truth:</strong>{' '}
              <span style={{ color: trueLabel === 'BENIGN' ? '#059669' : '#e11d48', fontWeight: '700' }}>
                {trueLabel}
              </span>
            </div>
            <div className="record-badge">
              <strong>ML Classification:</strong>{' '}
              <span style={{ color: isAttack ? '#e11d48' : '#059669', fontWeight: '700' }}>
                {isAttack ? `⚠️ Intrusion: ${predLabel}` : '✓ Normal Web Traffic'}
              </span>
            </div>
            {isModified && (
              <div className="record-badge modified-badge">
                ⚠️ Live Parameters Active
              </div>
            )}
          </div>
        </section>
      )}

      {/* MODE 2: LIVE WI-FI PACKET SNIFFER */}
      {feedMode === 'live' && (
        <section className="sampler-section" style={{ borderTop: '4px solid #e11d48' }}>
          <div className="sampler-header" style={{ flexWrap: 'wrap', gap: '12px' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '12px', flexWrap: 'wrap' }}>
              <span className="filter-label">Sniff Window:</span>
              <div className="filter-chips">
                {[5, 10, 20].map((sec) => (
                  <button
                    key={sec}
                    className={`filter-chip ${sniffInterval === sec ? 'active' : ''}`}
                    onClick={() => {
                      setSniffInterval(sec);
                      setCountdown(sec);
                    }}
                    style={{ fontWeight: '700' }}
                  >
                    ⏱️ {sec} Seconds
                  </button>
                ))}
              </div>

              <div style={{ 
                background: '#f1f5f9', 
                border: '1px solid #cbd5e1', 
                padding: '6px 14px', 
                borderRadius: '20px', 
                fontSize: '12px', 
                fontWeight: '700',
                color: '#0284c7',
                fontFamily: 'var(--font-mono)'
              }}>
                ⏳ Next Capture in: <strong>{countdown}s</strong>
              </div>
            </div>

            <div style={{ display: 'flex', gap: '8px' }}>
              <button
                className="filter-chip"
                onClick={() => setIsSniffingPaused(!isSniffingPaused)}
                style={{ 
                  background: isSniffingPaused ? '#ecfdf5' : '#fffbeb',
                  borderColor: isSniffingPaused ? '#a7f3d0' : '#fde68a',
                  color: isSniffingPaused ? '#059669' : '#b45309',
                  fontWeight: '700'
                }}
              >
                {isSniffingPaused ? '▶️ Resume Sniffer' : '⏸️ Pause Sniffer'}
              </button>
              <button 
                className="draw-btn" 
                onClick={() => fetchLiveTraffic(sniffInterval)} 
                disabled={loading}
                style={{ background: 'linear-gradient(135deg, #e11d48, #f43f5e)' }}
              >
                <span>⚡</span>
                <span>{loading ? 'Capturing...' : 'Sniff Now'}</span>
              </button>
            </div>
          </div>

          <div className="current-record-bar">
            <div className="record-badge" style={{ color: '#0284c7' }}>
              <strong>📡 Source:</strong> Real Laptop Wi-Fi Adapter
            </div>
            <div className="record-badge">
              <strong>Bandwidth:</strong> {((liveNetworkStats?.bytes_per_sec || 0) / 1024).toFixed(1)} KB/s
            </div>
            <div className="record-badge">
              <strong>Frequency:</strong> {liveNetworkStats?.packets_per_sec || 0} pkts/s
            </div>
            <div className="record-badge">
              <strong>Active Sockets:</strong> {liveNetworkStats?.active_conns || 0}
            </div>
            <div className="record-badge">
              <strong>Live Window:</strong> {liveNetworkStats?.window_sec || sniffInterval}s
            </div>
          </div>
        </section>
      )}

      {/* Unified Threat Status Banner */}
      <div className={`alert-banner ${isAttack ? 'attack' : 'benign'}`}>
        <div className="alert-title">
          <span>{isAttack ? '🚨 CRITICAL SECURITY ALERT' : '🛡️ NORMAL OPERATIONAL TRAFFIC'}</span>
          <span>— {isAttack ? `Confirmed Malicious ${predLabel} Signature` : 'Legitimate Traffic Profile Verified'}</span>
        </div>
        <div>
          Status: <strong>{isAttack ? 'ATTACK DETECTED' : 'SYSTEM NOMINAL'}</strong>
        </div>
      </div>

      {/* 3-Column Core Grid */}
      <div className="dashboard-grid">
        {/* Column 1: Interactive What-If Simulation */}
        <div className="card">
          <div className="card-title">
            <span>1. Parameter Simulation</span>
            <span style={{ fontSize: '11px', color: '#64748b' }}>What-If Analysis</span>
          </div>

          {/* Quick Attack Morph Buttons */}
          <div style={{ marginBottom: '16px' }}>
            <div style={{ fontSize: '11px', textTransform: 'uppercase', color: '#64748b', fontWeight: '700', letterSpacing: '0.04em', marginBottom: '8px' }}>
              Quick Attack Morph Presets:
            </div>
            <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
              <button 
                type="button" 
                className="filter-chip"
                style={{ borderColor: '#fecdd3', color: '#e11d48', background: '#fff1f2', fontWeight: '700' }}
                onClick={() => applyPreset('DOS')}
              >
                ⚡ Morph to DoS Flood
              </button>
              <button 
                type="button" 
                className="filter-chip"
                style={{ borderColor: '#fde68a', color: '#b45309', background: '#fffbeb', fontWeight: '700' }}
                onClick={() => applyPreset('PORTSCAN')}
              >
                ⚡ Morph to PortScan
              </button>
              <button 
                type="button" 
                className="filter-chip"
                style={{ borderColor: '#e9d5ff', color: '#7e22ce', background: '#faf5ff', fontWeight: '700' }}
                onClick={() => applyPreset('BRUTEFORCE')}
              >
                ⚡ Morph to BruteForce
              </button>
              <button 
                type="button" 
                className="filter-chip"
                style={{ borderColor: '#a7f3d0', color: '#059669', background: '#ecfdf5', fontWeight: '700' }}
                onClick={() => applyPreset('BENIGN')}
              >
                ⚡ Cleanse to Benign
              </button>
            </div>
          </div>

          <form onSubmit={handleRunWhatIf}>
            {/* Flow Bytes/s Slider */}
            <div className="tweaker-group">
              <div className="tweaker-header">
                <label>Flow Bytes/s (Data Transfer Rate)</label>
                <span className="tweaker-val">
                  {formatZScore(editableFeatures['Flow Bytes/s'])}
                </span>
              </div>
              <input
                type="range"
                min="-1.0"
                max="6.0"
                step="0.1"
                value={editableFeatures['Flow Bytes/s'] ?? -0.4}
                onChange={(e) => handleSliderChange('Flow Bytes/s', e.target.value)}
                className="slider"
              />
            </div>

            {/* Flow Packets/s Slider */}
            <div className="tweaker-group">
              <div className="tweaker-header">
                <label>Flow Packets/s (Packet Frequency)</label>
                <span className="tweaker-val">
                  {formatZScore(editableFeatures['Flow Packets/s'])}
                </span>
              </div>
              <input
                type="range"
                min="-1.0"
                max="5.0"
                step="0.1"
                value={editableFeatures['Flow Packets/s'] ?? -0.4}
                onChange={(e) => handleSliderChange('Flow Packets/s', e.target.value)}
                className="slider"
              />
            </div>

            {/* Total Length of Bwd Packets Slider */}
            <div className="tweaker-group">
              <div className="tweaker-header">
                <label>Bwd Packet Length (Response Bytes)</label>
                <span className="tweaker-val">
                  {formatZScore(editableFeatures['Total Length of Bwd Packets'])}
                </span>
              </div>
              <input
                type="range"
                min="-1.0"
                max="4.0"
                step="0.1"
                value={editableFeatures['Total Length of Bwd Packets'] ?? -0.7}
                onChange={(e) => handleSliderChange('Total Length of Bwd Packets', e.target.value)}
                className="slider"
              />
            </div>

            {/* Flow Duration Slider */}
            <div className="tweaker-group">
              <div className="tweaker-header">
                <label>Flow Duration (Connection Length)</label>
                <span className="tweaker-val">
                  {formatZScore(editableFeatures['Flow Duration'])}
                </span>
              </div>
              <input
                type="range"
                min="-1.0"
                max="4.0"
                step="0.1"
                value={editableFeatures['Flow Duration'] ?? -0.6}
                onChange={(e) => handleSliderChange('Flow Duration', e.target.value)}
                className="slider"
              />
            </div>

            <button 
              type="submit" 
              className="re-eval-btn"
              disabled={loading}
            >
              ⚡ Re-Evaluate Parameters
            </button>
          </form>
        </div>

        {/* Column 2: AI Ensemble Consensus */}
        <div className="card">
          <div className="card-title">
            <span>2. AI Ensemble Decision</span>
            <span style={{ fontSize: '11px', color: '#0284c7' }}>Soft-Voting Consensus</span>
          </div>

          {/* Primary Ensemble Consensus Meter */}
          <div className="consensus-box">
            <div className="consensus-header">
              <span className="consensus-label">
                Ensemble Confidence ({predLabel}):
              </span>
              <span className="consensus-val" style={{ color: isAttack ? '#e11d48' : '#059669' }}>
                {rawConfidence.toFixed(1)}%
              </span>
            </div>
            <div className="progress-bar-bg">
              <div 
                className={`progress-bar-fill ${isAttack ? 'red' : 'green'}`}
                style={{ width: `${Math.max(rawConfidence, 15)}%` }}
              ></div>
            </div>
            <div style={{ marginTop: '10px', fontSize: '12px', display: 'flex', justifyContent: 'space-between', color: '#64748b' }}>
              <span>Binary Threat Verdict:</span>
              <strong style={{ color: isAttack ? '#e11d48' : '#059669' }}>
                {isAttack 
                  ? `${attackCertainty}% Malicious (${benignProb}% Benign)` 
                  : `${benignProb}% Legitimate Traffic`}
              </strong>
            </div>
          </div>

          <div className="model-list" style={{ marginBottom: '16px' }}>
            <div className="model-row">
              <span className="model-row-name">XGBoost Classifier Verdict</span>
              <span className="model-row-pct" style={{ color: isAttack ? '#e11d48' : '#059669' }}>
                {predLabel} ({prediction?.model_probabilities?.xgboost ?? 0}%)
              </span>
            </div>
            <div className="model-row">
              <span className="model-row-name">LightGBM Classifier Verdict</span>
              <span className="model-row-pct" style={{ color: isAttack ? '#e11d48' : '#059669' }}>
                {predLabel} ({prediction?.model_probabilities?.lightgbm ?? 0}%)
              </span>
            </div>
          </div>

          <div className="card-title" style={{ marginTop: '10px' }}>
            <span>Sub-Class Probability Distribution</span>
          </div>

          <div className="class-prob-grid">
            {prediction?.class_breakdown?.map((item) => (
              <div key={item.label} className="class-prob-row">
                <span className="class-prob-name">{item.label}</span>
                <div className="class-prob-bar-container">
                  <div 
                    className="class-prob-bar-fill" 
                    style={{ 
                      width: `${item.ensemble_prob}%`,
                      backgroundColor: item.label === predLabel ? (isAttack ? '#e11d48' : '#059669') : '#cbd5e1'
                    }}
                  ></div>
                </div>
                <span className="class-prob-val">{item.ensemble_prob}%</span>
              </div>
            ))}
          </div>
        </div>

        {/* Column 3: Explainable AI & Threat Intel */}
        <div className="card">
          <div className="card-title">
            <span>3. Explainability & MITRE Playbook</span>
            <span style={{ fontSize: '11px', color: '#0284c7' }}>SHAP Diagnostics</span>
          </div>

          <div className="shap-summary">
            <div style={{ fontWeight: '700', color: '#0f172a', marginBottom: '4px' }}>Model Reasoning:</div>
            <div style={{ color: '#334155', lineHeight: '1.4' }}>{prediction?.shap_reasoning?.primary}</div>
          </div>

          <div style={{ fontSize: '11.5px', fontWeight: '700', textTransform: 'uppercase', color: '#64748b', marginBottom: '8px' }}>
            Key Signal Features:
          </div>

          {prediction?.shap_reasoning?.key_features?.map((f, i) => (
            <div key={i} className="feature-item">
              <div>
                <div className="feature-name">{f.name}</div>
                {f.val && <div style={{ fontSize: '11px', color: '#64748b' }}>Observed: {f.val}</div>}
              </div>
              <span className={`feature-badge ${f.direction === 'normal' ? 'badge-normal' : 'badge-elevated'}`}>
                {f.impact}
              </span>
            </div>
          ))}

          <div className="card-title" style={{ marginTop: '16px' }}>
            <span>MITRE ATT&CK Mapping</span>
            <span style={{ fontSize: '11px', color: '#d97706' }}>Cyber Threat Intel</span>
          </div>

          <div className="threat-grid">
            <div className="threat-item">
              <div className="threat-label">Technique</div>
              <div className="threat-value" style={{ color: '#d97706' }}>
                {prediction?.mitre?.technique_id || 'N/A'}
              </div>
            </div>
            <div className="threat-item">
              <div className="threat-label">Severity Level</div>
              <div className="threat-value" style={{ 
                color: prediction?.mitre?.severity === 'high' || prediction?.mitre?.severity === 'critical' ? '#e11d48' : '#059669' 
              }}>
                {prediction?.mitre?.severity?.toUpperCase() || 'NONE'}
              </div>
            </div>
          </div>

          <div style={{ marginBottom: '12px' }}>
            <div style={{ fontSize: '11px', textTransform: 'uppercase', color: '#64748b', fontWeight: '700' }}>
              {prediction?.mitre?.technique_name}
            </div>
            <div style={{ fontSize: '12px', color: '#64748b' }}>
              Tactic: {prediction?.mitre?.tactic}
            </div>
          </div>

          <div className="action-box">
            <div className="action-title">
              <span>📋</span>
              <span>Recommended Defense Action</span>
            </div>
            <div className="action-desc">
              {prediction?.mitre?.recommended_action}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

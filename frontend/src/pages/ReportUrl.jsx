import React, { useState } from 'react';
import { apiRequest } from '../utils/api';

const THREAT_CATEGORIES = [
  { value: 'phishing', label: 'Phishing / Fake Login' },
  { value: 'malware_download', label: 'Malware Distribution' },
  { value: 'scam', label: 'Fraud / Financial Scam' },
  { value: 'credential_harvesting', label: 'Credential Harvesting' },
  { value: 'ransomware', label: 'Ransomware' },
  { value: 'suspicious', label: 'Suspicious Redirect / Link' },
  { value: 'other', label: 'Other Malicious Activity' },
];

export default function ReportUrl({ onReported }) {
  const [urlInput, setUrlInput] = useState('');
  const [threatType, setThreatType] = useState('phishing');
  const [tagsInput, setTagsInput] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);
  const [submittedRawUrl, setSubmittedRawUrl] = useState('');

  const handleSubmit = async (e) => {
    e.preventDefault();
    const trimmed = urlInput.trim();
    if (!trimmed) return;

    setSubmitting(true);
    setError(null);
    setResult(null);

    try {
      const data = await apiRequest('/api/urls/report', {
        method: 'POST',
        body: JSON.stringify({
          url: trimmed,
          threat_type: threatType,
          tags: tagsInput.trim() || undefined,
        }),
      });
      setResult(data);
      setSubmittedRawUrl(trimmed);
      setUrlInput('');
      setTagsInput('');
      if (onReported) {
        onReported(trimmed);
      }
    } catch (err) {
      setError(err.message || 'Could not submit URL.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleVerifyInLookup = () => {
    if (onReported && submittedRawUrl) {
      onReported(submittedRawUrl, true);
    }
    const el = document.getElementById('lookup');
    if (el) {
      el.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  };

  return (
    <section id="report" className="scroll-section scroll-section-alt" aria-label="Report a Malicious URL">
      <div className="page-container">
        <div className="section-intro-card">
          <p className="page-eyebrow">Community Threat Submissions</p>
          <h2 className="page-title">Found a malicious URL? Add it to the database.</h2>
          <p className="page-lead" style={{ marginBottom: 0 }}>
            Help protect others by reporting phishing links, scam pages, or malware hosts. Once
            submitted, the URL is hashed and stored immediately so anyone checking it in URL Lookup
            will see it flagged.
          </p>
        </div>

        <div className="surface-card">
          <form
            onSubmit={handleSubmit}
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))',
              gap: '16px',
              alignItems: 'end',
            }}
          >
            <label className="field-label" style={{ gridColumn: '1 / -1' }}>
              Malicious URL *
              <input
                type="text"
                className="field-input mono"
                value={urlInput}
                onChange={(e) => setUrlInput(e.target.value)}
                placeholder="https://suspicious-domain.example/login"
                autoComplete="off"
                required
              />
            </label>

            <label className="field-label">
              Threat Category
              <select
                className="field-select"
                value={threatType}
                onChange={(e) => setThreatType(e.target.value)}
              >
                {THREAT_CATEGORIES.map((cat) => (
                  <option key={cat.value} value={cat.value}>
                    {cat.label}
                  </option>
                ))}
              </select>
            </label>

            <label className="field-label">
              Tags (Optional)
              <input
                type="text"
                className="field-input"
                value={tagsInput}
                onChange={(e) => setTagsInput(e.target.value)}
                placeholder="e.g. banking, sms-scam, spoofed-login"
                maxLength={500}
              />
            </label>

            <div style={{ display: 'flex', alignItems: 'center' }}>
              <button
                type="submit"
                className="btn-burgundy"
                disabled={submitting}
                style={{ width: '100%' }}
              >
                {submitting ? 'Submitting...' : 'Add Malicious URL'}
              </button>
            </div>
          </form>

          {error && (
            <div className="notice-box" style={{ marginTop: '22px' }}>
              <p style={{ margin: 0, fontWeight: 700 }}>{error}</p>
            </div>
          )}

          {result && (
            <div
              className="notice-box"
              style={{ marginTop: '24px', backgroundColor: 'rgba(85, 30, 31, 0.06)' }}
              aria-live="polite"
            >
              <h3
                style={{
                  fontFamily: 'var(--font-serif)',
                  fontSize: '1.65rem',
                  margin: '0 0 8px 0',
                  color: 'var(--burgundy)',
                }}
              >
                {result.already_listed ? 'Already in threat database' : 'Added to threat database'}
              </h3>
              <p className="mono" style={{ fontSize: '1.08rem', fontWeight: 600, margin: '0 0 8px 0' }}>
                {result.url_defanged}
              </p>
              <p style={{ margin: '0 0 14px 0', color: 'var(--burgundy-muted)' }}>
                {result.message} Category:{' '}
                <strong>{(result.threat_type || 'unknown').replace(/_/g, ' ')}</strong>
                {result.tags ? ` • Tags: ${result.tags}` : ''}
              </p>
              {submittedRawUrl && (
                <button
                  type="button"
                  className="btn-outline btn-sm"
                  onClick={handleVerifyInLookup}
                >
                  Check this URL in Lookup
                </button>
              )}
            </div>
          )}
        </div>
      </div>
    </section>
  );
}

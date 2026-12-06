import React, { useState, useEffect } from 'react';
import { apiRequest, formatNumber, formatDate } from '../utils/api';

export default function Lookup({ embedded = false, statsRefreshKey = 0, prefillUrl = '' }) {
  const [totalUrls, setTotalUrls] = useState(null);
  const [statsError, setStatsError] = useState(false);

  const [checkUrlInput, setCheckUrlInput] = useState('');
  const [checkLoading, setCheckLoading] = useState(false);
  const [checkResult, setCheckResult] = useState(null);
  const [checkError, setCheckError] = useState(null);
  const [sampleUrl, setSampleUrl] = useState('');

  useEffect(() => {
    apiRequest('/api/stats')
      .then((data) => {
        setTotalUrls(data.total_urls);
        setStatsError(false);
      })
      .catch(() => setStatsError(true));
  }, [statsRefreshKey]);

  useEffect(() => {
    apiRequest('/api/urls?limit=20&current_status=online')
      .then((res) => {
        const records = res.data || [];
        for (const r of records) {
          try {
            const parsed = new URL(r.url);
            if (parsed.protocol.startsWith('http')) {
              setSampleUrl(r.url);
              break;
            }
          } catch {
            // continue
          }
        }
      })
      .catch(() => {
        // quiet fallback
      });
  }, []);

  const runCheck = async (targetUrl) => {
    const trimmed = (targetUrl || '').trim();
    if (!trimmed) return;

    setCheckLoading(true);
    setCheckError(null);
    setCheckResult(null);

    try {
      const data = await apiRequest('/api/check', {
        method: 'POST',
        body: JSON.stringify({ url: trimmed }),
      });
      setCheckResult(data);
    } catch (err) {
      setCheckError(err.message || 'Lookup failed.');
    } finally {
      setCheckLoading(false);
    }
  };

  useEffect(() => {
    if (prefillUrl) {
      setCheckUrlInput(prefillUrl);
      runCheck(prefillUrl);
    }
  }, [prefillUrl]);

  const handleCheckSubmit = (e) => {
    e.preventDefault();
    runCheck(checkUrlInput);
  };

  const handleUseListed = () => {
    if (sampleUrl) {
      setCheckUrlInput(sampleUrl);
    }
  };

  return (
    <section
      id="lookup"
      className={embedded ? 'scroll-section' : 'page-shell route-fade'}
      aria-label="Live URL Lookup"
    >
      <div className="page-container">
        <div className="section-intro-card">
          <p className="page-eyebrow">
            Live URL Lookup
            {totalUrls !== null
              ? ` • ${formatNumber(totalUrls)} catalogued malicious URLs`
              : statsError
              ? ' • Feed offline'
              : ''}
          </p>
          <h2 className="page-title">Check a URL against known threats.</h2>
          <p className="page-lead" style={{ marginBottom: 0 }}>
            Submit a suspicious link. We compute its cryptographic hash and run an exact-match
            lookup against confirmed phishing and malware records from URLhaus, OpenPhish, and
            community submissions.
          </p>
        </div>

        <div className="surface-card">
          <form
            onSubmit={handleCheckSubmit}
            style={{ display: 'flex', gap: '14px', flexWrap: 'wrap', alignItems: 'center' }}
          >
            <input
              type="text"
              className="field-input mono"
              value={checkUrlInput}
              onChange={(e) => setCheckUrlInput(e.target.value)}
              placeholder="http://example.com/malicious-path"
              autoComplete="off"
              required
              style={{ flex: '1 1 360px', minWidth: 0 }}
              aria-label="URL to check"
            />
            <button type="submit" className="btn-burgundy" disabled={checkLoading}>
              {checkLoading ? 'Checking...' : 'Check URL'}
            </button>
            <button
              type="button"
              className="btn-outline"
              onClick={handleUseListed}
              disabled={!sampleUrl}
            >
              Use a listed URL
            </button>
          </form>

          {checkError && (
            <div className="notice-box" style={{ marginTop: '24px' }}>
              <p style={{ margin: 0, fontWeight: 700 }}>{checkError}</p>
            </div>
          )}

          {checkResult && (
            <div
              className="notice-box"
              style={{
                marginTop: '28px',
                backgroundColor: checkResult.found
                  ? 'rgba(140, 32, 35, 0.08)'
                  : 'rgba(85, 30, 31, 0.04)',
              }}
              aria-live="polite"
            >
              {checkResult.found ? (
                <>
                  <h3
                    style={{
                      fontFamily: 'var(--font-serif)',
                      fontSize: '1.85rem',
                      margin: '0 0 10px 0',
                      color: 'var(--burgundy)',
                    }}
                  >
                    Listed in the threat database
                  </h3>
                  <p
                    className="mono"
                    style={{ fontSize: '1.15rem', fontWeight: 600, margin: '0 0 18px 0' }}
                  >
                    {checkResult.match?.url_defanged}
                  </p>

                  <div className="table-wrap">
                    <table className="data-table">
                      <tbody>
                        <tr>
                          <td style={{ fontWeight: 700, width: '210px' }}>Threat Type</td>
                          <td>{(checkResult.match?.threat_type || 'unknown').replace(/_/g, ' ')}</td>
                        </tr>
                        <tr>
                          <td style={{ fontWeight: 700 }}>Status</td>
                          <td style={{ fontWeight: 700 }}>
                            {checkResult.match?.current_status || 'unknown'}
                          </td>
                        </tr>
                        <tr>
                          <td style={{ fontWeight: 700 }}>First Seen</td>
                          <td>{formatDate(checkResult.match?.first_seen)}</td>
                        </tr>
                        <tr>
                          <td style={{ fontWeight: 700 }}>Last Seen</td>
                          <td>{formatDate(checkResult.match?.last_seen)}</td>
                        </tr>
                        <tr>
                          <td style={{ fontWeight: 700 }}>Tags</td>
                          <td>{checkResult.match?.tags || 'none'}</td>
                        </tr>
                        <tr>
                          <td style={{ fontWeight: 700 }}>Reported By</td>
                          <td>
                            {(checkResult.match?.sources || [])
                              .map((s) => s.source_name)
                              .join(', ') || 'Community feed'}
                          </td>
                        </tr>
                      </tbody>
                    </table>
                  </div>
                  <p style={{ fontSize: '15px', fontStyle: 'italic', margin: '14px 0 0 0' }}>
                    {checkResult.note}
                  </p>
                </>
              ) : (
                <>
                  <h3
                    style={{
                      fontFamily: 'var(--font-serif)',
                      fontSize: '1.75rem',
                      margin: '0 0 10px 0',
                      color: 'var(--burgundy)',
                    }}
                  >
                    Not found in database
                  </h3>
                  <p className="mono" style={{ fontSize: '1.08rem', margin: '0 0 12px 0' }}>
                    {checkResult.query_defanged}
                  </p>
                  <p style={{ fontWeight: 600, margin: '0 0 10px 0' }}>
                    Absence from this database does not guarantee a URL is safe. Newly registered
                    fraud links and private attack vectors may not yet be catalogued.
                  </p>
                  <p style={{ fontSize: '15px', margin: 0 }}>{checkResult.note}</p>
                </>
              )}

              <p
                style={{
                  fontSize: '14px',
                  color: 'var(--burgundy-muted)',
                  marginTop: '14px',
                  marginBottom: 0,
                }}
              >
                Method: {checkResult.checked?.method}. Variants evaluated:{' '}
                {checkResult.checked?.variants_tried}.
              </p>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}

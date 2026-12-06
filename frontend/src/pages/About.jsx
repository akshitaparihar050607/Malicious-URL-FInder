import React from 'react';

export default function About({ embedded = false }) {
  const scrollTo = (id) => {
    const el = document.getElementById(id);
    if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };

  return (
    <section
      id="about"
      className={embedded ? 'scroll-section' : 'page-shell route-fade'}
      aria-label="About Us"
    >
      <div className="page-container">
        <div className="section-intro-card">
          <p className="page-eyebrow">About the Platform</p>
          <h2 className="page-title">Intelligence sources &amp; methodology.</h2>
          <p className="page-lead" style={{ marginBottom: 0 }}>
            Malicious URL Finder aggregates verified malicious and phishing URLs from public threat
            feeds and community submissions, providing instant hash lookup and infrastructure
            geolocation.
          </p>
        </div>

        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))',
            gap: '24px',
          }}
        >
          <div className="surface-card">
            <h3
              style={{
                fontFamily: 'var(--font-serif)',
                fontSize: '1.6rem',
                margin: '0 0 10px 0',
                color: 'var(--burgundy)',
              }}
            >
              Threat Intelligence &amp; Community Reports
            </h3>
            <p style={{ margin: 0, color: 'var(--burgundy-muted)', fontSize: '17px' }}>
              Threat records combine public URLhaus and OpenPhish intelligence feeds with
              community-submitted malicious URLs. All malicious links displayed in the interface
              are automatically defanged using <span className="mono">hxxp</span> and bracketed
              domain delimiters (<span className="mono">[.]</span>) to prevent unintended execution.
            </p>
          </div>

          <div className="surface-card">
            <h3
              style={{
                fontFamily: 'var(--font-serif)',
                fontSize: '1.6rem',
                margin: '0 0 10px 0',
                color: 'var(--burgundy)',
              }}
            >
              Geolocation &amp; Mapping Basis
            </h3>
            <p style={{ margin: 0, color: 'var(--burgundy-muted)', fontSize: '17px' }}>
              IP geolocation is provided via{' '}
              <a href="https://db-ip.com" target="_blank" rel="noopener noreferrer">
                DB-IP.com
              </a>{' '}
              and covers URLs hosted directly on raw IPv4 addresses. It reflects where server
              infrastructure is registered rather than the physical location of an attacker. World
              map outlines are sourced from Natural Earth (public domain).
            </p>
          </div>
        </div>

        <div style={{ display: 'flex', gap: '14px', flexWrap: 'wrap', marginTop: '28px' }}>
          <button type="button" className="btn-burgundy" onClick={() => scrollTo('lookup')}>
            Check a URL
          </button>
          <button type="button" className="btn-outline" onClick={() => scrollTo('report')}>
            Report a Malicious URL
          </button>
        </div>
      </div>
    </section>
  );
}

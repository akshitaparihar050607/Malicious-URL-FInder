import React, { useEffect, useState } from 'react';
import Lookup from './Lookup';
import ReportUrl from './ReportUrl';
import ThreatMap from './ThreatMap';
import About from './About';

export default function Landing({ initialSection }) {
  const [statsRefreshKey, setStatsRefreshKey] = useState(0);
  const [prefillLookupUrl, setPrefillLookupUrl] = useState('');

  useEffect(() => {
    if (initialSection) {
      const el = document.getElementById(initialSection);
      if (el) {
        el.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }
    }
  }, [initialSection]);

  const handleUrlReported = (submittedUrl, sendToLookup = false) => {
    setStatsRefreshKey((k) => k + 1);
    if (sendToLookup && submittedUrl) {
      setPrefillLookupUrl(submittedUrl);
    }
  };

  return (
    <div className="route-fade">
      {/* 1. Hero Room Section (text scrolls over the fixed room backdrop) */}
      <section
        id="top"
        className="landing-stage"
        aria-label="Malicious URL Finder Hero"
      >
        <div className="landing-hero">
          <h1 className="landing-title">Check a link before it checks you.</h1>
          <p className="landing-subtitle">
            Type in a URL and instantly find out if it&rsquo;s malicious.
          </p>
        </div>
      </section>

      {/* 2. Scrollable Live URL Lookup Section */}
      <Lookup
        embedded
        statsRefreshKey={statsRefreshKey}
        prefillUrl={prefillLookupUrl}
      />

      {/* 3. Scrollable Report Malicious URL Section */}
      <ReportUrl onReported={handleUrlReported} />

      {/* 4. Scrollable Global Threat Map Section */}
      <ThreatMap embedded />

      {/* 5. Scrollable About Us Section */}
      <About embedded />
    </div>
  );
}

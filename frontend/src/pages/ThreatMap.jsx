import React, { useState, useEffect } from 'react';
import * as d3Geo from 'd3-geo';
import { apiRequest, formatNumber, formatDate } from '../utils/api';

export default function ThreatMap({ embedded = false }) {
  const [geoData, setGeoData] = useState(null);
  const [geoBasis, setGeoBasis] = useState(null);
  const [countryCounts, setCountryCounts] = useState({});
  const [rankedList, setRankedList] = useState([]);
  const [countryNames, setCountryNames] = useState({});
  const [selectedCountry, setSelectedCountry] = useState(null);
  const [hoveredCountry, setHoveredCountry] = useState(null);
  const [countryDetail, setCountryDetail] = useState(null);
  const [countryDetailLoading, setCountryDetailLoading] = useState(false);
  const [showAllRanked, setShowAllRanked] = useState(false);
  const [mapError, setMapError] = useState(null);

  useEffect(() => {
    let isMounted = true;
    Promise.all([
      fetch('./world.geojson').then((res) => {
        if (!res.ok) throw new Error('Could not load map geometries from world.geojson');
        return res.json();
      }),
      apiRequest('/api/geo/countries'),
    ])
      .then(([geoJson, countryData]) => {
        if (!isMounted) return;

        setGeoData(geoJson);
        setGeoBasis(countryData.basis);

        const countsMap = {};
        const namesMap = {};

        (countryData.countries || []).forEach((c) => {
          countsMap[c.country_code] = c;
        });

        geoJson.features.forEach((feat) => {
          const props = feat.properties;
          const code = /^[A-Z]{2}$/.test(props.ISO_A2_EH || '')
            ? props.ISO_A2_EH
            : props.ISO_A2;
          if (code) {
            namesMap[code] = props.NAME || props.ADMIN;
          }
        });

        setCountryNames(namesMap);
        setCountryCounts(countsMap);
        setRankedList(countryData.countries || []);
      })
      .catch((err) => {
        if (isMounted) setMapError(err.message);
      });

    return () => {
      isMounted = false;
    };
  }, []);

  const handleSelectCountry = (code) => {
    setSelectedCountry(code);
    setCountryDetailLoading(true);
    setCountryDetail(null);

    apiRequest(`/api/geo/countries/${code}`)
      .then((data) => setCountryDetail(data))
      .catch(() => setCountryDetail(null))
      .finally(() => setCountryDetailLoading(false));
  };

  const mapWidth = 1100;
  const mapHeight = 500;
  let maxCountLog = 1;
  if (rankedList.length > 0 && rankedList[0].url_count > 0) {
    maxCountLog = Math.log(1 + rankedList[0].url_count);
  }

  const projection = geoData
    ? d3Geo.geoEquirectangular().fitSize([mapWidth, mapHeight], geoData)
    : null;
  const pathGenerator = projection ? d3Geo.geoPath().projection(projection) : null;

  const activeCode = hoveredCountry || selectedCountry;
  const bannerText = activeCode
    ? `${countryNames[activeCode] || activeCode}: ${
        countryCounts[activeCode]
          ? `${formatNumber(countryCounts[activeCode].url_count)} URLs`
          : 'no located URLs'
      }`
    : 'Select a country on the map or the ranked list.';

  return (
    <section
      id="map"
      className={embedded ? 'scroll-section scroll-section-alt' : 'page-shell route-fade'}
      aria-label="Global Threat Map"
    >
      <div className="page-container">
        <div className="section-intro-card">
          <p className="page-eyebrow">Infrastructure Telemetry</p>
          <h2 className="page-title">Global Threat Map</h2>
          {geoBasis ? (
            <p className="page-lead" style={{ marginBottom: 0 }}>
              Based on {formatNumber(geoBasis.ip_host_urls)} of {formatNumber(geoBasis.total_urls)}{' '}
              URLs hosted directly on an IP address ({formatNumber(geoBasis.unlocated_urls)}{' '}
              unlocated). {geoBasis.meaning}
            </p>
          ) : (
            <p className="page-lead" style={{ marginBottom: 0 }}>
              Hosting-country distribution for malicious endpoints resolved from raw IPv4 hosts.
            </p>
          )}
        </div>

        {mapError && (
          <div className="notice-box" style={{ marginBottom: '24px' }}>
            <p style={{ margin: 0, fontWeight: 700 }}>{mapError}</p>
          </div>
        )}

        <div className="map-layout">
          <div className="surface-card" style={{ padding: '24px' }}>
            <div
              style={{
                fontWeight: 700,
                fontSize: '18px',
                minHeight: '28px',
                marginBottom: '14px',
                color: 'var(--burgundy)',
              }}
              aria-live="polite"
            >
              {bannerText}
            </div>

            <div className="map-svg-container">
              {geoData && pathGenerator ? (
                <svg
                  className="map-svg"
                  viewBox={`0 0 ${mapWidth} ${mapHeight}`}
                  role="img"
                  aria-label="World map shaded by number of malicious URLs hosted"
                >
                  {geoData.features.map((feature, idx) => {
                    const props = feature.properties;
                    if (props.ADMIN === 'Antarctica') return null;
                    const code = /^[A-Z]{2}$/.test(props.ISO_A2_EH || '')
                      ? props.ISO_A2_EH
                      : props.ISO_A2;
                    const countObj = countryCounts[code];
                    const d = pathGenerator(feature);
                    if (!d) return null;

                    let fillColor = '#EFE3D4';
                    if (countObj && countObj.url_count > 0) {
                      const intensity =
                        0.18 + 0.82 * (Math.log(1 + countObj.url_count) / maxCountLog);
                      fillColor = `rgba(85, 30, 31, ${Math.min(1, intensity).toFixed(2)})`;
                    }

                    const isPinned = selectedCountry === code;

                    return (
                      <path
                        key={code || idx}
                        d={d}
                        tabIndex="0"
                        role="button"
                        aria-label={`${props.NAME || code}: ${
                          countObj ? countObj.url_count : 0
                        } malicious URLs`}
                        className={`map-country ${isPinned ? 'pinned' : ''}`}
                        style={{ fill: fillColor }}
                        onMouseEnter={() => setHoveredCountry(code)}
                        onMouseLeave={() => setHoveredCountry(null)}
                        onFocus={() => setHoveredCountry(code)}
                        onBlur={() => setHoveredCountry(null)}
                        onClick={() => handleSelectCountry(code)}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter' || e.key === ' ') {
                            e.preventDefault();
                            handleSelectCountry(code);
                          }
                        }}
                      />
                    );
                  })}
                </svg>
              ) : (
                <div style={{ padding: '64px', textAlign: 'center', color: 'var(--burgundy-muted)' }}>
                  Loading world map outlines...
                </div>
              )}
            </div>

            <p style={{ fontSize: '15px', color: 'var(--burgundy-muted)', margin: '14px 0 0 0' }}>
              Darker burgundy indicates a higher concentration of hosted malicious IP endpoints.
              Neutral cream indicates no located IP addresses.
            </p>
          </div>

          <div className="surface-card" style={{ padding: '26px' }}>
            <h3
              style={{
                fontFamily: 'var(--font-serif)',
                fontSize: '1.6rem',
                margin: '0 0 14px 0',
                color: 'var(--burgundy)',
              }}
            >
              Top Hosting Locations
            </h3>

            <div className="country-rank-list">
              {rankedList.slice(0, showAllRanked ? rankedList.length : 10).map((c) => {
                const isSelected = selectedCountry === c.country_code;
                return (
                  <button
                    key={c.country_code}
                    type="button"
                    className={`rank-item-btn ${isSelected ? 'selected' : ''}`}
                    onClick={() => handleSelectCountry(c.country_code)}
                    aria-label={`Select ${countryNames[c.country_code] || c.country_code}`}
                  >
                    <span>{countryNames[c.country_code] || c.country_code}</span>
                    <span className="mono" style={{ fontWeight: 600 }}>
                      {formatNumber(c.url_count)}
                    </span>
                  </button>
                );
              })}
            </div>

            {rankedList.length > 10 && (
              <button
                type="button"
                className="btn-outline btn-sm"
                onClick={() => setShowAllRanked(!showAllRanked)}
                style={{ marginTop: '16px', width: '100%' }}
              >
                {showAllRanked ? 'Show top 10' : `Show all ${rankedList.length} countries`}
              </button>
            )}

            <div
              style={{
                marginTop: '22px',
                paddingTop: '18px',
                borderTop: '2px solid var(--burgundy-border)',
              }}
              aria-live="polite"
            >
              {countryDetailLoading ? (
                <p style={{ margin: 0, fontSize: '15px' }}>Loading country profile...</p>
              ) : countryDetail ? (
                <div>
                  <h4
                    style={{
                      fontFamily: 'var(--font-serif)',
                      fontSize: '1.45rem',
                      margin: '0 0 6px 0',
                      color: 'var(--burgundy)',
                    }}
                  >
                    {countryNames[countryDetail.country_code] || countryDetail.country_code}
                  </h4>
                  <p style={{ fontSize: '16px', margin: '0 0 6px 0', fontWeight: 600 }}>
                    {formatNumber(countryDetail.url_count)} URLs (
                    {formatNumber(countryDetail.online_count)} online now)
                  </p>
                  <p style={{ fontSize: '14px', color: 'var(--burgundy-muted)', margin: '0 0 16px 0' }}>
                    Earliest detected: {formatDate(countryDetail.earliest_seen)} &bull; Latest:{' '}
                    {formatDate(countryDetail.latest_seen)}
                  </p>

                  <p className="page-eyebrow" style={{ marginBottom: '8px' }}>
                    Prominent Threat Tags
                  </p>
                  {countryDetail.top_tags && countryDetail.top_tags.length > 0 ? (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                      {countryDetail.top_tags.map((t) => (
                        <div
                          key={t.tag}
                          style={{
                            display: 'flex',
                            justifyContent: 'space-between',
                            fontSize: '15px',
                            padding: '5px 0',
                            borderBottom: '1px solid rgba(85, 30, 31, 0.1)',
                          }}
                        >
                          <span className="mono">{t.tag}</span>
                          <span style={{ fontWeight: 600 }}>{formatNumber(t.url_count)}</span>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <p style={{ fontSize: '15px', color: 'var(--burgundy-muted)', margin: 0 }}>
                      No tags recorded for this region.
                    </p>
                  )}
                </div>
              ) : (
                <p style={{ fontSize: '15px', color: 'var(--burgundy-muted)', margin: 0 }}>
                  Select a territory on the map or list to view infrastructure details.
                </p>
              )}
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}

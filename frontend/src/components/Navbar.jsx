import React, { useState, useEffect } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';

export default function Navbar() {
  const [menuOpen, setMenuOpen] = useState(false);
  const [isScrolled, setIsScrolled] = useState(() =>
    typeof window !== 'undefined' ? window.scrollY > 24 : false
  );
  const location = useLocation();
  const navigate = useNavigate();

  useEffect(() => {
    setMenuOpen(false);
  }, [location.pathname]);

  useEffect(() => {
    const handleScroll = () => {
      setIsScrolled(window.scrollY > 24);
    };
    handleScroll();
    window.addEventListener('scroll', handleScroll, { passive: true });
    return () => window.removeEventListener('scroll', handleScroll);
  }, []);

  const scrollToSection = (sectionId) => {
    setMenuOpen(false);
    const scrollNow = () => {
      const el = document.getElementById(sectionId);
      if (el) {
        el.scrollIntoView({ behavior: 'smooth', block: 'start' });
      } else {
        window.scrollTo({ top: 0, behavior: 'smooth' });
      }
    };

    if (location.pathname !== '/') {
      navigate('/');
      setTimeout(scrollNow, 60);
    } else {
      scrollNow();
    }
  };

  return (
    <header className="site-nav-wrap">
      <nav
        className={`site-nav-pill ${isScrolled ? 'is-scrolled' : ''}`}
        aria-label="Main Navigation"
      >
        <button
          type="button"
          className="site-brand"
          onClick={() => scrollToSection('top')}
        >
          <span>Malicious</span>
          <span>URL Finder</span>
        </button>

        <div className="site-nav-links">
          <button
            type="button"
            className="site-nav-link"
            onClick={() => scrollToSection('map')}
          >
            Global Threat Map
          </button>

          <button
            type="button"
            className="site-nav-link"
            onClick={() => scrollToSection('report')}
          >
            Report URL
          </button>

          <button
            type="button"
            className="site-nav-link"
            onClick={() => scrollToSection('about')}
          >
            About Us
          </button>

          <button
            type="button"
            className="site-nav-cta"
            onClick={() => scrollToSection('lookup')}
          >
            URL Lookup
          </button>
        </div>

        <button
          type="button"
          className="site-nav-toggle"
          onClick={() => setMenuOpen((prev) => !prev)}
          aria-expanded={menuOpen}
          aria-label="Toggle navigation menu"
        >
          {menuOpen ? 'Close' : 'Menu'}
        </button>
      </nav>

      {menuOpen && (
        <div
          className={`site-mobile-menu ${isScrolled ? 'is-scrolled' : ''}`}
          role="menu"
        >
          <button
            type="button"
            className="site-nav-link"
            onClick={() => scrollToSection('map')}
          >
            Global Threat Map
          </button>
          <button
            type="button"
            className="site-nav-link"
            onClick={() => scrollToSection('report')}
          >
            Report URL
          </button>
          <button
            type="button"
            className="site-nav-link"
            onClick={() => scrollToSection('about')}
          >
            About Us
          </button>
          <button
            type="button"
            className="site-nav-cta"
            onClick={() => scrollToSection('lookup')}
          >
            URL Lookup
          </button>
        </div>
      )}
    </header>
  );
}

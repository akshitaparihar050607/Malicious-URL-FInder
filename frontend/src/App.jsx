import React from 'react';
import { HashRouter, Routes, Route, Navigate } from 'react-router-dom';
import Navbar from './components/Navbar';
import Landing from './pages/Landing';
import roomBackdrop from './assets/landing-room.jpg';

export default function App() {
  return (
    <HashRouter>
      <div
        className="fixed-room-backdrop"
        style={{ backgroundImage: `url(${roomBackdrop})` }}
        aria-hidden="true"
      />
      <div className="app-shell">
        <Navbar />
        <main className="app-main">
          <Routes>
            <Route path="/" element={<Landing />} />
            <Route path="/lookup" element={<Landing initialSection="lookup" />} />
            <Route path="/report" element={<Landing initialSection="report" />} />
            <Route path="/map" element={<Landing initialSection="map" />} />
            <Route path="/about" element={<Landing initialSection="about" />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </main>
      </div>
    </HashRouter>
  );
}

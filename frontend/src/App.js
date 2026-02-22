import React from "react";
import { BrowserRouter as Router, Routes, Route, NavLink, Link } from "react-router-dom";
import ScanPage from "./pages/ScanPage";
import ReportsPage from "./pages/ReportsPage";
import "./App.css";

function App() {
  return (
    <Router>
      <div className="app">
        <header className="app-header">
          <Link to="/" className="header-brand">
            <span className="shield-icon">{"\uD83D\uDEE1\uFE0F"}</span>
            <div>
              <h1>QR Security Scanner</h1>
              <div className="brand-sub">Threat Analysis Engine</div>
            </div>
          </Link>
          <nav>
            <NavLink to="/" end className={({ isActive }) => isActive ? "active" : ""}>
              {"\uD83D\uDD0D"} Scan
            </NavLink>
            <NavLink to="/reports" className={({ isActive }) => isActive ? "active" : ""}>
              {"\uD83D\uDCCB"} Reports
            </NavLink>
          </nav>
        </header>
        <main className="app-main">
          <Routes>
            <Route path="/" element={<ScanPage />} />
            <Route path="/reports" element={<ReportsPage />} />
          </Routes>
        </main>
        <footer className="app-footer">
          <p>QR Security Scanner v1.0.0 &middot; Threat Analysis Engine</p>
        </footer>
      </div>
    </Router>
  );
}

export default App;

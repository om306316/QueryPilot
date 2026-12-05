import { useQuery } from "@tanstack/react-query";
import { Activity, ArrowUpRight, Database, Moon, ShieldCheck, Sun } from "lucide-react";
import { Link, NavLink, Route, Routes } from "react-router";
import { Button } from "./components/ui/button";
import { Account } from "./components/Account";
import { Organization } from "./components/Organization";
import { Sources } from "./components/Sources";
import { Catalog } from "./components/Catalog";
import { Questions } from "./components/Questions";
import { Metrics } from "./components/Metrics";
import { Showcase } from "./components/Showcase";
import { fetchPlatform, fetchReadiness } from "./services/platform";
import { usePreferences } from "./stores/preferences";

function Foundation() {
  const platform = useQuery({
    queryKey: ["platform"],
    queryFn: ({ signal }) => fetchPlatform(signal),
    retry: false,
  });
  const readiness = useQuery({
    queryKey: ["readiness"],
    queryFn: ({ signal }) => fetchReadiness(signal),
    retry: false,
  });
  const busy = platform.isFetching || readiness.isFetching;
  return (
    <>
      <header className="page-heading">
        <div><p className="eyebrow">PLATFORM OVERVIEW</p><h1>A foundation for trusted answers.</h1></div>
        <Button
          variant="outline"
          disabled={busy}
          onClick={() => { void platform.refetch(); void readiness.refetch(); }}
        ><Activity size={16} aria-hidden />{busy ? "Checking..." : "Check services"}</Button>
      </header>
      <section className="hero">
        <div className="hero-symbol"><Database size={30} aria-hidden /></div>
        <p className="eyebrow">QUERYPILOT / FOUNDATION</p>
        <h2>Evidence first.<br />Intelligence with boundaries.</h2>
        <p>The platform foundation is available for engineering verification.
          Customer database connections and live-source analytical queries are not enabled.
          The synthetic analyst demo runs separately.</p>
        <span className="badge"><ShieldCheck size={14} aria-hidden />Source execution disabled</span>
        <p><Link to="/account">Account and development workspace</Link></p>
        <p><Link to="/">Open the synthetic analyst demo</Link></p>
      </section>
      <section className="status-grid" aria-label="Live service status" aria-live="polite">
        <article className="card">
          <p className="eyebrow">PLATFORM API</p>
          <h3>{platform.isPending ? "Checking..." : platform.isError ? "Unavailable" : "Connected"}</h3>
          <p>{platform.isError ? "Cannot reach the API. Check the backend service."
            : platform.data ? `Version ${platform.data.version} / ${platform.data.milestone}` : "Contacting backend..."}</p>
        </article>
        <article className="card">
          <p className="eyebrow">DEPENDENCY READINESS</p>
          <h3>{readiness.isPending ? "Checking..." : readiness.isError ? "Unknown"
            : readiness.data === "ready" ? "Ready" : "Not ready"}</h3>
          <p>{readiness.isError ? "Readiness check failed. No healthy state is assumed."
            : readiness.data === "ready" ? "Database migration and broker checks passed."
            : "Requires a migrated PostgreSQL database and Redis broker."}</p>
        </article>
      </section>
      <section className="card approach">
        <div><p className="eyebrow">ENGINEERING PRINCIPLES</p><h2>Built to earn trust, not assume it.</h2></div>
        <p>Every future answer must be backed by authorized, bounded query execution.
          Unsupported features remain unavailable rather than displaying simulated results.</p>
        <a href="https://github.com/om306316/QueryPilot"
          target="_blank" rel="noreferrer">Project repository<ArrowUpRight size={16} aria-hidden /></a>
      </section>
    </>
  );
}

export default function App() {
  const { theme, toggleTheme } = usePreferences();
  return (
    <div className="layout">
      <aside className="sidebar">
        <Link className="brand" to="/"><span className="brand-icon">Q</span>QueryPilot</Link>
        <p className="workspace-label">SYNTHETIC SHOWCASE</p>
        <nav aria-label="Main navigation">
          <NavLink end className={({ isActive }) => isActive ? "nav-active" : undefined} to="/"><Activity size={18} aria-hidden />Analyst demo</NavLink>
          <NavLink className={({ isActive }) => isActive ? "nav-active" : undefined} to="/engineering"><Activity size={18} aria-hidden />Engineering</NavLink>
          <NavLink className={({ isActive }) => isActive ? "nav-active" : undefined} to="/account"><ShieldCheck size={18} aria-hidden />Account</NavLink>
          <NavLink className={({ isActive }) => isActive ? "nav-active" : undefined} to="/organization"><Database size={18} aria-hidden />Organization</NavLink>
          <NavLink className={({ isActive }) => isActive ? "nav-active" : undefined} to="/sources"><Database size={18} aria-hidden />Sources</NavLink>
          <NavLink className={({ isActive }) => isActive ? "nav-active" : undefined} to="/catalog"><Database size={18} aria-hidden />Catalog</NavLink>
          <NavLink className={({ isActive }) => isActive ? "nav-active" : undefined} to="/metrics"><Database size={18} aria-hidden />Metrics</NavLink>
          <NavLink className={({ isActive }) => isActive ? "nav-active" : undefined} to="/questions"><ShieldCheck size={18} aria-hidden />Protected input</NavLink>
        </nav>
        <div className="sidebar-bottom"><span className="badge">Portfolio showcase</span>
          <p>Synthetic development only.<br />No customer data connected.</p>
          <Button variant="outline" onClick={toggleTheme} aria-label={`Switch to ${theme === "light" ? "dark" : "light"} theme`}>
            {theme === "light" ? <Moon size={16} aria-hidden /> : <Sun size={16} aria-hidden />}Change theme
          </Button>
        </div>
      </aside>
      <main>
        <Routes>
          <Route path="/" element={<Showcase />} />
          <Route path="/engineering" element={<Foundation />} />
          <Route path="/account" element={<Account />} />
          <Route path="/organization" element={<Organization />} />
          <Route path="/sources" element={<Sources />} />
          <Route path="/catalog" element={<Catalog />} />
          <Route path="/metrics" element={<Metrics />} />
          <Route path="/questions" element={<Questions />} />
          <Route path="*" element={<section className="card"><h1>Page not found</h1><Link to="/">Return to overview</Link></section>} />
        </Routes>
        <footer>QueryPilot / Enterprise analytics, grounded in evidence.</footer>
      </main>
    </div>
  );
}

import React, { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Routes, Route, NavLink, Navigate } from "react-router-dom";
import {
  LayoutDashboard, Database, BrainCircuit, ShieldAlert, Bell, LogOut,
  Activity, TriangleAlert, Radio, Search
} from "lucide-react";
import {
  PieChart, Pie, Cell, BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer,
  LineChart, Line, CartesianGrid
} from "recharts";
import "./styles.css";

const api = async (url, options = {}) => {
  const response = await fetch(url, { credentials: "include", ...options });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || "Request failed");
  return data.data ?? data;
};

function Login({ onLogin }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const handleSubmit = async (event) => {
    event.preventDefault();
    try {
      await api("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, password }),
      });
      onLogin();
    } catch (err) { setError(err.message); }
  };
  return (
    <main className="login-page">
      <form className="login-card" onSubmit={handleSubmit}>
        <div className="login-mark"><ShieldAlert /></div>
        <p className="eyebrow">SECURITY OPERATIONS CENTER</p>
        <h1>Network Guardian</h1>
        <p className="muted">Administrator authentication</p>
        {error && <div className="error">{error}</div>}
        <label>Username<input value={username} onChange={e => setUsername(e.target.value)} required /></label>
        <label>Password<input type="password" value={password} onChange={e => setPassword(e.target.value)} required /></label>
        <button className="primary" type="submit">Sign in</button>
      </form>
    </main>
  );
}

function Layout({ children, onLogout }) {
  return (
    <div className="app-shell">
      <aside>
        <div className="brand"><ShieldAlert /><div><b>NETGUARD</b><small>AI SOC</small></div></div>
        <nav>
          <NavLink to="/"><LayoutDashboard />Overview</NavLink>
          <NavLink to="/datasets"><Database />Datasets</NavLink>
          <NavLink to="/model"><BrainCircuit />Model</NavLink>
          <NavLink to="/detections"><ShieldAlert />Detections</NavLink>
        </nav>
        <button className="logout" onClick={onLogout}><LogOut />Sign out</button>
      </aside>
      <section className="content">{children}</section>
    </div>
  );
}

function Header({ title, subtitle }) {
  return <header className="page-header"><div><p className="eyebrow">NETWORK SECURITY</p><h1>{title}</h1>{subtitle && <p>{subtitle}</p>}</div><div className="live"><Radio /> Live system</div></header>;
}

function Card({ title, value, icon, tone }) {
  return <article className={`stat-card ${tone || ""}`}><div><p>{title}</p><h2>{value ?? 0}</h2></div><span>{icon}</span></article>;
}

function Dashboard() {
  const [stats, setStats] = useState({});
  const [charts, setCharts] = useState({ categories: [], severities: [], timeline: [] });
  const [alerts, setAlerts] = useState([]);
  useEffect(() => {
    Promise.all([api("/api/dashboard/stats"), api("/api/dashboard/charts"), api("/api/detection/alerts")])
      .then(([s,c,a]) => { setStats(s); setCharts(c); setAlerts(a); })
      .catch(() => {});
  }, []);
  const colors = ["#19b5b2","#d64f68","#f59e0b","#8b5cf6","#38bdf8"];
  return <>
    <Header title="Security Overview" subtitle="Real-time intrusion monitoring" />
    <div className="stats-grid">
      <Card title="Records analyzed" value={stats.total_records} icon={<Activity />} />
      <Card title="Normal traffic" value={stats.normal_traffic} icon={<Radio />} tone="green" />
      <Card title="Detected attacks" value={stats.detected_attacks} icon={<TriangleAlert />} tone="red" />
      <Card title="Critical alerts" value={stats.critical_alerts} icon={<Bell />} tone="orange" />
    </div>
    <div className="charts-grid">
      <article className="panel"><h3>Attack Categories</h3><ResponsiveContainer width="100%" height={250}>
        <PieChart><Pie data={charts.categories} dataKey="count" nameKey="attack_category" innerRadius={55}>
          {charts.categories.map((_,i) => <Cell key={i} fill={colors[i % colors.length]} />)}
        </Pie><Tooltip /></PieChart>
      </ResponsiveContainer></article>
      <article className="panel"><h3>Severity Distribution</h3><ResponsiveContainer width="100%" height={250}>
        <BarChart data={charts.severities}><XAxis dataKey="severity" /><YAxis /><Tooltip /><Bar dataKey="count" fill="#24a6c7" radius={[5,5,0,0]} /></BarChart>
      </ResponsiveContainer></article>
    </div>
    <article className="panel"><h3>Anomaly Timeline</h3><ResponsiveContainer width="100%" height={220}>
      <LineChart data={charts.timeline}><CartesianGrid strokeDasharray="3 3" /><XAxis dataKey="date" /><YAxis /><Tooltip /><Line type="monotone" dataKey="attacks" stroke="#ef5d74" strokeWidth={3} /></LineChart>
    </ResponsiveContainer></article>
    <article className="panel table-panel"><h3>Recent Security Alerts</h3>
      <div className="table-wrap"><table><thead><tr><th>Timestamp</th><th>Category</th><th>Severity</th><th>Confidence</th><th>Source</th><th>Destination</th><th>Status</th></tr></thead>
      <tbody>{alerts.slice(0,10).map(a => <tr key={a.id}><td>{a.created_at}</td><td>{a.attack_category}</td><td><span className={`badge ${a.severity.toLowerCase()}`}>{a.severity}</span></td><td>{(a.confidence*100).toFixed(1)}%</td><td>{a.source_ip}</td><td>{a.destination_ip}</td><td>{a.status}</td></tr>)}</tbody></table></div>
      {!alerts.length && <div className="empty">No security alerts have been generated.</div>}
    </article>
  </>;
}

function Datasets() {
  const [datasets, setDatasets] = useState([]);
  const [dataset, setDataset] = useState(null);
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const load = async () => {
    try {
      const items = await api("/api/dataset/info");
      setDatasets(items);
      setDataset(current => current || (items.length ? items[0] : null));
    } catch {}
  };
  useEffect(() => { load(); }, []);
  const upload = async (event) => {
    const file = event.target.files[0]; if (!file) return;
    setBusy(true);
    try {
      const form = new FormData(); form.append("file", file);
      const result = await api("/api/dataset/upload", { method:"POST", body:form });
      setMessage(`Uploaded ${result.filename}: ${result.rows} records`);
      await load();
    } catch (err) { setMessage(err.message); } finally { setBusy(false); }
  };
  const synthetic = async () => {
    setBusy(true);
    try {
      const result = await api("/api/dataset/synthetic", {method:"POST",headers:{"Content-Type":"application/json"},body:"{}"});
      setMessage(`Created synthetic dataset: ${result.rows} records`);
      await load();
    } catch (err) { setMessage(err.message); } finally { setBusy(false); }
  };
  const train = async () => {
    if (!dataset?.id) { setMessage("Upload or select a dataset first."); return; }
    setBusy(true);
    try {
      const result = await api("/api/model/train", {method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({dataset_id:dataset.id,epochs:15})});
      setMessage(`Training complete. Accuracy: ${(result.accuracy*100).toFixed(2)}%`);
    } catch (err) { setMessage(err.message); } finally { setBusy(false); }
  };
  const analyze = async (event) => {
    const file = event.target.files[0]; if (!file) return;
    setBusy(true);
    try {
      const form = new FormData(); form.append("file", file);
      const result = await api("/api/detection/analyze", {method:"POST",body:form});
      setMessage(`Analyzed ${result.count} records`);
    } catch (err) { setMessage(err.message); } finally { setBusy(false); }
  };
  return <>
    <Header title="Dataset & Detection" subtitle="Upload traffic for preprocessing and model training" />
    {message && <div className="notice">{message}</div>}
    <div className="action-grid">
      <label className="upload-card"><Database /><b>Upload CSV Dataset</b><span>Training or detection records</span><input type="file" accept=".csv,text/csv" onChange={upload} /></label>
      <label className="upload-card"><ShieldAlert /><b>Analyze Traffic CSV</b><span>Run detection on uploaded traffic</span><input type="file" accept=".csv,text/csv" onChange={analyze} /></label>
      <button className="upload-card synthetic" onClick={synthetic}><Activity /><b>Generate Synthetic Data</b><span>Clearly labeled test-only dataset</span></button>
    </div>
    <article className="panel"><div className="panel-head"><h3>Available Datasets</h3><button className="primary small" disabled={busy} onClick={train}>Train Model</button></div>
      <div className="table-wrap"><table><thead><tr><th>Name</th><th>Rows</th><th>Columns</th><th>Type</th><th>Action</th></tr></thead>
      <tbody>{datasets.map(d => <tr key={d.id}><td>{d.original_filename}</td><td>{d.row_count}</td><td>{d.column_count}</td><td>{d.synthetic ? "Synthetic" : "Uploaded"}</td><td><button onClick={() => setDataset(d)}>Select</button></td></tr>)}</tbody></table></div>
    </article>
  </>;
}

function ModelPage() {
  const [status, setStatus] = useState(null);
  const [message, setMessage] = useState("");
  useEffect(() => { api("/api/model/status").then(setStatus).catch(err => setMessage(err.message)); }, []);
  const testEmail = async () => {
    try { await api("/api/alerts/test-email",{method:"POST"}); setMessage("Test email sent successfully."); }
    catch (err) { setMessage(err.message); }
  };
  return <>
    <Header title="Model Management" subtitle="Training status and real evaluation metrics" />
    {message && <div className="notice">{message}</div>}
    {!status?.trained ? <article className="panel empty">No model has been trained yet.</article> : (
      <>
        <div className="stats-grid">
          <Card title="Accuracy" value={`${(status.accuracy*100).toFixed(2)}%`} icon={<Activity />} />
          <Card title="Precision" value={`${(status.precision_score*100).toFixed(2)}%`} icon={<Search />} />
          <Card title="Recall" value={`${(status.recall_score*100).toFixed(2)}%`} icon={<Radio />} />
          <Card title="F1 score" value={`${(status.f1_score*100).toFixed(2)}%`} icon={<BrainCircuit />} tone="green" />
        </div>
        <div className="charts-grid">
          <article className="panel"><h3>Training History</h3><ResponsiveContainer width="100%" height={260}>
            <LineChart data={(status.history.loss || []).map((loss,i) => ({epoch:i+1,loss,val_loss:status.history.val_loss?.[i]}))}>
              <CartesianGrid strokeDasharray="3 3"/><XAxis dataKey="epoch"/><YAxis/><Tooltip/><Line dataKey="loss" stroke="#35a8c7"/><Line dataKey="val_loss" stroke="#ef5d74"/>
            </LineChart>
          </ResponsiveContainer></article>
          <article className="panel"><h3>Model Details</h3><dl className="details"><dt>Type</dt><dd>{status.model_type}</dd><dt>Classification</dt><dd>{status.classification_type}</dd><dt>Training date</dt><dd>{status.training_date}</dd><dt>Dataset</dt><dd>{status.original_filename || "Unknown"}</dd></dl></article>
        </div>
      </>
    )}
    <button className="primary" onClick={testEmail}>Send test email</button>
  </>;
}

function Detections() {
  const [data,setData] = useState({items:[],total:0});
  const [severity,setSeverity] = useState("");
  const [search,setSearch] = useState("");
  const load = () => api(`/api/detection/results?page=1&limit=100${severity ? `&severity=${severity}`:""}`)
    .then(setData).catch(()=>setData({items:[],total:0}));
  useEffect(load,[severity]);
  const filtered = data.items.filter(r => [r.attack_category,r.source_ip,r.destination_ip].join(" ").toLowerCase().includes(search.toLowerCase()));
  return <>
    <Header title="Detection Results" subtitle={`${data.total} analyzed network records`} />
    <div className="filters"><div className="search"><Search /><input placeholder="Search IP or category" value={search} onChange={e=>setSearch(e.target.value)} /></div><select value={severity} onChange={e=>setSeverity(e.target.value)}><option value="">All severities</option><option>LOW</option><option>MEDIUM</option><option>HIGH</option><option>CRITICAL</option></select><a className="button" href="/api/reports/export">Export CSV</a></div>
    <article className="panel table-panel"><div className="table-wrap"><table><thead><tr><th>Timestamp</th><th>Category</th><th>Prediction</th><th>Severity</th><th>Confidence</th><th>Source</th><th>Destination</th></tr></thead>
    <tbody>{filtered.map(r => <tr key={r.id}><td>{r.timestamp}</td><td>{r.attack_category}</td><td>{r.prediction}</td><td><span className={`badge ${r.severity.toLowerCase()}`}>{r.severity}</span></td><td>{(r.confidence*100).toFixed(1)}%</td><td>{r.source_ip}</td><td>{r.destination_ip}</td></tr>)}</tbody></table></div>{!filtered.length && <div className="empty">No detection results match this view.</div>}</article>
  </>;
}

function App() {
  const [authenticated, setAuthenticated] = useState(false);
  const [loading, setLoading] = useState(true);
  useEffect(() => {
    api("/api/auth/status")
      .then(status => setAuthenticated(status.authenticated))
      .catch(() => setAuthenticated(false))
      .finally(() => setLoading(false));
  }, []);
  const logout = async () => {
    await api("/api/auth/logout", { method: "POST" });
    setAuthenticated(false);
  };
  if (loading) return <main className="login-page"><p>Loading security console...</p></main>;
  if (!authenticated) return <Login onLogin={() => setAuthenticated(true)} />;
  return (
    <BrowserRouter>
      <Layout onLogout={logout}>
        <Routes>
          <Route path="/" element={<Dashboard />} />
          <Route path="/datasets" element={<Datasets />} />
          <Route path="/model" element={<ModelPage />} />
          <Route path="/detections" element={<Detections />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </Layout>
    </BrowserRouter>
  );
}

createRoot(document.getElementById("root")).render(
  <React.StrictMode><App /></React.StrictMode>
);

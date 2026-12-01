import React, { useEffect, useState } from 'react';

interface Finding {
  id: number;
  file_path: string;
  cwe_id: string;
  cvss_score: number;
  severity: string;
  description_en: string;
  description_si: string;
  patch_diff: string;
  is_verified: boolean;
}

interface AuditRun {
  id: number;
  repo_name: string;
  pr_number: number;
  status: string;
  tokens_used: number;
  created_at: string;
  findings: Finding[];
}

interface ReflectionLog {
  id: number;
  repo_name: string;
  cwe_id: string;
  attempt_number: number;
  reflection_note: string;
  created_at: string;
}

const API_BASE = 'http://127.0.0.1:8000/api';

export default function App() {
  const [repoName, setRepoName] = useState('ravinduanushka/cylix-sentinel-playground');
  const [prNumber, setPrNumber] = useState('1');
  const [baseBranch, setBaseBranch] = useState('main');
  const [scanning, setScanning] = useState(false);
  const [scanMessage, setScanMessage] = useState<string | null>(null);
  const [lastDraftUrl, setLastDraftUrl] = useState<string | null>(null);

  const [audits, setAudits] = useState<AuditRun[]>([]);
  const [reflections, setReflections] = useState<ReflectionLog[]>([]);
  const [loading, setLoading] = useState(false);

  const fetchAudits = async () => {
    setLoading(true);
    try {
      const res = await fetch(`${API_BASE}/audits`);
      if (res.ok) {
        const data = await res.json();
        setAudits(data.audits || []);
        setReflections(data.reflections || []);
      }
    } catch (err) {
      console.error('Failed to fetch audits:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchAudits();
  }, []);

  const handleDeleteAudit = async (auditId: number) => {
    try {
      const res = await fetch(`${API_BASE}/audits/${auditId}`, {
        method: 'DELETE',
      });
      if (res.ok) {
        setAudits((prev) => prev.filter((item) => item.id !== auditId));
      }
    } catch (err) {
      console.error('Failed to delete audit:', err);
    }
  };

  const handleClearReflections = async () => {
    try {
      const res = await fetch(`${API_BASE}/reflections`, { method: 'DELETE' });
      if (res.ok) setReflections([]);
    } catch (err) {
      console.error('Failed to clear reflections:', err);
    }
  };

  const handleManualScan = async (e: React.FormEvent) => {
    e.preventDefault();
    setScanning(true);
    setScanMessage(null);
    setLastDraftUrl(null);

    try {
      const res = await fetch(`${API_BASE}/scan`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          repo_full_name: repoName.trim(),
          pr_number: Number(prNumber),
          base_branch: baseBranch.trim() || 'main',
        }),
      });

      const data = await res.json();
      if (!res.ok) {
        setScanMessage(`Error: ${data.detail || 'Scan failed'}`);
      } else {
        setScanMessage(`Audit #${data.audit_id} completed successfully.`);
        const firstWithPr = data.results?.find((r: { draft_pr_url?: string }) => r.draft_pr_url);
        if (firstWithPr?.draft_pr_url) {
          setLastDraftUrl(firstWithPr.draft_pr_url);
        }
        await fetchAudits();
      }
    } catch (err) {
      setScanMessage('Network error: Ensure FastAPI backend is running on port 8000.');
    } finally {
      setScanning(false);
    }
  };

  const totalFindings = audits.reduce((acc, run) => acc + run.findings.length, 0);
  const verifiedFixes = audits.reduce(
    (acc, run) => acc + run.findings.filter((f) => f.is_verified).length,
    0
  );
  const totalTokens = audits.reduce((acc, run) => acc + (run.tokens_used || 0), 0);

  return (
    <div className="min-h-screen bg-[#f3f4f6] text-slate-800 pb-12">
      {/* Crimson Red Gradient Top Navbar */}
      <header className="bg-gradient-to-r from-[#b91c1c] via-[#dc2626] to-[#e05252] text-white shadow-md sticky top-0 z-10">
        <div className="max-w-6xl mx-auto px-6 py-4 flex items-center justify-between">
          <div>
            <h1 className="text-xl font-bold tracking-tight text-white">CodeGuard AI</h1>
            <p className="text-xs text-red-100 mt-0.5">
              Autonomous DevSecOps & Self-Healing Agent
            </p>
          </div>

          <button
            onClick={fetchAudits}
            disabled={loading}
            className="px-4 py-2 rounded-lg bg-white hover:bg-red-50 text-xs font-semibold text-[#b91c1c] shadow-sm transition cursor-pointer"
          >
            {loading ? 'Refreshing...' : 'Refresh Data'}
          </button>
        </div>
      </header>

      <main className="max-w-6xl mx-auto px-6 pt-8 space-y-7">
        {/* KPI Summary Cards with Left Red Accent */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
          <div className="p-5 rounded-xl bg-white border border-slate-200/80 border-l-4 border-l-[#c83232] shadow-sm">
            <span className="text-[11px] font-bold uppercase tracking-wider text-slate-500">
              TOTAL PR AUDITS
            </span>
            <p className="text-3xl font-extrabold text-slate-900 mt-3">{audits.length}</p>
          </div>

          <div className="p-5 rounded-xl bg-white border border-slate-200/80 border-l-4 border-l-[#c83232] shadow-sm">
            <span className="text-[11px] font-bold uppercase tracking-wider text-slate-500">
              VULNERABILITIES DETECTED
            </span>
            <p className="text-3xl font-extrabold text-slate-900 mt-3">{totalFindings}</p>
          </div>

          <div className="p-5 rounded-xl bg-white border border-slate-200/80 border-l-4 border-l-[#c83232] shadow-sm">
            <span className="text-[11px] font-bold uppercase tracking-wider text-slate-500">
              SANDBOX VERIFIED PATCHES
            </span>
            <p className="text-3xl font-extrabold text-slate-900 mt-3">{verifiedFixes}</p>
          </div>

          <div className="p-5 rounded-xl bg-white border border-slate-200/80 border-l-4 border-l-[#c83232] shadow-sm">
            <span className="text-[11px] font-bold uppercase tracking-wider text-slate-500">
              TOTAL TOKENS CONSUMED
            </span>
            <p className="text-3xl font-extrabold text-slate-900 mt-3">
              {totalTokens.toLocaleString()}
            </p>
          </div>
        </div>

        {/* Manual PR Scan Trigger Card */}
        <section className="p-6 rounded-xl bg-white border border-slate-200/80 shadow-sm">
          <div className="flex items-center gap-2.5 mb-5">
            <span className="w-1 h-4 rounded-full bg-[#c83232]" />
            <h2 className="text-xs font-bold uppercase tracking-wider text-slate-800">
              TRIGGER LIVE PULL REQUEST SECURITY AUDIT
            </h2>
          </div>

          <form onSubmit={handleManualScan} className="grid grid-cols-1 md:grid-cols-12 gap-4">
            <div className="md:col-span-6">
              <label className="block text-xs font-medium text-slate-600 mb-1.5">
                Target GitHub Repository
              </label>
              <input
                type="text"
                value={repoName}
                onChange={(e) => setRepoName(e.target.value)}
                required
                placeholder="owner/repo-name"
                className="w-full px-3.5 py-2.5 rounded-lg bg-white border border-slate-300 text-sm text-slate-800 focus:outline-none focus:border-[#c83232] focus:ring-1 focus:ring-[#c83232]"
              />
            </div>

            <div className="md:col-span-2">
              <label className="block text-xs font-medium text-slate-600 mb-1.5">PR Number</label>
              <input
                type="number"
                value={prNumber}
                onChange={(e) => setPrNumber(e.target.value)}
                required
                min={1}
                className="w-full px-3.5 py-2.5 rounded-lg bg-white border border-slate-300 text-sm text-slate-800 focus:outline-none focus:border-[#c83232] focus:ring-1 focus:ring-[#c83232]"
              />
            </div>

            <div className="md:col-span-2">
              <label className="block text-xs font-medium text-slate-600 mb-1.5">
                Base Branch
              </label>
              <input
                type="text"
                value={baseBranch}
                onChange={(e) => setBaseBranch(e.target.value)}
                className="w-full px-3.5 py-2.5 rounded-lg bg-white border border-slate-300 text-sm text-slate-800 focus:outline-none focus:border-[#c83232] focus:ring-1 focus:ring-[#c83232]"
              />
            </div>

            <div className="md:col-span-2 flex items-end">
              <button
                type="submit"
                disabled={scanning}
                className="w-full py-2.5 px-4 rounded-lg bg-gradient-to-r from-[#b91c1c] to-[#dc2626] hover:from-[#991b1b] hover:to-[#b91c1c] disabled:bg-slate-400 text-white font-semibold text-sm shadow-sm transition cursor-pointer"
              >
                {scanning ? 'Auditing...' : '▶ Run Audit'}
              </button>
            </div>
          </form>

          {scanMessage && (
            <div className="mt-4 p-3.5 rounded-lg bg-slate-50 border border-slate-200 text-xs flex flex-wrap items-center justify-between gap-2">
              <span className="font-medium text-slate-700">{scanMessage}</span>
              {lastDraftUrl && (
                <a
                  href={lastDraftUrl}
                  target="_blank"
                  rel="noreferrer"
                  className="px-3 py-1.5 rounded-md bg-emerald-600 text-white font-semibold hover:bg-emerald-700 transition"
                >
                  Open Verified Draft PR on GitHub &rarr;
                </a>
              )}
            </div>
          )}
        </section>

        {/* Audit History & Verified Patch Diffs */}
        <section className="space-y-4">
          <div className="flex items-center gap-2.5">
            <span className="w-1 h-4 rounded-full bg-[#c83232]" />
            <h2 className="text-xs font-bold uppercase tracking-wider text-slate-800">
              SECURITY AUDIT REPORTS & VERIFIED PATCHES
            </h2>
          </div>

          {audits.length === 0 ? (
            <div className="p-10 rounded-xl bg-white border border-slate-200/80 shadow-sm text-center">
              <p className="text-sm font-semibold text-slate-800">No PR audits recorded yet</p>
              <p className="text-xs text-slate-500 mt-1">
                Trigger a scan above to test CodeGuard AI.
              </p>
            </div>
          ) : (
            audits.map((run) => (
              <div
                key={run.id}
                className="p-6 rounded-xl bg-white border border-slate-200/80 shadow-sm space-y-4"
              >
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-3">
                  <div className="flex items-center gap-3">
                    <span className="px-2.5 py-1 rounded-md bg-red-50 text-xs font-mono font-bold text-[#b91c1c] border border-red-200">
                      Audit #{run.id}
                    </span>
                    <span className="font-bold text-slate-900">
                      {run.repo_name} — PR #{run.pr_number}
                    </span>
                  </div>
                  <div className="flex items-center gap-3 text-xs text-slate-500">
                    <span>Tokens: {run.tokens_used.toLocaleString()}</span>
                    <span className="px-2.5 py-0.5 rounded-full bg-emerald-50 text-emerald-700 font-semibold border border-emerald-200">
                      {run.status}
                    </span>
                    <button
                      onClick={() => handleDeleteAudit(run.id)}
                      title={`Delete Audit #${run.id}`}
                      aria-label={`Delete Audit #${run.id}`}
                      className="p-1.5 rounded-lg text-slate-400 hover:text-[#b91c1c] hover:bg-red-50 border border-transparent hover:border-red-200 transition cursor-pointer"
                    >
                      <svg
                        xmlns="http://www.w3.org/2000/svg"
                        viewBox="0 0 24 24"
                        fill="none"
                        stroke="currentColor"
                        strokeWidth="2"
                        strokeLinecap="round"
                        strokeLinejoin="round"
                        className="w-4 h-4"
                      >
                        <path d="M3 6h18" />
                        <path d="M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6" />
                        <path d="M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2" />
                        <line x1="10" y1="11" x2="10" y2="17" />
                        <line x1="14" y1="11" x2="14" y2="17" />
                      </svg>
                    </button>
                  </div>
                </div>

                {run.findings.length === 0 ? (
                  <p className="text-xs text-slate-500">
                    No security vulnerabilities found in this PR.
                  </p>
                ) : (
                  run.findings.map((f) => (
                    <div
                      key={f.id}
                      className="p-4 rounded-xl bg-slate-50 border border-slate-200 space-y-3"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <span className="font-mono text-sm font-bold text-[#b91c1c]">
                            {f.cwe_id}
                          </span>
                          <span className="text-xs px-2 py-0.5 rounded bg-red-100 text-[#991b1b] font-semibold">
                            {f.severity} (CVSS {f.cvss_score})
                          </span>
                          <span className="text-xs font-mono text-slate-600">{f.file_path}</span>
                        </div>

                        {f.is_verified ? (
                          <span className="text-xs px-2.5 py-1 rounded-full bg-emerald-100 text-emerald-800 font-semibold">
                            Sandbox Verified Fix
                          </span>
                        ) : (
                          <span className="text-xs px-2.5 py-1 rounded-full bg-amber-100 text-amber-800 font-semibold">
                            Manual Review Required
                          </span>
                        )}
                      </div>

                      <p className="text-sm text-slate-800">{f.description_en}</p>

                      {f.patch_diff && (
                        <div>
                          <p className="text-xs font-bold text-slate-700 mb-1.5">
                            Verified Remediation Diff:
                          </p>
                          <pre className="p-3.5 rounded-lg bg-slate-900 text-xs font-mono overflow-x-auto leading-relaxed">
                            {f.patch_diff.split('\n').map((line, idx) => {
                              let color = 'text-slate-300';
                              if (line.startsWith('+') && !line.startsWith('+++'))
                                color = 'text-emerald-400';
                              if (line.startsWith('-') && !line.startsWith('---'))
                                color = 'text-rose-400';
                              return (
                                <div key={idx} className={color}>
                                  {line}
                                </div>
                              );
                            })}
                          </pre>
                        </div>
                      )}
                    </div>
                  ))
                )}
              </div>
            ))
          )}
        </section>

        {/* Agent Self-Reflection Memory Logs */}
        {reflections.length > 0 && (
          <section className="p-6 rounded-xl bg-white border border-slate-200/80 shadow-sm space-y-3">
            <div className="flex items-center justify-between gap-2.5">
              <div className="flex items-center gap-2.5">
                <span className="w-1 h-4 rounded-full bg-[#c83232]" />
                <h2 className="text-xs font-bold uppercase tracking-wider text-slate-800">
                  REFLEXION LOOP SELF-CORRECTION HISTORY
                </h2>
              </div>
              <button
                type="button"
                onClick={handleClearReflections}
                className="text-xs px-2.5 py-1 rounded-md border border-slate-300 text-slate-700 hover:bg-slate-100 font-medium transition-colors"
              >
                Clear History
              </button>
            </div>
            <div className="space-y-2">
              {reflections.map((ref) => (
                <div
                  key={ref.id}
                  className="p-3 rounded-lg bg-slate-50 border border-slate-200 text-xs text-slate-700 flex flex-wrap justify-between gap-2"
                >
                  <span>
                    <strong className="text-[#b91c1c]">
                      [{ref.cwe_id} — Attempt #{ref.attempt_number}]
                    </strong>{' '}
                    {ref.reflection_note}
                  </span>
                  <span className="text-slate-500">{ref.repo_name}</span>
                </div>
              ))}
            </div>
          </section>
        )}
      </main>
    </div>
  );
}
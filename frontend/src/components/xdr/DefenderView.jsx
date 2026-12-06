import React, { useEffect, useState } from "react";
import { fetchDefenderStatus, syncScanToDefender } from "../../api/client";

export default function DefenderView({
  scans = [],
  onFetchStatus = fetchDefenderStatus,
  onSyncIndicator = syncScanToDefender,
  onRefreshScans,
}) {
  const [status, setStatus] = useState({});
  const [loading, setLoading] = useState(true);
  const [syncingId, setSyncingId] = useState(null);
  const [copiedId, setCopiedId] = useState(null);
  const [banner, setBanner] = useState(null);

  const loadStatus = async () => {
    setLoading(true);
    try {
      const data = await onFetchStatus();
      setStatus(data && typeof data === "object" ? data : {});
    } catch (err) {
      setBanner({ type: "error", text: err?.message || "Failed to load Defender state" });
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadStatus();
  }, []);

  const handleSync = async (scanId) => {
    setSyncingId(scanId);
    setBanner(null);
    try {
      const res = await onSyncIndicator(scanId, "alert");
      const indicatorVal = res?.indicator?.indicator_value || res?.indicator_value || "";
      const detailText =
        res?.defender?.detail || res?.detail || "Recorded in Defender TI indicator ledger.";
      setBanner({
        type: "success",
        text: `Synced ${scanId}${indicatorVal ? ` (${indicatorVal})` : ""} with Alert TI — ${detailText}`,
      });
      await loadStatus();
      if (typeof onRefreshScans === "function") onRefreshScans();
    } catch (err) {
      setBanner({ type: "error", text: err?.message || "Defender TI sync failed" });
    } finally {
      setSyncingId(null);
    }
  };

  const handleCopyKql = async (q) => {
    try {
      if (!q?.kql || !navigator?.clipboard?.writeText) {
        throw new Error("Clipboard unavailable");
      }
      await navigator.clipboard.writeText(q.kql);
      setCopiedId(q.id);
      setTimeout(() => setCopiedId(null), 1800);
    } catch {
      setBanner({ type: "error", text: "Clipboard copy blocked by browser permissions" });
    }
  };

  const safeScans = Array.isArray(scans) ? scans : [];
  const indicators = Array.isArray(status?.indicators) ? status.indicators : [];
  const highRiskCount = indicators.filter((i) => i && Number(i.risk_score) >= 70).length;
  const huntingQueries = Array.isArray(status?.hunting_queries) ? status.hunting_queries : [];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            Microsoft Defender XDR &amp; Threat Intelligence
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Push scam URLs, domains, and IPs as Defender Alert TI indicators and run endpoint hunting KQL.
          </p>
        </div>
        <button
          type="button"
          onClick={loadStatus}
          disabled={loading}
          className="cursor-pointer rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-sm font-medium text-slate-700 shadow-xs hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
        >
          {loading ? "Refreshing..." : "Refresh Defender State"}
        </button>
      </div>

      {banner && (
        <div
          className={`rounded-lg border px-4 py-3 text-sm ${
            banner.type === "error"
              ? "border-rose-300 bg-rose-50 text-rose-800 dark:border-rose-800/60 dark:bg-rose-950/50 dark:text-rose-200"
              : "border-emerald-300 bg-emerald-50 text-emerald-800 dark:border-emerald-800/60 dark:bg-emerald-950/50 dark:text-emerald-200"
          }`}
        >
          <div className="flex items-center justify-between gap-3">
            <span>{banner.text}</span>
            <button
              type="button"
              onClick={() => setBanner(null)}
              aria-label="Dismiss message"
              className="cursor-pointer font-bold opacity-70 hover:opacity-100"
            >
              ×
            </button>
          </div>
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-xs dark:border-slate-800 dark:bg-slate-900">
          <div className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
            AZURE APP CREDENTIALS
          </div>
          <div className="mt-2 text-lg font-bold text-slate-900 dark:text-white">
            {status?.azure_app_configured ? "Configured" : "Not Configured"}
          </div>
          <div className="mt-1 truncate text-xs text-slate-500 dark:text-slate-400">
            Tenant: {status?.tenant_id || "Not configured"}
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-xs dark:border-slate-800 dark:bg-slate-900">
          <div className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
            SYNCED TI INDICATORS
          </div>
          <div className="mt-2 text-2xl font-bold text-blue-600 dark:text-blue-400">
            {status?.synced_count ?? 0}
          </div>
          <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Auto-sync threshold: Risk &ge; {status?.auto_sync_min_risk ?? 70}
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-xs dark:border-slate-800 dark:bg-slate-900">
          <div className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
            HIGH-RISK INDICATORS
          </div>
          <div className="mt-2 text-2xl font-bold text-rose-600 dark:text-rose-400">
            {highRiskCount}
          </div>
          <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Critical &amp; high-severity IOCs (Risk &ge; 70)
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-xs dark:border-slate-800 dark:bg-slate-900">
          <div className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
            ALERT / AUDIT INDICATORS
          </div>
          <div className="mt-2 text-2xl font-bold text-amber-600 dark:text-amber-400">
            {status?.alert_count ?? 0}
          </div>
          <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Endpoint &amp; Sentinel alert correlation
          </div>
        </div>
      </div>

      <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs dark:border-slate-800 dark:bg-slate-900">
        <h2 className="text-base font-semibold text-slate-900 dark:text-white">
          Push Scan Indicators to Defender Threat Intelligence
        </h2>
        <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
          Select a recent scan or IP check to publish as a Defender Threat Intelligence indicator (Alert TI).
        </p>

        <div className="mt-4 overflow-x-auto">
          <table className="min-w-full divide-y divide-slate-200 text-left text-sm dark:divide-slate-800">
            <thead>
              <tr className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                <th className="py-2.5 pr-4">Scan ID</th>
                <th className="px-4 py-2.5">Channel</th>
                <th className="px-4 py-2.5">Indicator / Target</th>
                <th className="px-4 py-2.5">Risk</th>
                <th className="py-2.5 pl-4 text-right">Defender Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
              {safeScans.length === 0 ? (
                <tr>
                  <td colSpan={5} className="py-6 text-center text-slate-500 dark:text-slate-400">
                    No scans available yet. Run a URL, message, IP, or screenshot scan first.
                  </td>
                </tr>
              ) : (
                safeScans.slice(0, 12).map((s, idx) => (
                  <tr key={s?.scan_id || idx} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                    <td className="py-3 pr-4 font-mono text-xs font-semibold text-slate-900 dark:text-slate-100">
                      {s?.scan_id}
                    </td>
                    <td className="px-4 py-3 text-xs uppercase text-slate-600 dark:text-slate-300">
                      {s?.channel}
                    </td>
                    <td className="max-w-md truncate px-4 py-3 font-mono text-xs text-slate-700 dark:text-slate-300">
                      {s?.target_preview}
                    </td>
                    <td className="px-4 py-3 text-xs font-medium text-slate-800 dark:text-slate-200">
                      {s?.risk_score} ({s?.risk_level})
                    </td>
                    <td className="py-3 pl-4 text-right">
                      <button
                        type="button"
                        disabled={syncingId === s?.scan_id}
                        onClick={() => handleSync(s?.scan_id)}
                        className="cursor-pointer rounded-md bg-amber-500 px-2.5 py-1 text-xs font-semibold text-white hover:bg-amber-600 disabled:opacity-50"
                      >
                        {syncingId === s?.scan_id ? "Syncing..." : "Alert TI"}
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs dark:border-slate-800 dark:bg-slate-900">
        <h2 className="text-base font-semibold text-slate-900 dark:text-white">
          Defender TI Indicator Ledger
        </h2>
        <div className="mt-3 overflow-x-auto">
          <table className="min-w-full divide-y divide-slate-200 text-left text-xs dark:divide-slate-800">
            <thead>
              <tr className="font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                <th className="py-2 pr-3">Indicator ID</th>
                <th className="px-3 py-2">Type</th>
                <th className="px-3 py-2">Value</th>
                <th className="px-3 py-2">Action</th>
                <th className="px-3 py-2">Status</th>
                <th className="py-2 pl-3">Synced (UTC)</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
              {indicators.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-5 text-center text-slate-500 dark:text-slate-400">
                    No indicators synced yet.
                  </td>
                </tr>
              ) : (
                indicators.map((item, idx) => (
                  <tr key={item?.indicator_id || idx}>
                    <td className="py-2.5 pr-3 font-mono font-medium text-slate-800 dark:text-slate-200">
                      {item?.indicator_id}
                    </td>
                    <td className="px-3 py-2.5 uppercase text-slate-600 dark:text-slate-400">
                      {item?.indicator_type}
                    </td>
                    <td className="max-w-xs truncate px-3 py-2.5 font-mono text-slate-700 dark:text-slate-300">
                      {item?.indicator_value}
                    </td>
                    <td className="px-3 py-2.5 font-semibold uppercase text-amber-600 dark:text-amber-400">
                      {item?.action}
                    </td>
                    <td className="px-3 py-2.5 text-slate-700 dark:text-slate-300">{item?.status}</td>
                    <td className="py-2.5 pl-3 font-mono text-slate-500 dark:text-slate-400">
                      {item?.synced_at_utc}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {huntingQueries.length > 0 && (
        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs dark:border-slate-800 dark:bg-slate-900">
          <h2 className="text-base font-semibold text-slate-900 dark:text-white">
            Microsoft Defender Advanced Hunting KQL Playbooks
          </h2>
          <div className="mt-4 grid grid-cols-1 gap-4 lg:grid-cols-3">
            {huntingQueries.map((q, idx) => (
              <div
                key={q?.id || idx}
                className="flex flex-col justify-between rounded-lg border border-slate-200 bg-slate-50 p-4 dark:border-slate-800 dark:bg-slate-950/60"
              >
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="rounded bg-blue-100 px-2 py-0.5 font-mono text-[11px] font-semibold text-blue-800 dark:bg-blue-950 dark:text-blue-300">
                      {q?.table}
                    </span>
                    <button
                      type="button"
                      onClick={() => handleCopyKql(q)}
                      className="cursor-pointer rounded border border-slate-300 bg-white px-2 py-0.5 text-xs font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
                    >
                      {copiedId === q?.id ? "Copied" : "Copy KQL"}
                    </button>
                  </div>
                  <h3 className="mt-2.5 text-sm font-semibold text-slate-900 dark:text-white">
                    {q?.title}
                  </h3>
                  <pre className="mt-2.5 overflow-x-auto rounded bg-slate-900 p-3 font-mono text-[11px] leading-relaxed text-slate-100">
                    {q?.kql}
                  </pre>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

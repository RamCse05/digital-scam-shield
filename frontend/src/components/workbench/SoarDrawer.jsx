import React, { useState } from 'react'

export default function SoarDrawer({
  scan,
  darkMode,
  onSoarAction,
  busyAction,
}) {
  const [note, setNote] = useState('')
  const [feedback, setFeedback] = useState('')

  const surface = darkMode
    ? 'rounded-xl border border-slate-800/90 bg-[#0d1424] p-4 space-y-3.5'
    : 'rounded-xl border border-slate-200 bg-white p-4 space-y-3.5 shadow-xs'

  const handleAction = async (type) => {
    if (!scan) return
    setFeedback('')
    const msg = await onSoarAction(scan, type, { analyst_note: note })
    setFeedback(msg)
    if (type === 'note') setNote('')
  }

  const buildBrowserlingUrl = (target) => {
    if (!target || !target.startsWith('http')) {
      return 'https://www.browserling.com/'
    }
    return `https://www.browserling.com/browse/win10/chrome127/${encodeURIComponent(
      target
    )}`
  }

  return (
    <aside className={surface} aria-label="SOAR and Response Controls">
      <div className="flex items-center justify-between">
        <span className="font-mono text-[11px] font-bold uppercase tracking-wider text-slate-400">
          Response & SOAR
        </span>
        <span className="rounded bg-indigo-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold text-indigo-300 ring-1 ring-indigo-500/30">
          SC-200 / SC-300
        </span>
      </div>

      {!scan ? (
        <p className="text-xs text-slate-500">Select an alert to run actions.</p>
      ) : (
        <>
          <div className="space-y-2">
            <button
              type="button"
              disabled={busyAction === 'sentinel'}
              onClick={() => handleAction('sentinel')}
              className="w-full cursor-pointer rounded-lg border border-sky-500/35 bg-sky-500/10 px-3 py-2 text-left text-xs font-semibold text-sky-300 transition hover:bg-sky-500/20 disabled:opacity-50"
            >
              {busyAction === 'sentinel'
                ? 'Shipping to Sentinel...'
                : 'Forward to Microsoft Sentinel'}
            </button>

            <button
              type="button"
              disabled={busyAction === 'defender-block'}
              onClick={() => handleAction('defender-block')}
              className="w-full cursor-pointer rounded-lg border border-rose-500/35 bg-rose-500/10 px-3 py-2 text-left text-xs font-semibold text-rose-300 transition hover:bg-rose-500/20 disabled:opacity-50"
            >
              {busyAction === 'defender-block'
                ? 'Blocking via Defender...'
                : 'Block IOC in Defender'}
            </button>

            <a
              href={buildBrowserlingUrl(scan.target_preview)}
              target="_blank"
              rel="noreferrer noopener"
              className="block w-full rounded-lg border border-slate-700/80 bg-[#090e1a] px-3 py-2 text-center text-xs font-semibold text-slate-200 transition hover:border-cyan-500/40 hover:text-cyan-300"
            >
              Launch Browserling Sandbox ↗
            </a>
          </div>

          <div className="border-t border-slate-800/90 pt-3">
            <label
              htmlFor="analyst-note"
              className="block font-mono text-[10px] font-bold uppercase tracking-wider text-slate-400"
            >
              Analyst Note
            </label>
            <textarea
              id="analyst-note"
              rows={2}
              value={note}
              onChange={(e) => setNote(e.target.value)}
              placeholder="Add investigation notes..."
              className={
                darkMode
                  ? 'mt-1.5 w-full rounded-lg border border-slate-800 bg-[#070b14] p-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500/70 focus:outline-none'
                  : 'mt-1.5 w-full rounded-lg border border-slate-300 bg-slate-50 p-2 text-xs text-slate-900 focus:border-cyan-500 focus:outline-none'
              }
            />
            <button
              type="button"
              onClick={() => handleAction('note')}
              className="mt-2 w-full cursor-pointer rounded-lg bg-slate-800 px-3 py-1.5 text-xs font-semibold text-cyan-400 transition hover:bg-slate-700"
            >
              Save Note
            </button>
          </div>

          {feedback && (
            <p className="rounded-lg border border-slate-800 bg-[#070b14] p-2.5 font-mono text-[11px] leading-relaxed text-slate-300">
              {feedback}
            </p>
          )}
        </>
      )}
    </aside>
  )
}

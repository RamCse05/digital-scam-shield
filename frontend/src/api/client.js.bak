const API_BASE = import.meta.env.VITE_API_BASE_URL || '/api/v1'

async function handleResponse(response) {
  const data = await response.json().catch(() => null)
  if (!response.ok) {
    const detail =
      Array.isArray(data?.detail)
        ? data.detail.map((err) => err.msg).join('; ')
        : data?.detail || `Request failed with status ${response.status}`
    throw new Error(detail)
  }
  return data
}

export async function fetchApiHealth() {
  const res = await fetch(`${API_BASE}/health`)
  return handleResponse(res)
}

export async function fetchScanHistory(limit = 25) {
  const res = await fetch(`${API_BASE}/scans?limit=${limit}`)
  return handleResponse(res)
}

export async function submitScanAnalysis({ channel, content }) {
  const res = await fetch(`${API_BASE}/scans/analyze`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ channel, content }),
  })
  return handleResponse(res)
}

export async function submitScreenshotScan(file) {
  const formData = new FormData()
  formData.append('file', file)
  const res = await fetch(`${API_BASE}/scans/analyze-screenshot`, {
    method: 'POST',
    body: formData,
  })
  return handleResponse(res)
}

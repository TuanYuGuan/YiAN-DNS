import { request } from './http.js'

export function fetchQueries({ q = '', status = 'all', reason = 'all', limit = 200 } = {}) {
  const params = new URLSearchParams()
  if (q) params.set('q', q)
  if (status && status !== 'all') params.set('status', status)
  if (reason && reason !== 'all') params.set('reason', reason)
  params.set('limit', String(limit))
  return request(`/api/queries?${params.toString()}`)
}

export function fetchQueryDetail(id) {
  return request(`/api/queries/detail?id=${encodeURIComponent(id)}`)
}

export function addAllowRule(domain) {
  return request('/api/rules', {
    method: 'POST',
    body: JSON.stringify({ content: domain, group: 'allowlist' })
  })
}

export function addBlockRule(domain) {
  return request('/api/rules', {
    method: 'POST',
    body: JSON.stringify({ content: domain, group: 'blocklist' })
  })
}
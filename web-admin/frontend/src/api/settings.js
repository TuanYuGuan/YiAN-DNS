import { request } from './http.js'

export function fetchConfig() {
  return request('/api/config')
}

export function saveConfig(patch) {
  return request('/api/config', {
    method: 'PUT',
    body: JSON.stringify(patch)
  })
}

export function clearQueryLog() {
  return request('/api/maintenance/clear-query-log', { method: 'POST' })
}

export function clearStats() {
  return request('/api/maintenance/clear-stats', { method: 'POST' })
}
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
export function restartService() {
  return request('/api/system/restart', { method: 'POST' })
}

export function shutdownService() {
  return request('/api/system/shutdown', { method: 'POST' })
}

export function resetUpstreamState() {
  return request('/api/upstream/reset', { method: 'POST' })
}
export function fetchSystemInfo() {
  return request('/api/system/info')
}
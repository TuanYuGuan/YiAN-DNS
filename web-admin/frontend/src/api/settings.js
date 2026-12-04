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
/** AI Engine 运行态快照（available/本地版本/版本偏好/白名单条目数/同步时间）。 */
export function fetchAiEngineStatus() {
  return request('/api/v1/ai/engine/status')
}

/** 云端特征库版本列表（网关持 API Key 代理拉取，浏览器不接触凭据）。 */
export function fetchAiModelVersions() {
  return request('/api/v1/ai/model/versions')
}

/** 立即触发一轮版本/白名单对齐（应用指定版本后即刻生效，不等 24h 周期）。 */
export function triggerAiEngineCheck() {
  return request('/api/v1/ai/engine/check', { method: 'POST' })
}
import { request } from './http.js'

/** 授权状态（本地绑定 + API-Server 查询结果）。 */
export function fetchLicenseStatus() {
  return request('/api/v1/license/status')
}

/** 保存 API Key（空串表示清除绑定）；保存前后端会先向授权服务器验证。 */
export function saveApiKey(apiKey) {
  return request('/api/v1/license/key', {
    method: 'PUT',
    body: JSON.stringify({ apiKey })
  })
}

/** 遥测开关（默认开启，等保二级默认关闭，关闭热生效）。 */
export function saveTelemetry(enabled) {
  return request('/api/v1/license/telemetry', {
    method: 'PUT',
    body: JSON.stringify({ enabled })
  })
}

/** 首次登录隐私说明已告知状态（按实例，确认后不再重复弹窗）。 */
export function markTelemetryNoticeSeen() {
  return request('/api/v1/license/notice', {
    method: 'PUT',
    body: JSON.stringify({ telemetryNoticeSeen: true })
  })
}

/** 立即执行一次遥测上报（需开启遥测）。 */
export function reportTelemetryNow() {
  return request('/api/v1/license/telemetry/report', { method: 'POST' })
}

/** 按 API Key 拉取上游拦截源（叠加本地加载状态）。 */
export function fetchLicenseSources() {
  return request('/api/v1/license/sources')
}

/** 上游拦截源自动更新配置（enabled / intervalDays / lastRunAt）。 */
export function fetchSourceAutoUpdate() {
  return request('/api/v1/license/sources/auto-update')
}

/** 保存自动更新开关与周期（1/7/30/90/180 天）。 */
export function saveSourceAutoUpdate(enabled, intervalDays) {
  return request('/api/v1/license/sources/auto-update', {
    method: 'PUT',
    body: JSON.stringify({ enabled, intervalDays })
  })
}

/** 立即同步一轮（目录刷新 + 已启用源重拉，异步触发）。 */
export function refreshSourcesNow() {
  return request('/api/v1/license/sources/refresh-now', { method: 'POST' })
}

/** 开启并加载源（下载 → 解析 → 编译 → 热替换）。 */
export function enableSource(sourceId) {
  return request('/api/v1/license/sources/' + encodeURIComponent(sourceId) + '/enable', {
    method: 'POST'
  })
}

/** 关闭源（立即卸载规则，保留缓存）。 */
export function disableSource(sourceId) {
  return request('/api/v1/license/sources/' + encodeURIComponent(sourceId) + '/disable', {
    method: 'POST'
  })
}
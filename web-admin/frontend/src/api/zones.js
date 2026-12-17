import { request, requestDownload } from './http.js'

/** 本地 Zone 状态：视图、区列表与热更新状态。 */
export function fetchZoneStatus() {
  return request('/api/v1/zones/status')
}

/** 某个 Zone 的全部记录（主机名为相对值，@ 表示 apex）。 */
export function fetchZoneRecords(view, zoneName) {
  return request('/api/v1/zones/' + encodeURIComponent(view) + '/'
    + encodeURIComponent(zoneName) + '/records')
}

/**
 * 新建空 Zone（后端写 SOA/NS 骨架并 reload）。
 *
 * @param {{zoneName: string, view: string, type: 'FORWARD'|'REVERSE'}} payload
 */
export function createZone(payload) {
  return request('/api/v1/zones', {
    method: 'POST',
    body: JSON.stringify(payload)
  })
}

/** 删除 Zone 文件（后端 reload）。 */
export function deleteZone(view, zoneName) {
  return request('/api/v1/zones/' + encodeURIComponent(view) + '/'
    + encodeURIComponent(zoneName), { method: 'DELETE' })
}

/**
 * 追加解析记录（后端先 Master 读取现有记录，再完整写回）。
 *
 * @param {{name: string, type: string, ttl: number, value: string}} payload
 */
export function addZoneRecord(view, zoneName, payload) {
  return request('/api/v1/zones/' + encodeURIComponent(view) + '/'
    + encodeURIComponent(zoneName) + '/records', {
    method: 'POST',
    body: JSON.stringify(payload)
  })
}

/**
 * 删除指定 owner+type 的记录。
 * value 非空时按 DTO value 精确删除同名同类型中的某一条，解决多值 A 记录误删第一条的问题。
 */
export function deleteZoneRecord(view, zoneName, name, type, value) {
  let query = 'name=' + encodeURIComponent(name) + '&type=' + encodeURIComponent(type)
  if (value !== undefined && value !== null && value !== '') {
    query += '&value=' + encodeURIComponent(value)
  }
  return request('/api/v1/zones/' + encodeURIComponent(view) + '/'
    + encodeURIComponent(zoneName) + '/records?' + query, { method: 'DELETE' })
}

/**
 * 修改解析记录（后端锁内 Master 全量读取、原地替换 TTL/值后原子写回并 reload）。
 * name/type 仅用于定位，禁止修改；previousValue 为被编辑行的原值，
 * 多值同名同类型记录时用于精确锁定目标条目。
 *
 * @param {{name: string, type: string, ttl: number, value: string, previousValue: string}} payload
 */
export function updateZoneRecord(view, zoneName, payload) {
  return request('/api/v1/zones/' + encodeURIComponent(view) + '/'
    + encodeURIComponent(zoneName) + '/records', {
    method: 'PUT',
    body: JSON.stringify(payload)
  })
}

/**
 * 将 Zone 文件移动到目标视图目录（后端锁内 ATOMIC_MOVE + reload，目标视图必须已存在，
 * 同名 Zone 冲突时返回 409）。
 *
 * @param {string} view     当前视图
 * @param {string} zoneName 区名
 * @param {string} targetView 目标视图目录 ID
 */
export function moveZone(view, zoneName, targetView) {
  return request('/api/v1/zones/' + encodeURIComponent(view) + '/'
    + encodeURIComponent(zoneName) + '/move', {
    method: 'PUT',
    body: JSON.stringify({ targetView })
  })
}

/** 删除视图下所有 .zone；目录为空时后端会一并删除（default 基线永不删除）。 */
export function deleteZoneViewZones(view) {
  return request('/api/v1/zones/views/' + encodeURIComponent(view), { method: 'DELETE' })
}

/**
 * 新建网段视图（CIDR → v4_/v6_ 目录，后端负责规范化与 reload）。
 *
 * @param {string} cidr 网段（如 192.168.1.0/24）
 * @param {string} [displayName] 可选 UI 展示名（如“办公室内网”）
 */
export function createZoneView(cidr, displayName) {
  const body = { cidr }
  if (displayName !== undefined && displayName !== null && displayName !== '') {
    body.displayName = displayName
  }
  return request('/api/v1/zones/views', {
    method: 'POST',
    body: JSON.stringify(body)
  })
}

/**
 * 修改视图展示名：只写 views.json，不重命名物理目录。
 *
 * @param {string} view 物理目录名
 * @param {string} displayName 新展示名；空串表示恢复目录 ID
 */
export function renameZoneView(view, displayName) {
  return request('/api/v1/zones/views/' + encodeURIComponent(view) + '/name', {
    method: 'PUT',
    body: JSON.stringify({ displayName })
  })
}

/**
 * 上传 BIND .zone 文件到指定视图，后端落盘后立即重载并返回最新状态。
 *
 * @param {File} file 浏览器 File 对象
 * @param {string} view default 或 v4_/v6_ 网段目录名
 */
export function uploadZoneFile(file, view = 'default') {
  const form = new FormData()
  form.append('file', file)
  return request('/api/v1/zones/upload?view=' + encodeURIComponent(view), {
    method: 'POST',
    body: form
  })
}
// ==================== Zone 导出（只读，blob 下载） ====================

/**
 * 导出单个 Zone（BIND .zone 原始字节，可直接回传 uploadZoneFile 无损还原）。
 *
 * @returns {Promise<{blob: Blob, filename: string}>} filename 取自后端
 *          Content-Disposition（`<zoneName>.zone`），前端不本地拼名（审核意见①）
 */
export function exportZoneFile(view, zoneName) {
  return requestDownload(
    '/api/v1/zones/export/' + encodeURIComponent(view) + '/' + encodeURIComponent(zoneName),
    zoneName + '.zone'
  )
}

/**
 * 导出某视图全部 Zone（zip，条目 `<view>/<zoneName>.zone`）。
 *
 * @param {string} view default 或 v4_/v6_ 视图目录名，例如 192.168.1.0/24 对应 v4_192.168.1.0_24
 */
export function exportViewZones(view) {
  return requestDownload('/api/v1/zones/export/' + encodeURIComponent(view),
    'zones-' + view + '.zip')
}

/** 导出全部视图（zip，保留 `<view>/<zoneName>.zone` 分层，解压回 zones 根即还原）。 */
export function exportAllZones() {
  return requestDownload('/api/v1/zones/export', 'zones-all.zip')
}

/** 触发浏览器保存 Blob（用完立即 revokeObjectURL，防内存泄漏）。 */
export function saveBlob(blob, filename) {
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  a.remove()
  URL.revokeObjectURL(url)
}
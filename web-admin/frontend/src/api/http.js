const TOKEN_KEY = 'dns_admin_token'

let unauthorizedHandler = null

export function setUnauthorizedHandler(fn) {
  unauthorizedHandler = fn
}

export function getToken() {
  return localStorage.getItem(TOKEN_KEY) || ''
}

export function setToken(token) {
  localStorage.setItem(TOKEN_KEY, token)
}

export function clearToken() {
  localStorage.removeItem(TOKEN_KEY)
}

export async function request(path, options = {}) {
  const { headers: extraHeaders, ...rest } = options
  // FormData 由浏览器自动带 multipart boundary，不能手动设置 Content-Type
  const isFormData = typeof FormData !== 'undefined' && rest.body instanceof FormData
  const headers = {
    ...(isFormData ? {} : { 'Content-Type': 'application/json' }),
    ...(extraHeaders || {})
  }
  const token = getToken()
  if (token) {
    headers.Authorization = `Bearer ${token}`
  }
  const res = await fetch(path, { ...rest, headers })
  if (res.status === 401) {
    clearToken()
    if (unauthorizedHandler) unauthorizedHandler()
    // message 文案保持不变（后端统一 401 口径）；附加 status/code 供展示端判别降噪，
    // 不影响 throw 传播链——调用方仍可像往常一样捕获与提示
    const err = new Error(`401 Unauthorized: ${rest.method || 'GET'} ${path}`)
    err.status = 401
    err.code = 'UNAUTHORIZED'
    throw err
  }
  if (!res.ok) {
    let detail = ''
    let code = ''
    try {
      const body = await res.text()
      if (body) {
        const parsed = JSON.parse(body)
        const text = parsed?.message
          || (Array.isArray(parsed?.errors) && parsed.errors.length
            ? parsed.errors.map(e => e.message || e.field).join('；')
            : '')
        // 业务错误码随消息透传（如 DOWNLOAD_FAILED），供页面按码归一提示文案
        code = parsed?.code || ''
        detail = parsed?.code ? `${parsed.code}：${text}` : text
      }
    } catch {
      // 非 JSON 错误体：保留状态码提示
    }
    const err = new Error(`${rest.method || 'GET'} ${path} -> HTTP ${res.status}${detail ? '：' + detail : ''}`)
    err.status = res.status
    err.code = code
    throw err
  }
  const text = await res.text()
  return text ? JSON.parse(text) : null
}
/**
 * 从 Content-Disposition 解析保存文件名（审核意见①统一口径的唯一实现）：
 * 优先 RFC 5987 `filename*=UTF-8''<percent-encoded>`，回退普通 `filename="..."`。
 * 解析不到返回空串，由调用方兜底。
 */
function filenameFromDisposition(disposition) {
  if (!disposition) return ''
  const ext = /filename\*=\s*(?:UTF-8|utf-8)''([^;]+)/.exec(disposition)
  if (ext) {
    try {
      return decodeURIComponent(ext[1].trim().replace(/^["']|["']$/g, ''))
    } catch {
      return ''
    }
  }
  const plain = /filename=\s*"?([^";]+)"?/i.exec(disposition)
  return plain ? plain[1].trim() : ''
}

/**
 * 二进制下载专用请求（导出 .zone / zip）：返回 { blob, filename }。
 *
 * 审核意见①：filename 唯一来源是后端响应头 Content-Disposition
 * （单 Zone 为 `<zoneName>.zone`，zip 为 `zones-<view|all>-<yyyyMMddHHmmss>.zip`），
 * 前端绝不本地拼时间戳；fallbackName 仅在响应头缺失时兜底。
 * 错误处理与 request() 同形：401 清 token 并触发跳转；非 2xx 解析 JSON 错误体
 * 透传业务 code；GET 天然无 Content-Type 请求头。
 */
export async function requestDownload(path, fallbackName = 'download') {
  const headers = {}
  const token = getToken()
  if (token) {
    headers.Authorization = `Bearer ${token}`
  }
  const res = await fetch(path, { method: 'GET', headers })
  if (res.status === 401) {
    clearToken()
    if (unauthorizedHandler) unauthorizedHandler()
    throw new Error(`401 Unauthorized: GET ${path}`)
  }
  if (!res.ok) {
    let detail = ''
    try {
      const parsed = JSON.parse(await res.text())
      const text = parsed?.message || ''
      detail = parsed?.code ? `${parsed.code}：${text}` : text
    } catch {
      // 非 JSON 错误体：保留状态码提示
    }
    throw new Error(`GET ${path} -> HTTP ${res.status}${detail ? '：' + detail : ''}`)
  }
  const filename = filenameFromDisposition(res.headers.get('content-disposition'))
  return { blob: await res.blob(), filename: filename || fallbackName }
}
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
    throw new Error(`401 Unauthorized: ${rest.method || 'GET'} ${path}`)
  }
  if (!res.ok) {
    let detail = ''
    try {
      const body = await res.text()
      if (body) {
        const parsed = JSON.parse(body)
        const text = parsed?.message
          || (Array.isArray(parsed?.errors) && parsed.errors.length
            ? parsed.errors.map(e => e.message || e.field).join('；')
            : '')
        // 业务错误码随消息透传（如 DOWNLOAD_FAILED），供页面按码归一提示文案
        detail = parsed?.code ? `${parsed.code}：${text}` : text
      }
    } catch {
      // 非 JSON 错误体：保留状态码提示
    }
    throw new Error(`${rest.method || 'GET'} ${path} -> HTTP ${res.status}${detail ? '：' + detail : ''}`)
  }
  const text = await res.text()
  return text ? JSON.parse(text) : null
}
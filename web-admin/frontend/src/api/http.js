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
  const headers = {
    'Content-Type': 'application/json',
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
        detail = parsed?.message
          || (Array.isArray(parsed?.errors) && parsed.errors.length
            ? parsed.errors.map(e => e.message || e.field).join('；')
            : '')
      }
    } catch {
      // 非 JSON 错误体：保留状态码提示
    }
    throw new Error(`${rest.method || 'GET'} ${path} -> HTTP ${res.status}${detail ? '：' + detail : ''}`)
  }
  const text = await res.text()
  return text ? JSON.parse(text) : null
}
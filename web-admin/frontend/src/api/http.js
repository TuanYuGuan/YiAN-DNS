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
    throw new Error(`${rest.method || 'GET'} ${path} -> HTTP ${res.status}`)
  }
  const text = await res.text()
  return text ? JSON.parse(text) : null
}
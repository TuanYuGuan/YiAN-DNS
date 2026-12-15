import { request } from './http.js'

/** 当前登录用户信息（含角色、是否需强制改密）。 */
export function fetchMe() {
  return request('/api/auth/me')
}

/** 修改本人密码（校验旧密码；confirmNewPassword 一致性 + invalidateOtherSessions 失效其他会话/Token）。 */
export function changePassword(oldPassword, newPassword, confirmNewPassword, invalidateOtherSessions) {
  return request('/api/v1/admin/users/change-password', {
    method: 'POST',
    body: JSON.stringify({ oldPassword, newPassword, confirmNewPassword, invalidateOtherSessions })
  })
}

/** 用户列表（仅 SUPER_ADMIN）。 */
export function fetchUsers() {
  return request('/api/v1/admin/users')
}

/** 新建用户。 */
export function createUser(payload) {
  return request('/api/v1/admin/users', {
    method: 'POST',
    body: JSON.stringify(payload)
  })
}

/** 编辑用户角色/状态。 */
export function updateUser(id, payload) {
  return request(`/api/v1/admin/users/${id}`, {
    method: 'PUT',
    body: JSON.stringify(payload)
  })
}

/** 管理员重置指定用户密码。 */
export function resetUserPassword(id, newPassword) {
  return request(`/api/v1/admin/users/${id}/password`, {
    method: 'PUT',
    body: JSON.stringify({ newPassword })
  })
}

/** 删除用户。 */
export function deleteUser(id) {
  return request(`/api/v1/admin/users/${id}`, { method: 'DELETE' })
}

/** 某用户的 Token 列表（不含明文/哈希）。 */
export function fetchTokens(userId) {
  return request(`/api/v1/admin/users/${userId}/tokens`)
}

/** 生成 Token（明文仅在本次响应返回一次）。 */
export function createToken(userId, payload) {
  return request(`/api/v1/admin/users/${userId}/tokens`, {
    method: 'POST',
    body: JSON.stringify(payload)
  })
}

/** 撤销 Token。 */
export function revokeToken(userId, tokenId) {
  return request(`/api/v1/admin/users/${userId}/tokens/${tokenId}`, { method: 'DELETE' })
}
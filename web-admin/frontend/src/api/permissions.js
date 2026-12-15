import { request } from './http.js'

/** 查询某用户的权限覆盖与有效权限（仅 SUPER_ADMIN，对话框回显）。 */
export function fetchUserPermissions(userId) {
  return request(`/api/v1/admin/users/${userId}/permissions`)
}

/** 保存某用户权限覆盖（仅 SUPER_ADMIN；body.permissions: {resource: READ|WRITE|EXECUTE|""}）。 */
export function saveUserPermissions(userId, permissions) {
  return request(`/api/v1/admin/users/${userId}/permissions`, {
    method: 'PUT',
    body: JSON.stringify({ permissions })
  })
}
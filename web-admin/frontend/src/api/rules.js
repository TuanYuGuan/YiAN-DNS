import { request } from './http.js'

export function fetchRuleList(group) {
  return request('/api/rules?group=' + encodeURIComponent(group))
}

export function saveRuleContent(group, content) {
  return request('/api/rules', {
    method: 'PUT',
    body: JSON.stringify({ group, content })
  })
}

export function saveRuleSources(group, sources, intervalSeconds, enabled) {
  return request('/api/rules/sources', {
    method: 'PUT',
    body: JSON.stringify({ group, sources, intervalSeconds, enabled })
  })
}

export function refreshRuleSources(group) {
  return request('/api/rules/sources/refresh?group=' + encodeURIComponent(group), {
    method: 'POST'
  })
}
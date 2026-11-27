/**
 * 综合日志 API 封装（操作 / 错误 / 运行 / 慢日志）。
 *
 * 所有查询都走后端分页：默认每次 50 条，后端硬上限 500 条；
 * 严禁前端一次性拉取整表导致浏览器卡死。
 */
import { request } from './http.js'

/** 后端支持的日志类型（与 /api/v1/logs/{type} 路径参数一致）。 */
export const LOG_TYPES = ['audit', 'error', 'runtime', 'slow']

/**
 * 分页查询某一类日志。
 *
 * @param {'audit'|'error'|'runtime'|'slow'} type 日志类型
 * @param {object} params 查询参数
 * @param {number} [params.from] 起始时间（epoch 毫秒）
 * @param {number} [params.to] 结束时间（epoch 毫秒）
 * @param {string} [params.keyword] 关键字
 * @param {number} [params.limit] 每页条数（默认 50）
 * @param {number} [params.offset] 偏移条数
 * @returns {Promise<{type:string,items:Array<object>,total:number,limit:number,offset:number}>}
 */
export function fetchLogs(type, params = {}) {
  const query = new URLSearchParams()
  query.set('limit', String(params.limit == null ? 50 : params.limit))
  query.set('offset', String(params.offset == null ? 0 : params.offset))
  if (params.from) query.set('from', String(params.from))
  if (params.to) query.set('to', String(params.to))
  if (params.keyword) query.set('keyword', params.keyword)
  return request(`/api/v1/logs/${type}?${query.toString()}`)
}

/**
 * 读取日志运行时设置（错误等级阈值 / 慢日志阈值 / 行数上限）。
 *
 * @returns {Promise<{errorLogThreshold:string,slowLogThresholdMs:number,limits:{errorLogs:number,slowLogs:number}}>}
 */
export function fetchLogSettings() {
  return request('/api/v1/logs/settings')
}

/**
 * 动态保存日志阈值（后端 AtomicReference 立即生效并写入 log-settings.properties）。
 *
 * @param {{errorLogThreshold?:string,slowLogThresholdMs?:number}} patch 要修改的字段
 * @returns {Promise<object>} 更新后的完整设置
 */
export function saveLogSettings(patch) {
  return request('/api/v1/logs/settings', {
    method: 'PUT',
    body: JSON.stringify(patch)
  })
}
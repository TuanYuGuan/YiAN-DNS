/**
 * 综合日志 API 封装（操作 / 错误 / 运行 / 慢日志）。
 *
 * 所有查询都走后端分页：默认每次 50 条，后端硬上限 500 条；
 * 严禁前端一次性拉取整表导致浏览器卡死。
 */
import { request } from './http.js'

/** 后端支持的日志类型（与 /api/v1/logs/{type} 路径参数一致）。 */
export const LOG_TYPES = ['audit', 'error', 'runtime', 'slow', 'ai_dga']

/**
 * 分页查询某一类日志。
 *
 * @param {'audit'|'error'|'runtime'|'slow'|'ai_dga'} type 日志类型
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
 * AI 疑似威胁 Top5 聚合（GET /api/v1/logs/ai_dga/top_stats）。
 *
 * <p>返回时间窗内「被判定为 AI 疑似威胁」的二级域名 Top5 与客户端 IP Top5，
 * 供「AI 疑似威胁」页签顶部双卡横向条形图消费。from/to 为强制必传（后端缺失/非法 400），
 * 域名侧聚合口径为标准 eTLD+1（如 a.b.com.cn → b.com.cn）。</p>
 *
 * @param {object} params 查询参数
 * @param {number} params.from 起始时间（epoch 毫秒，必传）
 * @param {number} params.to 结束时间（epoch 毫秒，必传）
 * @returns {Promise<{from:number,to:number,
 *   topDomains:Array<{name:string,value:number}>,
 *   topIps:Array<{name:string,value:number}>}>}
 */
export function fetchAiDgaTopStats(params = {}) {
  const query = new URLSearchParams()
  if (params.from) query.set('from', String(params.from))
  if (params.to) query.set('to', String(params.to))
  return request(`/api/v1/logs/ai_dga/top_stats?${query.toString()}`)
}

/**

 * 查询日志（原「日志看板」）物理分页查询（GET /api/v1/logs，服务端 LIMIT/OFFSET，绝不全量返回）。
 *
 * <p>看板正文口径为解析日志流：{@code params.type='query'}（早期「查询日志」页面的
 * query_logs 数据，行字段含 qname/clientAddress/status/reason 等 DTO camelCase）。</p>
 *
 * <p>服务端契约：limit 缺省 50、硬上限 100（超出自动截断并以回显 limit 为准）；
 * offset 缺省 0；from 缺省时服务端按「最近 1h」兜底，防止无条件全表 COUNT；
 * status/reason 为解析日志推导列过滤键（仅 type=query 生效，非法值后端 400）。</p>
 *
 * @param {object} params 查询参数
 * @param {'query'|'all'|'audit'|'error'|'runtime'|'slow'} [params.type='all'] 日志类型（看板固定传 'query'）
 * @param {number} [params.from] 起始时间（epoch 毫秒）
 * @param {number} [params.to] 结束时间（epoch 毫秒）
 * @param {string} [params.keyword] 关键字模糊过滤（query 类型匹配域名/客户端 IP）
 * @param {'BLOCKED'|'PROCESSED'|'ERROR'} [params.status] 状态过滤键（后端大写归一）
 * @param {'UPSTREAM'|'CACHE'|'FILTER'|'NXDOMAIN'|'UPSTREAM_ERROR'|'REFUSED'|'PARSE_ERROR'|'LOCAL'} [params.reason] 原因过滤键（后端大写归一）
 * @param {number} [params.limit] 每页条数（30/50/100，服务端最大 100）
 * @param {number} [params.offset] 偏移条数
 * @returns {Promise<{total:number,rows:Array<object>,limit:number,offset:number,type:string}>}
 *          PageResult：total 总记录数、rows 当前页数据
 */
export function fetchLogPage(params = {}) {
  const query = new URLSearchParams()
  query.set('type', params.type || 'all')
  query.set('limit', String(params.limit == null ? 50 : params.limit))
  query.set('offset', String(params.offset == null ? 0 : params.offset))
  if (params.from) query.set('from', String(params.from))
  if (params.to) query.set('to', String(params.to))
  if (params.keyword) query.set('keyword', params.keyword)
  if (params.status) query.set('status', params.status)
  if (params.reason) query.set('reason', params.reason)
  return request(`/api/v1/logs?${query.toString()}`)
}

/**
 * 快捷放行：把域名追加到白名单（POST /api/v1/rules/whitelist）。
 *
 * <p>后端复用 RuleService.add（allowlist 组）：域名合法性与去重由后端裁决，
 * accepted=false 时以 HTTP 400 返回（request 封装会抛错，message 含原因）；
 * 落盘成功后后端自动触发过滤引擎热重载，无需重启网关。</p>
 *
 * @param {string} domain 要放行的域名（如 cn.bing.com）
 * @returns {Promise<{accepted:boolean,group:string,addedRules:number,message:string}>}
 *          RuleResponse：accepted 是否入组成功、message 后端裁决文案
 */
export function addToWhitelist(domain) {
  return request('/api/v1/rules/whitelist', {
    method: 'POST',
    body: JSON.stringify({ domain })
  })
}

/**
 * 快捷拦截：把域名追加到拦截黑名单（POST /api/v1/rules/blocklist）。
 *
 * <p>与 {@link addToWhitelist} 对称：复用 RuleService.add（blocklist 组），
 * 落盘成功后自动触发过滤引擎热重载。</p>
 *
 * @param {string} domain 要拦截的域名（如 ads.example.com）
 * @returns {Promise<{accepted:boolean,group:string,addedRules:number,message:string}>}
 *          RuleResponse：accepted 是否入组成功、message 后端裁决文案
 */
export function addToBlocklist(domain) {
  return request('/api/v1/rules/blocklist', {
    method: 'POST',
    body: JSON.stringify({ domain })
  })
}

/**
 * 读取日志运行时设置（错误等级阈值 / 慢日志阈值 / 行数上限）。
 *
 * @returns {Promise<{errorLogThreshold:string,slowLogThresholdMs:number,limits:{errorLogs:number,slowLogs:number}}>}
 */
export function fetchLogSettings() {
  return request('/api/v1/logs/settings')
}

/** 审计哈希链完整性校验（合规开启时返回 intact/checked/brokenRecordId/message）。 */
export function verifyAuditChain() {
  return request('/api/v1/logs/audit/verify')
}

/**
 * 审计日志高危清空（合规开启时可用）。
 * 必须有二次确认 confirm=true 与双人审批 approver（不得与当前操作人相同）。
 */
export function clearAuditLog(body) {
  return request('/api/v1/logs/audit/clear', {
    method: 'POST',
    body: JSON.stringify(body)
  })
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
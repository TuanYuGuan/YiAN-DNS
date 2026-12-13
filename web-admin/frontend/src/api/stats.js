/*
 * 流量看板 API 封装：GET /api/v1/stats（24h 真实解析量 + 客户端 IP Top 榜）
 * 与 GET /api/v1/metrics/predict/history（最近 24h MLP 预测历史）。
 */
import { request } from './http.js'

/**
 * 最近 24 小时流量统计。
 * @returns {Promise<{hourlyTraffic: Array<{hourBucket:number, queryCount:number}>,
 *   topClients: Array<{clientIp:string, hits:number}>}>}
 */
export function fetchTrafficStats() {
    return request('/api/v1/stats')
}

/**
 * 最近 24 小时预测历史（同一目标小时仅最新一条）。
 * @returns {Promise<{points: Array<{predictedAtMs:number, targetHourBucket:number,
 *   predictedHourlyCount:number, warning:boolean, confidence:number}>}>}
 */
export function fetchPredictHistory() {
    return request('/api/v1/metrics/predict/history')
}

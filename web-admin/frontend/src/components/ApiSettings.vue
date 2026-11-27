<template>
  <div class="api-settings">
    <el-tabs v-model="activeTab" class="api-tabs">
      <!-- ===== 区域 A：授权状态 ===== -->
      <el-tab-pane label="授权状态" name="license">
        <div v-loading="statusLoading" class="license-panel">
          <div class="license-head">
            <el-tag :type="tierTagType" size="large" effect="dark">{{ tierName }}</el-tag>
            <span v-if="status?.username" class="license-user">账户：{{ status.username }}</span>
            <el-tag v-if="status && status.bound && !status.valid" type="danger" size="small">
              授权无效或已过期
            </el-tag>
            <el-tag v-else-if="status && status.bound" type="success" size="small">授权有效</el-tag>
          </div>

          <el-alert
            v-if="status?.error"
            :title="status.error"
            type="warning"
            :closable="false"
            show-icon
            class="license-alert"
          />

          <!-- Key 失效不阻断遥测：明确告知将匿名降级，避免 UI 与真实链路状态不一致 -->
          <el-alert
            v-if="status && status.bound && !status.valid"
            title="遥测不会因 Key 失效而中断：上报将自动降级为匿名模式（仅聚合指标，不含域名与客户端 IP）。如需恢复授权功能，请重新绑定有效 API Key。"
            type="info"
            :closable="false"
            show-icon
            class="license-alert"
          />

          <el-form label-width="110px" class="license-form">
            <el-form-item label="API Key">
              <div class="key-row">
                <el-input
                  v-model="apiKeyInput"
                  type="password"
                  show-password
                  placeholder="输入 API Key（yian 开头，共 32 位）"
                  maxlength="128"
                  clearable
                  class="key-input"
                />
                <el-button type="primary" :loading="savingKey" @click="onSaveKey">保存</el-button>
                <el-button
                  v-if="status?.bound"
                  :loading="savingKey"
                  @click="onClearKey"
                >清除绑定</el-button>
              </div>
              <div v-if="status?.apiKeyMasked" class="form-tip">
                当前已绑定：{{ status.apiKeyMasked }}
              </div>
            </el-form-item>

            <el-form-item label="授权版本">
              <div class="info-line">
                <el-tag :type="tierTagType" size="small">{{ tierName }}</el-tag>
                <span class="muted">（由授权服务器下发）</span>
              </div>
            </el-form-item>

            <el-form-item label="开始时间">
              <span class="info-value">{{ formatTime(status?.startAtMs, '未知') }}</span>
            </el-form-item>

            <el-form-item label="到期时间">
              <span class="info-value">{{ formatTime(status?.expiresAtMs, '永久有效') }}</span>
            </el-form-item>

            <el-form-item label="允许遥测">
              <div class="info-line">
                <el-switch
                  :model-value="Boolean(status?.telemetryEnabled)"
                  :loading="savingTelemetry"
                  :disabled="!status?.bound"
                  @change="onTelemetryChange"
                />
                <span v-if="status?.bound" class="muted">
                  开启后每 15 分钟上报解析总次数/峰值QPS/延迟 P50-P95-P99-P999（不含域名与 IP）
                </span>
                <span v-else class="muted">
                  社区版强制开启匿名遥测（置灰不可关闭）：每 15 分钟匿名上报解析总次数、峰值 QPS、延迟 P50/P95/P99/P999（不含域名与客户端 IP）
                </span>
              </div>
            </el-form-item>

            <el-form-item label="立即上报">
              <div class="info-line">
                <el-button
                  size="small"
                  type="primary"
                  :loading="reportingTelemetry"
                  :disabled="Boolean(status?.bound) && !status?.telemetryEnabled"
                  @click="onReportNow"
                >
                  立即上报遥测
                </el-button>
                <span class="muted">不等 15 分钟周期，马上向授权服务器发送一次</span>
              </div>
            </el-form-item>
          </el-form>
        </div>
      </el-tab-pane>

      <!-- ===== 区域 B：源拦截列表 ===== -->
      <el-tab-pane label="源拦截列表" name="sources">
        <div class="toolbar">
          <el-button size="small" :loading="sourcesLoading" @click="loadSources">刷新列表</el-button>
          <span v-if="sourceMessage" class="hint">{{ sourceMessage }}</span>
        </div>
        <div v-loading="sourcesLoading" class="table-wrap">
          <el-table :data="sources" size="small" empty-text="暂无源列表（绑定 API Key 后可拉取）">
            <el-table-column prop="name" label="名称" min-width="160" show-overflow-tooltip />
            <el-table-column label="列表类型" width="110" align="center">
              <template #default="{ row }">
                <el-tag size="small" :type="row.listType === 'WHITE' ? 'success' : 'danger'">
                  {{ row.listType === 'WHITE' ? '放行' : '拦截' }}
                </el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="ruleCount" label="规则数" width="100" align="right" />
            <el-table-column prop="version" label="版本" width="140" show-overflow-tooltip />
            <el-table-column label="最后更新时间" width="170">
              <template #default="{ row }">{{ formatIso(row.updatedAt) }}</template>
            </el-table-column>
            <el-table-column label="当前状态" width="110" align="center">
              <template #default="{ row }">
                <el-tooltip
                  :content="row.lastError || '规则已编译并生效'"
                  :disabled="!row.lastError"
                  placement="top"
                >
                  <el-tag size="small" :type="statusTagType(row.loadedStatus)">
                    {{ statusText(row.loadedStatus) }}
                  </el-tag>
                </el-tooltip>
              </template>
            </el-table-column>
            <el-table-column label="操作" width="100" align="center" fixed="right">
              <template #default="{ row }">
                <el-switch
                  :model-value="row.enabled"
                  :loading="row.switching"
                  @change="value => onToggle(row, value)"
                />
              </template>
            </el-table-column>
          </el-table>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>

<script setup>
import { ref, computed, onMounted } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import {
  fetchLicenseStatus,
  saveApiKey,
  saveTelemetry,
  reportTelemetryNow,
  fetchLicenseSources,
  enableSource,
  disableSource
} from '../api/license.js'

const activeTab = ref('license')
const statusLoading = ref(false)
const sourcesLoading = ref(false)
const savingKey = ref(false)
const savingTelemetry = ref(false)
const reportingTelemetry = ref(false)
const status = ref(null)
const sources = ref([])
const sourceMessage = ref('')
const apiKeyInput = ref('')

const tierName = computed(() => status.value?.tierName || '社区版')
const tierTagType = computed(() => {
  switch (status.value?.tier) {
    case 'PREMIUM':
      return 'danger'
    case 'PRO':
      return 'warning'
    case 'FREE':
      return 'success'
    default:
      return 'info'
  }
})

function statusText(value) {
  if (value === 'LOADED') return '已加载'
  if (value === 'ERROR') return '加载失败'
  return '未加载'
}

function statusTagType(value) {
  if (value === 'LOADED') return 'success'
  if (value === 'ERROR') return 'danger'
  return 'info'
}

function formatTime(ms, fallback) {
  if (ms == null || ms <= 0) return fallback
  return new Date(Number(ms)).toLocaleString('zh-CN')
}

function formatIso(text) {
  if (!text) return '—'
  const parsed = new Date(text)
  return Number.isNaN(parsed.getTime()) ? text : parsed.toLocaleString('zh-CN')
}

/** 按 HTTP 状态与业务错误码归一提示；优先使用后端 message，避免 502 一刀切掩盖真实原因。 */
function apiErrorText(e, fallback) {
  const msg = String(e?.message || '')
  if (msg.startsWith('401')) return '登录已过期，已自动登出'
  const httpStatus = Number((msg.match(/HTTP (\d+)/) || [])[1])
  if (msg.includes('INVALID_API_KEY')) return 'API Key 无效或已过期'
  if (msg.includes('TELEMETRY_DISABLED')) return '遥测未开启，请先打开“允许遥测”'
  if (msg.includes('TELEMETRY_REJECTED')) {
    return msg.includes('401') || msg.includes('403')
      ? 'API Key 无效，遥测被授权服务器拒绝'
      : '遥测上报被授权服务器拒绝'
  }
  if (msg.includes('TELEMETRY_UNAVAILABLE')) return '遥测上报器未装配'
  if (msg.includes('LICENSE_UNREACHABLE')) return '无法连接授权服务器'
  if (msg.includes('LICENSE_UNAVAILABLE')) return '授权服务器暂时不可用'
  if (msg.includes('NO_API_KEY')) return '未配置 API Key，无法加载官方源'
  if (msg.includes('DOWNLOAD_FAILED')) return '规则下载失败，请稍后重试'
  if (httpStatus === 404) return '规则源不存在'
  // 仅在无具体业务码时兜底为通用不可用提示
  if (httpStatus === 502) return '授权服务器不可用，请稍后重试'
  const index = msg.indexOf('：')
  return index >= 0 ? msg.slice(index + 1) : (fallback || msg)
}

async function loadStatus() {
  statusLoading.value = true
  try {
    status.value = await fetchLicenseStatus()
  } catch (e) {
    ElMessage.error(apiErrorText(e, '加载授权状态失败'))
  } finally {
    statusLoading.value = false
  }
}

async function loadSources() {
  sourcesLoading.value = true
  try {
    const data = await fetchLicenseSources()
    sources.value = (data?.sources || []).map(item => ({ ...item, switching: false }))
    sourceMessage.value = data?.message || ''
  } catch (e) {
    ElMessage.error(apiErrorText(e, '加载源列表失败'))
  } finally {
    sourcesLoading.value = false
  }
}

async function onSaveKey() {
  const value = apiKeyInput.value.trim()
  if (!value) {
    ElMessage.warning('请输入 API Key')
    return
  }
  savingKey.value = true
  try {
    status.value = await saveApiKey(value)
    apiKeyInput.value = ''
    ElMessage.success('API Key 已验证并保存')
    await loadSources()
  } catch (e) {
    ElMessage.error(apiErrorText(e, 'API Key 保存失败'))
  } finally {
    savingKey.value = false
  }
}

async function onClearKey() {
  try {
    await ElMessageBox.confirm(
      '清除绑定后，已加载的源规则仍会保留，但无法再刷新或新增源。确认清除？',
      '清除 API Key',
      { type: 'warning', confirmButtonText: '清除', cancelButtonText: '取消' }
    )
  } catch {
    return
  }
  savingKey.value = true
  try {
    status.value = await saveApiKey('')
    ElMessage.success('已清除 API Key 绑定')
    await loadSources()
  } catch (e) {
    ElMessage.error(apiErrorText(e, '清除绑定失败'))
  } finally {
    savingKey.value = false
  }
}

async function onTelemetryChange(value) {
  if (!status.value?.bound) {
    ElMessage.warning('社区版强制开启匿名遥测，无法关闭')
    return
  }
  savingTelemetry.value = true
  try {
    const data = await saveTelemetry(Boolean(value))
    if (status.value) {
      status.value.telemetryEnabled = Boolean(data?.telemetryEnabled)
    }
    ElMessage.success(Boolean(value) ? '已开启遥测' : '已关闭遥测')
  } catch (e) {
    ElMessage.error(apiErrorText(e, '遥测设置保存失败'))
    await loadStatus()
  } finally {
    savingTelemetry.value = false
  }
}

async function onReportNow() {
  reportingTelemetry.value = true
  try {
    const data = await reportTelemetryNow()
    if (data?.reported && data?.degraded) {
      // Key 失效但匿名端点已接收：如实告知用户“授权无效、遥测已匿名送达”
      ElMessage.warning('API Key 无效，已自动降级为匿名上报（HTTP ' + data.status + '）')
      await loadStatus()
    } else if (data?.reported) {
      ElMessage.success('遥测已上报（授权服务器 HTTP ' + data.status + '）')
      if (data?.anonymous && !status.value?.bound) {
        await loadStatus()
      }
    } else {
      ElMessage.warning('本次未上报（暂无指标快照）')
    }
  } catch (e) {
    ElMessage.error(apiErrorText(e, '遥测上报失败'))
    await loadStatus()
  } finally {
    reportingTelemetry.value = false
  }
}

async function onToggle(row, value) {
  row.switching = true
  try {
    if (value) {
      await enableSource(row.id)
      ElMessage.success('已加载，规则将在引擎重建后生效')
    } else {
      await disableSource(row.id)
      ElMessage.success('已卸载，规则立即失效（缓存保留）')
    }
    await loadSources()
  } catch (e) {
    ElMessage.error(apiErrorText(e, value ? '加载失败' : '卸载失败'))
    await loadSources()
  } finally {
    row.switching = false
  }
}

onMounted(() => {
  loadStatus()
  loadSources()
})
</script>

<style scoped>
.api-settings {
  background: #fff;
  border: 1px solid #eef2f7;
  border-radius: 12px;
  padding: 18px 20px;
  box-shadow: 0 1px 3px rgba(15, 23, 42, 0.06);
}

.api-tabs :deep(.el-tabs__header) {
  margin-bottom: 16px;
}

.license-panel {
  min-height: 240px;
}

.license-head {
  display: flex;
  align-items: center;
  gap: 14px;
  margin-bottom: 18px;
}

.license-user {
  font-size: 13px;
  color: #475569;
}

.license-alert {
  margin-bottom: 16px;
}

.license-form {
  max-width: 720px;
}

.key-row {
  display: flex;
  align-items: center;
  gap: 10px;
  width: 100%;
}

.key-input {
  flex: 1;
  min-width: 220px;
}

.info-line {
  display: flex;
  align-items: center;
  gap: 10px;
}

.info-value {
  font-size: 13px;
  color: #334155;
  font-variant-numeric: tabular-nums;
}

.form-tip {
  font-size: 12px;
  color: #94a3b8;
  line-height: 1.6;
  margin-top: 4px;
}

.muted {
  color: #94a3b8;
  font-size: 12px;
}

.toolbar {
  display: flex;
  align-items: center;
  gap: 12px;
  margin-bottom: 14px;
}

.hint {
  font-size: 12px;
  color: #b45309;
}

.table-wrap {
  min-height: 200px;
}
</style>
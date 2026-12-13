<!--
  AI Engine 设置组件（AiEngineSettings，v1.2.0-Beta.1 导航重构轮）：
  原「设置 → AI Engine」分区整体迁移为一页签件——AI Engine 开关、运行模式
  （观察/拦截 + BLOCK 高危二次确认防呆红线原样保留）、异常域名上报开关、
  特征库版本下拉与版本信息表。数据契约不变：
  - 开关系列写 filter.*（saveConfig 深合并 + 后端 applyAiDga 热更新）；
  - 运行态来自 /api/v1/ai/engine/status（未装配 available:false，指标 null
    保持 null 语义绝不兜底假数据，12-05 红线延续）；
  - 授权等级决定锁定（仅 PREMIUM 可开启；未绑定/未加载一律锁定，与后端同源）。
  轮询：active=!document.hidden 期间 30s 静默刷新状态与授权
  （原 SettingsPanel 系统轮询内嵌的 ai 分支迁移至此自治）。
-->
<template>
  <div class="ai-settings">
    <el-alert v-if="aiEngineLocked" type="warning" :closable="false" show-icon
              class="ai-lock-alert"
              title="当前授权版本不支持 AI Engine"
              description="AI Engine 仅高级版可用；专业版与企业免费版均不可开启，如需使用请升级授权。" />

    <section class="settings-section">
      <div class="section-title">AI Engine</div>
      <el-form label-width="150px" class="settings-form" @submit.prevent>
        <el-form-item label="AI Engine 开关">
          <el-switch v-model="ai.engineEnabled" :disabled="aiEngineLocked" />
          <span class="time-hint">
            开启后对 DNS 查询做 DGA 疑似检测（观察模式：仅记录日志、绝不拦截、不修改响应）
          </span>
        </el-form-item>
        <el-form-item label="AI 运行模式">
          <el-select v-model="ai.mode" :disabled="aiEngineLocked" style="width: 260px"
                     @change="onAiModeChange">
            <el-option label="观察模式 (仅告警不拦截)" value="OBSERVE" />
            <el-option label="拦截模式 (直接阻断恶意域名)" value="BLOCK" />
          </el-select>
          <span class="time-hint">
            {{ ai.mode === 'BLOCK'
              ? 'AI 判定恶意（概率 > 阈值）的域名将被 NXDOMAIN 阻断；云端 AI 拦截白名单降噪豁免的域名仍正常解析'
              : '仅记录日志与告警，绝不拦截任何 DNS 请求（建议先以本模式观察并做白名单降噪）' }}
          </span>
        </el-form-item>
        <el-form-item label="AI 异常域名上报">
          <el-switch v-model="ai.reportEnabled" :disabled="aiEngineLocked" />
          <span class="time-hint">
            将高置信疑似异常域名上报至云端威胁情报
          </span>
        </el-form-item>
        <!-- 开启后联动：特征库版本下拉（语义化数值倒序，首项标注最新） -->
        <el-form-item v-if="ai.engineEnabled && !aiEngineLocked" label="特征库版本">
          <el-select v-model="ai.pinnedVersion" :loading="aiVersionBusy"
                     :disabled="aiVersionBusy || !ai.available" style="width: 360px"
                     @change="applyAiModelVersion">
            <el-option value="auto"
                       :label="'自动 · 跟随云端最新' + (aiLatestVersion ? '（' + aiLatestVersion + '｜最新）' : '')" />
            <el-option v-for="(item, idx) in sortedAiVersions" :key="item.version"
                       :value="item.version" :label="aiVersionLabel(item, idx)" />
          </el-select>
          <span class="time-hint">
            {{ ai.available
              ? '本地当前生效：' + (ai.localModelVersion || '默认模型') + '；切换即刻热替换'
              : '未绑定 API Key 或授权不足，无法拉取云端版本列表' }}
          </span>
        </el-form-item>
        <el-form-item>
          <el-button type="primary" :loading="savingAi" :disabled="aiEngineLocked"
                     @click="saveAiEngine">保存配置</el-button>
          <el-button @click="resetAi">重置</el-button>
        </el-form-item>
      </el-form>
    </section>

    <section class="settings-section">
      <div class="section-title">特征库版本信息</div>
      <el-descriptions :column="2" border size="small" class="ai-version-desc">
        <el-descriptions-item label="特征库版本">
          {{ featureDisplay.version }}
          <el-tag v-if="featureDisplay.latestTag" size="small" type="success"
                  class="latest-tag">最新</el-tag>
        </el-descriptions-item>
        <el-descriptions-item label="版本策略">{{ featureDisplay.strategy }}</el-descriptions-item>
        <el-descriptions-item label="白名单条目数">
          {{ featureDisplay.allowlist }}
          <span v-if="featureDisplay.allowlistSync" class="time-hint">
            同步于 {{ featureDisplay.allowlistSync }}
          </span>
        </el-descriptions-item>
        <el-descriptions-item label="更新日期">{{ featureDisplay.updatedAt }}</el-descriptions-item>
        <el-descriptions-item label="模型架构">{{ featureDisplay.model }}</el-descriptions-item>
        <el-descriptions-item label="词表 / 嵌入">{{ featureDisplay.vocab }}</el-descriptions-item>
        <el-descriptions-item label="卷积层">{{ featureDisplay.conv }}</el-descriptions-item>
        <el-descriptions-item label="训练样本">{{ featureDisplay.trainSamples }}</el-descriptions-item>
        <el-descriptions-item label="验证准确率">{{ featureDisplay.accuracy }}</el-descriptions-item>
      </el-descriptions>
      <div class="form-tip notes">{{ featureDisplay.tip }}</div>
    </section>
  </div>
</template>

<script setup>
import { computed, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import {
  fetchAiEngineStatus,
  fetchAiModelVersions,
  fetchConfig,
  saveConfig,
  triggerAiEngineCheck
} from '../api/settings.js'
import { fetchLicenseStatus } from '../api/license.js'

const props = defineProps({
  /** 页签激活态：非激活时暂停轮询（父 el-tabs 传入）。 */
  active: { type: Boolean, default: true }
})

const AI_POLL_INTERVAL = 30_000

const ai = reactive({
  engineEnabled: false,
  reportEnabled: false,
  mode: 'OBSERVE',
  available: false,
  pinnedVersion: 'auto',
  localModelVersion: '',
  allowlistCount: 0,
  allowlistLastSyncAt: '',
  // 后端 status 真实指标（仅模型加载成功时有值；未装配/未加载为 null/空串，绝不兜底假数据）
  localAccuracy: null,
  localTrainSamples: null,
  localReleaseDate: ''
})
const aiVersions = ref([])
const aiVersionBusy = ref(false)
const savingAi = ref(false)

const licenseStatus = reactive({
  bound: false,
  valid: false,
  tier: '',
  tierName: '社区版',
  loaded: false
})

/** AI Engine 仅高级版（PREMIUM）可用：未绑定、未加载、其余等级一律锁定。 */
const aiEngineLocked = computed(() => {
  if (!licenseStatus.loaded) return true
  if (!licenseStatus.bound) return true
  const tier = String(licenseStatus.tier || '').toUpperCase()
  return tier !== 'PREMIUM'
})

/** 解析 vX.Y.Z → 数值三元组；非法返回 null（不参与比较排序沉底）。 */
function parseSemver(v) {
  const m = /^v(\d+)\.(\d+)\.(\d+)$/.exec(String(v || '').trim())
  if (!m) return null
  return { major: Number(m[1]), minor: Number(m[2]), patch: Number(m[3]) }
}

/**
 * 语义化数值比较（红线：严禁字符串序——v1.10.0 必须大于 v1.9.0，
 * 与后端 AiModelStore.compareVersions 同口径）。
 */
function semverCompare(a, b) {
  const pa = parseSemver(a)
  const pb = parseSemver(b)
  if (!pa && !pb) return 0
  if (!pa) return -1
  if (!pb) return 1
  if (pa.major !== pb.major) return pa.major - pb.major
  if (pa.minor !== pb.minor) return pa.minor - pb.minor
  return pa.patch - pb.patch
}

/** 云端版本数值降序列表：idx===0 即“最新”（唯一判定依据）。 */
const sortedAiVersions = computed(() =>
  [...aiVersions.value].sort((a, b) => semverCompare(b.version, a.version))
)

const aiLatestVersion = computed(() =>
  sortedAiVersions.value.length > 0 ? sortedAiVersions.value[0].version : ''
)

/** 表格信息口径版本：本地已生效 > pinned 指定目标 > 云端最新首条。 */
const aiInfoVersion = computed(() => {
  if (ai.localModelVersion) return ai.localModelVersion
  const pinned = ai.pinnedVersion
  if (pinned && pinned !== 'auto') return pinned
  return aiLatestVersion.value || ''
})

function aiVersionLabel(item, idx) {
  const date = String(item.releaseDate || '').slice(0, 10) || '—'
  const acc = Number(item.accuracy) || 0
  const accText = acc > 0
    ? ` | 准确率: ${(acc > 1 ? acc : acc * 100).toFixed(1)}%`
    : ''
  const base = `${item.version} (${date}${accText})`
  if (idx === 0) return base + '（最新）'
  if (item.latest) return base + '（当前发布）'
  return base + (item.version === ai.localModelVersion ? '（本地生效）' : '')
}

/** 已加载 DGA 1D-CNN 模型的结构事实（仅 featureInfoActive 时展示）。 */
const AI_FEATURE_LIBRARY = {
  model: 'DGA-CNN（1D-CNN）',
  vocab: '128 × 16',
  conv: '32 通道 × 核 3'
}

const aiLocalVersionMeta = computed(() => {
  if (!aiInfoVersion.value) return null
  return sortedAiVersions.value.find(i => i.version === aiInfoVersion.value) || null
})

/**
 * 特征库信息生效判定：AI 开启 + 后端可用 + 有真实版本口径；
 * 否则九项全 '-'（杜绝「未生效却展示高精数据」假象）。
 */
const featureInfoActive = computed(() =>
  ai.engineEnabled === true && ai.available === true && Boolean(aiInfoVersion.value)
)

const featureDisplay = computed(() => {
  if (!featureInfoActive.value) {
    return {
      version: '-', strategy: '-', allowlist: '-', allowlistSync: '',
      updatedAt: '-', model: '-', vocab: '-', conv: '-',
      trainSamples: '-', accuracy: '-', latestTag: false,
      tip: '开启 AI Engine 并绑定有效授权后，将展示云端下发的特征库信息。'
    }
  }
  const meta = aiLocalVersionMeta.value
  const cloudSamples = Number(meta && meta.trainSamples) || 0
  const cloudAcc = Number(meta && meta.accuracy) || 0
  const samples = cloudSamples > 0 ? cloudSamples : (Number(ai.localTrainSamples) || 0)
  const acc = cloudAcc > 0 ? cloudAcc : (Number(ai.localAccuracy) || 0)
  const date = meta && meta.releaseDate
    ? String(meta.releaseDate).slice(0, 10)
    : (ai.localReleaseDate ? String(ai.localReleaseDate).slice(0, 10) : '-')
  return {
    version: aiInfoVersion.value,
    strategy: ai.pinnedVersion === 'auto' || !ai.pinnedVersion
      ? '自动（跟随云端最新）' : '指定：' + ai.pinnedVersion,
    allowlist: String(ai.allowlistCount || 0),
    allowlistSync: ai.allowlistLastSyncAt ? String(ai.allowlistLastSyncAt).slice(0, 10) : '',
    updatedAt: date,
    model: AI_FEATURE_LIBRARY.model,
    vocab: AI_FEATURE_LIBRARY.vocab,
    conv: AI_FEATURE_LIBRARY.conv,
    trainSamples: samples > 0 ? samples.toLocaleString('en-US') : '-',
    accuracy: acc > 0 ? `${(acc > 1 ? acc : acc * 100).toFixed(2)}%` : '-',
    latestTag: Boolean(ai.localModelVersion && ai.localModelVersion === aiLatestVersion.value),
    tip: '特征库默认随发布版本内置；绑定 API Key 并开启 AI Engine 后可选择应用云端版本，'
      + '白名单条目数来自云端「AI 拦截白名单」热更同步。'
  }
})

/** 拉取 AI Engine 运行态；可用时顺带取云端版本列表（失败静默空表）。 */
async function loadAiEngine() {
  try {
    const st = await fetchAiEngineStatus()
    if (st) {
      ai.available = st.available === true
      ai.pinnedVersion = st.pinnedVersion || 'auto'
      ai.localModelVersion = st.localModelVersion || ''
      ai.allowlistCount = Number(st.allowlistCount) || 0
      ai.allowlistLastSyncAt = st.allowlistLastSyncAt || ''
      // 真实模型指标：后端仅在加载成功时给数值；null/undefined 保持 null 语义
      ai.localAccuracy = (st.accuracy === null || st.accuracy === undefined) ? null : Number(st.accuracy)
      ai.localTrainSamples = (st.trainSamples === null || st.trainSamples === undefined) ? null : Number(st.trainSamples)
      ai.localReleaseDate = st.releaseDate || ''
    }
    if (ai.available) {
      const data = await fetchAiModelVersions()
      aiVersions.value = (data && data.versions) || []
    } else {
      aiVersions.value = []
    }
  } catch (e) {
    console.warn('[DNS控制台] AI Engine 状态加载失败（版本选择隐藏）:', e)
    ai.available = false
    aiVersions.value = []
  }
}

/** 读取授权状态（决定 AI Engine 是否锁定）。 */
async function loadLicenseStatus() {
  try {
    const status = await fetchLicenseStatus()
    if (status) {
      licenseStatus.bound = status.bound === true
      licenseStatus.valid = status.valid === true
      licenseStatus.tier = String(status.tier || '')
      licenseStatus.tierName = status.tierName || '社区版'
    }
  } catch (e) {
    console.warn('[DNS控制台] 授权状态加载失败，AI Engine 按社区版处理:', e)
  } finally {
    licenseStatus.loaded = true
    if (aiEngineLocked.value) {
      ai.engineEnabled = false
      ai.reportEnabled = false
    }
  }
}

/**
 * 开关回填唯一事实来源=落盘配置（filter.*）：先授权后配置顺序执行，
 * 避免开关回填绕过版本门槛（SettingsPanel 原 onMounted 时序红线照搬）。
 */
async function loadAll() {
  await loadLicenseStatus()
  try {
    const cfg = await fetchConfig()
    const filter = cfg.filter || {}
    ai.engineEnabled = filter.aiDgaEnabled === true && !aiEngineLocked.value
    ai.reportEnabled = filter.aiReportEnabled === true && !aiEngineLocked.value
    // 运行模式回显：非法/缺失一律回退观察模式（与后端净化同口径）
    ai.mode = String(filter.aiDgaMode || 'OBSERVE').toUpperCase() === 'BLOCK'
            && !aiEngineLocked.value ? 'BLOCK' : 'OBSERVE'
    if (aiEngineLocked.value) {
      ai.reportEnabled = false
    }
  } catch (e) {
    console.warn('[DNS控制台] 加载 AI 配置失败:', e)
  }
  // 运行态快照 + 云端版本列表 + 白名单条目数（AI 关闭也拉：条目数持续展示）
  await loadAiEngine()
}

async function resetAi() {
  await loadAll()
  ElMessage.info('已按后端落盘配置重置本页')
}

/**
 * 运行模式切换防呆红线：选择「拦截模式」必须弹高危二次确认；
 * 用户取消（或关闭弹窗）立即弹回「观察模式」，不落任何后端写请求。
 */
function onAiModeChange(value) {
  if (value !== 'BLOCK') return
  ElMessageBox.confirm(
    '⚠️ 拦截模式将直接阻断被 AI 判定为恶意的域名解析。'
      + '在开启前，请确保您已充分使用观察模式并对误报进行了白名单降噪。是否确认开启？',
    '高危操作确认',
    { type: 'warning', confirmButtonText: '确认开启拦截', cancelButtonText: '保持观察模式' }
  ).catch(() => {
    ai.mode = 'OBSERVE'
  })
}

/** 保存 AI Engine 开关（深合并写 filter.*，后端 applyAiDga 热更新立即生效）。 */
async function saveAiEngine() {
  if (aiEngineLocked.value) {
    ElMessage.warning('AI Engine 仅高级版可用，当前授权版本无法开启')
    return
  }
  savingAi.value = true
  try {
    await saveConfig({
      filter: {
        aiDgaEnabled: ai.engineEnabled,
        aiModelVersion: ai.pinnedVersion || 'auto',
        aiReportEnabled: ai.reportEnabled,
        aiDgaMode: ai.mode
      }
    })
    try {
      await triggerAiEngineCheck()
    } catch (ignore) {
      /* 对齐触发失败不阻断（24h 周期兜底） */
    }
    await loadAiEngine()
    ElMessage.success('AI Engine 配置已保存并立即生效')
  } catch (e) {
    console.error('[DNS控制台] AI Engine 保存失败:', e)
    ElMessage.error('保存失败：' + e.message)
  } finally {
    savingAi.value = false
  }
}

/**
 * 应用所选特征库版本：写配置 filter.aiModelVersion（持久化热更新）
 * → 触发立即检查 → 刷新快照。
 * @param {string} version 'auto' 或语义化版本号
 */
async function applyAiModelVersion(version) {
  if (aiVersionBusy.value) return
  aiVersionBusy.value = true
  try {
    await saveConfig({ filter: { aiModelVersion: version } })
    try {
      await triggerAiEngineCheck()
    } catch (ignore) {
      /* 对齐触发失败不阻断：24h 周期兜底 */
    }
    ElMessage.success(version === 'auto'
      ? '已恢复自动模式：跟随云端最新版本'
      : `已指定特征库版本 ${version}，正在热替换…`)
    await loadAiEngine()
  } catch (e) {
    console.error('[DNS控制台] 应用特征库版本失败:', e)
    ElMessage.error('应用失败：' + e.message)
    await loadAiEngine()
  } finally {
    aiVersionBusy.value = false
  }
}

// ---------------------------------------------------------------- 静默轮询

let pollTimer = null

function pollTick() {
  if (!props.active || typeof document !== 'undefined' && document.hidden) return
  loadAiEngine()
  loadLicenseStatus()
}

function startPolling() {
  if (pollTimer) return
  pollTimer = setInterval(pollTick, AI_POLL_INTERVAL)
}

watch(() => props.active, value => {
  // 复显立即对齐一次后端真实态（轮询间隙内可能已在别处改过）
  if (value) pollTick()
})

onMounted(() => {
  loadAll()
  startPolling()
})

onBeforeUnmount(() => {
  if (pollTimer) clearInterval(pollTimer)
  pollTimer = null
})
</script>

<style scoped>
.settings-section {
  /* AI Engine 页签内容：外层留白由 .page-wrapper 提供，内部分区保持透明 */
  background: transparent;
  border: none;
  border-radius: 0;
  box-shadow: none;
  padding: 0;
  margin-bottom: 26px;
}
.section-title {
  font-size: 15px;
  font-weight: 600;
  color: #1f2d3d;
  margin-bottom: 14px;
}
.time-hint {
  margin-left: 12px;
  color: #94a3b8;
  font-size: 12px;
}
.form-tip {
  color: #94a3b8;
  font-size: 12px;
  margin: 4px 0 12px;
}
.ai-lock-alert {
  margin-bottom: 14px;
}
.ai-version-desc {
  margin-bottom: 10px;
}
.latest-tag {
  margin-left: 6px;
}
</style>
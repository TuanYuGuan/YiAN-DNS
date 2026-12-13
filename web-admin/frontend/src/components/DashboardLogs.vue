<template>
  <div class="page-wrapper board-panel">
    <div class="board-head">
      <div class="section-title page-title">查询日志</div>
      <el-tag type="info" size="small" effect="plain">
        解析日志流（落盘 SQLite，攒批刷盘存在秒级延迟）
      </el-tag>
    </div>

    <!-- 顶部筛选栏：时间范围（默认最近 1h）→ 关键字（域名或客户端）→ 状态 → 原因 → 刷新 -->
    <div class="board-toolbar">
      <el-select v-model="rangeKey" class="range-select" @change="search">
        <el-option v-for="option in RANGE_OPTIONS" :key="option.value"
                   :label="option.label" :value="option.value" />
      </el-select>
      <el-input v-model="keyword" class="search-input" clearable
                placeholder="域名或客户端" @keyup.enter="search" />
      <el-select v-model="status" class="status-select" @change="search">
        <el-option label="全部状态" value="" />
        <el-option v-for="option in STATUS_OPTIONS" :key="option.value"
                   :label="option.label" :value="option.value" />
      </el-select>
      <el-select v-model="reason" class="reason-select" @change="search">
        <el-option label="全部原因" value="" />
        <el-option v-for="option in REASON_OPTIONS" :key="option.value"
                   :label="option.label" :value="option.value" />
      </el-select>
      <el-button type="primary" :loading="loading" @click="search">刷新</el-button>
      <span class="toolbar-hint">共 {{ total.toLocaleString() }} 条 · 后端物理分页</span>
    </div>

    <!-- 核心表格：时间 / 请求 / 状态 / 原因 / 请求 IP（status/reason 为后端推导列），
         点击任意行打开右侧详情抽屉 -->
    <el-table v-loading="loading" :data="rows" size="small" border stripe
              class="board-table" empty-text="该筛选条件下暂无解析日志"
              @row-click="openDrawer">
      <el-table-column label="时间" width="180">
          <template #default="{ row }">
            <span class="time-cell">{{ formatTime(row.timestamp) }}</span>
            <span v-if="row._repeat && row._repeat > 1" class="repeat-badge">×{{ row._repeat }}</span>
          </template>
        </el-table-column>
        <el-table-column prop="qname" label="请求" min-width="320" show-overflow-tooltip />
      <el-table-column label="状态" width="110">
        <template #default="{ row }">
          <el-tag :type="statusTagType(row.status)" size="small" effect="dark">
            {{ statusLabel(row.status) }}
          </el-tag>
        </template>
      </el-table-column>
        <el-table-column label="原因" min-width="220">
          <template #default="{ row }">
            <!-- 🟣 紫：AI 智能拦截（疑似 DGA） -->
            <el-tag v-if="causeTagType(row) === 'ai'" size="small" class="cause-ai-tag">
              {{ formatCause(row) }}
            </el-tag>
            <!-- 🔴 红：传统规则拦截（本地/API 黑名单） -->
            <el-tag v-else-if="causeTagType(row) === 'block'" type="danger" size="small">
              {{ formatCause(row) }}
            </el-tag>
            <!-- 🟡 黄：疑似威胁/未知域名/上游异常等风险 -->
            <el-tag v-else-if="causeTagType(row) === 'warn'" type="warning" size="small">
              {{ formatCause(row) }}
            </el-tag>
            <!-- 🟢 绿：正常解析（上游解析/缓存命中/本地应答） -->
            <el-tag v-else-if="causeTagType(row) === 'ok'" type="success" size="small">
              {{ formatCause(row) }}
            </el-tag>
            <!-- ⚪ 灰：无状态/其他兜底 -->
            <el-tag v-else type="info" size="small">
              {{ formatCause(row) || '-' }}
            </el-tag>
          </template>
        </el-table-column>
      <el-table-column prop="clientAddress" label="请求 IP / 客户端名称" width="170"
                       show-overflow-tooltip />
    </el-table>

    <!-- 传统翻页：30/50/100 每页规格 + 上一页/下一页/跳页（非无限滚动） -->
    <el-pagination class="board-pagination" background
                   v-model:current-page="page" v-model:page-size="pageSize"
                   :page-sizes="PAGE_SIZE_SIZES" :total="total"
                   layout="total, sizes, prev, pager, next, jumper"
                   :disabled="loading"
                   @size-change="onSizeChange" @current-change="onPageChange" />

    <!-- 查询详情抽屉：14 字段 descriptions + 底部快捷操作（白名单 / 拦截） -->
    <el-drawer v-model="drawerVisible" title="查询详情" size="45%" class="detail-drawer">
      <div class="drawer-body">
        <el-descriptions :column="1" border size="small">
          <el-descriptions-item label="请求时间">{{ formatClock(currentRow?.timestamp) }}</el-descriptions-item>
          <el-descriptions-item label="请求日期">{{ formatDate(currentRow?.timestamp) }}</el-descriptions-item>
          <el-descriptions-item label="请求域名">{{ currentRow?.qname || '-' }}</el-descriptions-item>
          <el-descriptions-item label="请求 IP / 客户端名称">{{ currentRow?.clientAddress || '-' }}</el-descriptions-item>
          <el-descriptions-item label="请求类型">{{ currentRow?.qtype || '-' }}</el-descriptions-item>
          <el-descriptions-item label="请求协议">{{ currentRow?.protocol || '-' }}</el-descriptions-item>
          <el-descriptions-item label="状态">
            <el-tag :type="statusTagType(currentRow?.status)" size="small" effect="dark">
              {{ statusLabel(currentRow?.status) }}
            </el-tag>
          </el-descriptions-item>
          <el-descriptions-item label="原因">{{ formatCause(currentRow) }}</el-descriptions-item>
          <el-descriptions-item label="AI 置信概率">
            <el-tag type="warning" size="small" effect="dark">{{ probabilityText(currentRow?.probability) }}</el-tag>
          </el-descriptions-item>
          <el-descriptions-item label="是否来自缓存">{{ currentRow?.fromCache ? '是' : '否' }}</el-descriptions-item>
          <el-descriptions-item label="上游服务器">{{ currentRow?.upstream || '-' }}</el-descriptions-item>
          <el-descriptions-item label="耗时">{{ formatElapsed(currentRow?.elapsedMs) }}</el-descriptions-item>
          <el-descriptions-item label="响应码">{{ currentRow?.rcode || '-' }}</el-descriptions-item>
          <el-descriptions-item label="响应内容">
            <span class="answers-cell">{{ currentRow?.answers || '-' }}</span>
          </el-descriptions-item>
          <el-descriptions-item label="命中规则">{{ currentRow?.matchedRule || '未命中' }}</el-descriptions-item>
        </el-descriptions>
      </div>
      <template #footer>
        <div class="drawer-footer">
          <el-button type="success" :loading="actionLoading === 'whitelist'"
                     :disabled="Boolean(actionLoading)" @click="applyWhitelist">
            添加到白名单
          </el-button>
          <el-button type="danger" :loading="actionLoading === 'blocklist'"
                     :disabled="Boolean(actionLoading)" @click="applyBlocklist">
            拦截
          </el-button>
        </div>
      </template>
    </el-drawer>
  </div>
</template>

<script setup>
/**
 * 查询日志（原「日志看板」）：解析日志审计流 + 传统物理分页 + 详情抽屉快捷操作。
 *
 * - 数据源：GET /api/v1/logs?type=query（query_logs 表，SQL 层 LIMIT/OFFSET，
 *   服务端强制 limit≤100、from 缺省 1h 窗口，绝不全量返回）；
 * - 筛选：关键字（域名/客户端）+ status/reason 推导列过滤键
 *   （BLOCKED/PROCESSED/ERROR 与 UPSTREAM/CACHE/FILTER 等，与后端枚举严格一致）；
 * - 表格：时间 / 请求 / 状态 / 原因 / 请求 IP 五列，状态用 el-tag 中文标签配色，
 *   原因列五色标签（🟣 AI 拦截 / 🔴 规则拦截 / 🟡 疑似与异常风险 / 🟢 正常解析 / ⚪ 兜底，
 *   causeTagType 结构化字段优先 + 文案关键词兜底），
 *   点击任意行（@row-click）打开「查询详情」抽屉（14 字段 el-descriptions）；
 * - 快捷操作：抽屉底部「添加到白名单」/「拦截」二次确认后调用
 *   POST /api/v1/rules/whitelist、/api/v1/rules/blocklist（后端 RuleService
 *   热重载立即生效），成功后刷新当前列表；
 * - 加载：切页/切规格/查询期间 loading 守卫，请求序号防过期响应覆盖。
 */
import { computed, onMounted, ref } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { addToBlocklist, addToWhitelist, fetchLogPage } from '../api/logs.js'

/** 每页规格：与需求一致仅 30/50/100 三档，默认 50。 */
const PAGE_SIZE_SIZES = [30, 50, 100]
const DEFAULT_PAGE_SIZE = 50

/** 时间范围预设：value 全局唯一，ms 用于计算 from/to。 */
const RANGE_OPTIONS = [
  { label: '最近 1 小时', value: '1h', ms: 60 * 60 * 1000 },
  { label: '最近 6 小时', value: '6h', ms: 6 * 60 * 60 * 1000 },
  { label: '最近 12 小时', value: '12h', ms: 12 * 60 * 60 * 1000 },
  { label: '最近 1 天', value: '1d', ms: 24 * 60 * 60 * 1000 },
  { label: '最近 7 天', value: '7d', ms: 7 * 24 * 60 * 60 * 1000 },
  { label: '最近 30 天', value: '30d', ms: 30 * 24 * 60 * 60 * 1000 }
]

/** 状态过滤选项：value 与后端 QUERY_STATUSES 严格一致（大写枚举键）。 */
const STATUS_OPTIONS = [
  { label: '已处理', value: 'PROCESSED' },
  { label: '已拦截', value: 'BLOCKED' },
  { label: '错误', value: 'ERROR' }
]

/** 原因过滤选项：value 与后端 QueryLogReason 枚举键严格一致，label 与推导文案对应。 */
const REASON_OPTIONS = [
  { label: '上游解析', value: 'UPSTREAM' },
  { label: '缓存命中', value: 'CACHE' },
  { label: '命中黑名单', value: 'FILTER' },
  { label: '域名不存在', value: 'NXDOMAIN' },
  { label: '上游异常', value: 'UPSTREAM_ERROR' },
  { label: '上游拒绝', value: 'REFUSED' },
  { label: '解析异常', value: 'PARSE_ERROR' },
  { label: '本地应答', value: 'LOCAL' }
]

/** 状态枚举键 → 中文标签（未知键回退原文）。 */
const STATUS_LABELS = {
  PROCESSED: '已处理',
  BLOCKED: '已拦截',
  ERROR: '错误'
}

/** 状态枚举键 → el-tag 配色：已拦截红 / 已处理绿 / 错误黄。 */
const STATUS_TAG_TYPES = {
  PROCESSED: 'success',
  BLOCKED: 'danger',
  ERROR: 'warning'
}

const rangeKey = ref('1h')
const keyword = ref('')
const status = ref('')
const reason = ref('')
const page = ref(1)
const pageSize = ref(DEFAULT_PAGE_SIZE)
const rows = ref([])
const total = ref(0)
const loading = ref(false)
const drawerVisible = ref(false)
const drawerRow = ref(null)
/** 正在执行的快捷操作（'whitelist'/'blocklist'），空串表示空闲。 */
const actionLoading = ref('')

/** 请求序号：并发响应（如切页竞态）仅接受最新一次结果。 */
let requestSeq = 0

const rangeMs = computed(() => {
  const option = RANGE_OPTIONS.find(item => item.value === rangeKey.value)
  return option ? option.ms : RANGE_OPTIONS[0].ms
})

/** 当前抽屉展示的行对象（模板内简写引用）。 */
const currentRow = computed(() => drawerRow.value)

/**
 * 按当前筛选条件加载一页解析日志（LIMIT/OFFSET 物理分页）。
 * loading 期间直接返回，防止翻页/查询重复点击。
 */
async function load() {
  if (loading.value) return
  loading.value = true
  const seq = ++requestSeq
  try {
    const now = Date.now()
    const data = await fetchLogPage({
      type: 'query',
      from: now - rangeMs.value,
      to: now,
      keyword: keyword.value.trim(),
      status: status.value,
      reason: reason.value,
      limit: pageSize.value,
      offset: (page.value - 1) * pageSize.value
    })
    if (seq !== requestSeq) return
    rows.value = dedupAdjacent(Array.isArray(data?.rows) ? data.rows : [])
    total.value = Number(data?.total) || 0
  } catch (e) {
    if (seq !== requestSeq) return
    console.error('[DNS控制台] 查询日志加载失败:', e)
    ElMessage.error('查询日志加载失败')
  } finally {
    if (seq === requestSeq) loading.value = false
  }
}

/** 刷新/筛选变化：回到第一页再加载（需求：刷新按钮重拉第一页）。 */
function search() {
  page.value = 1
  load()
}

/** 切换每页规格：回到第一页保持语义直观。 */
function onSizeChange() {
  page.value = 1
  load()
}

/** 上一页/下一页/跳页。 */
function onPageChange() {
  load()
}

/** 点击表格行：打开「查询详情」抽屉。 */
function openDrawer(row) {
  drawerRow.value = row
  drawerVisible.value = true
}

/** 快捷放行：二次确认 → POST /api/v1/rules/whitelist → 刷新当前列表。 */
async function applyWhitelist() {
  await quickRuleAction('whitelist')
}

/** 快捷拦截：二次确认 → POST /api/v1/rules/blocklist → 刷新当前列表。 */
async function applyBlocklist() {
  await quickRuleAction('blocklist')
}

/**
 * 快捷规则操作共用实现。
 *
 * @param {'whitelist'|'blocklist'} action 操作类型
 */
async function quickRuleAction(action) {
  const domain = displayDomain(drawerRow.value)
  if (!domain || actionLoading.value) return
  const isWhitelist = action === 'whitelist'
  const actionLabel = isWhitelist ? '加入白名单放行' : '加入拦截黑名单'
  let confirmed = true
  try {
    await ElMessageBox.confirm(
      `确认将 ${domain} ${actionLabel}？规则写入后将立即热重载生效。`,
      isWhitelist ? '添加到白名单' : '拦截确认',
      { confirmButtonText: '确认', cancelButtonText: '取消', type: 'warning' }
    )
  } catch (e) {
    confirmed = false
  }
  if (!confirmed) return
  actionLoading.value = action
  try {
    const response = isWhitelist ? await addToWhitelist(domain) : await addToBlocklist(domain)
    ElMessage.success(response?.message || (isWhitelist ? '已加入白名单' : '已加入拦截黑名单'))
    drawerVisible.value = false
    load()
  } catch (e) {
    console.error('[DNS控制台] 快捷规则操作失败:', e)
    ElMessage.error(e?.message || '快捷规则操作失败')
  } finally {
    actionLoading.value = ''
  }
}

/**
 * 从抽屉当前行提取用于加规则的域名：去尾点（DNS FQDN 表示）。
 *
 * @param {object|null} row 当前行
 * @returns {string} 可提交给规则接口的域名；无行数据返回空串
 */
function displayDomain(row) {
  if (!row?.qname) return ''
  return String(row.qname).trim().replace(/\.$/, '')
}

/** 时间格式化（本地时区，24 小时制，如 2026/11/25 12:26:50）。 */
function formatTime(timestamp) {
  const date = toDate(timestamp)
  if (!date) return '-'
  return date.toLocaleString('zh-CN', { hour12: false })
}

/** 请求日期（如 2026/11/25）。 */
function formatDate(timestamp) {
  const date = toDate(timestamp)
  return date ? date.toLocaleDateString('zh-CN') : '-'
}

/** 请求时间（只展示时分秒，如 12:26:49）。 */
function formatClock(timestamp) {
  const date = toDate(timestamp)
  return date ? date.toLocaleTimeString('zh-CN', { hour12: false }) : '-'
}

/** 耗时展示（如 49 ms）。 */
function formatElapsed(elapsedMs) {
  const value = Number(elapsedMs)
  return Number.isFinite(value) ? `${value} ms` : '-'
}

/** epoch 毫秒 → Date；非法值返回 null。 */
function toDate(timestamp) {
  const value = Number(timestamp)
  if (!value) return null
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? null : date
}

/** 状态标签中文文案。 */
function statusLabel(status) {
  return STATUS_LABELS[status] || status || '-'
}

  /** 状态标签配色：BLOCKED 红 / PROCESSED 绿 / ERROR 黄。 */
  function statusTagType(status) {
    return STATUS_TAG_TYPES[status] || 'info'
  }

  /**
   * 原因列格式化映射（cause 字段）：去掉「命中拦截规则」通用前缀，按 causeType 推导。
   * - BLOCKED + AI_DGA_BLOCK        → "AI 拦截（疑似 DGA）"

   * - BLOCKED + LOCAL_BLACKLIST     → "本地黑名单：<规则名>"
   * - BLOCKED + API_BLACKLIST       → "API黑名单：<规则名>"
   * - 其余（PROCESSED 放行 / ERROR） → 后端放行/错误原因，空则 "-"
   */
  function formatCause(row) {
    if (!row) return '-'
    if (row.status === 'BLOCKED') {
      const type = row.causeType || ''
      if (type === 'AI_DGA_BLOCK') return 'AI 拦截（疑似 DGA）'

      if (type === 'LOCAL_BLACKLIST') return `本地黑名单：${row.matchedRule || ''}`
      if (type === 'API_BLACKLIST') return `API黑名单：${row.matchedRule || ''}`
      // 兼容旧数据：后端未下发 causeType 时，AI DGA 的 matchedRule 即展示文案
      if (row.matchedRule === 'AI 拦截（疑似 DGA）') return 'AI 拦截（疑似 DGA）'
      return row.reason || `命中拦截规则 ${row.matchedRule || ''}`.trim() || '-'
    }
    return row.reason || '-'
  }

  /**
   * 是否 AI 拦截行（紫标签口径）：仅 AI_DGA_BLOCK（1D-CNN 概率拦截）渲染紫色
   * 「AI 拦截」标签；causeType 优先，matchedRule 中文文案兜底旧数据。
   */
  function isAiDgaBlock(row) {
    if (!row) return false
    if (row.causeType === 'AI_DGA_BLOCK') return true
    return row.matchedRule === 'AI 拦截（疑似 DGA）'
  }

  /**
   * 原因列五色标签类型推导：结构化字段优先（causeType/blocked），文案关键词兜底
   * （兼容未下发 causeType 的旧数据）。返回值与模板 v-if 链一一对应：
   * - 'ai'    🟣 AI 拦截（疑似 DGA）；
   * - 'block' 🔴 传统规则拦截（本地/API 黑名单与通用命中拦截规则）；
   * - 'warn'  🟡 疑似威胁/未知域名/上游异常等风险（含「疑似」「未知」「异常」「拒绝」「不存在」）；
   * - 'ok'    🟢 正常解析（上游解析/缓存命中/本地应答）；
   * - 'info'  ⚪ 无状态/其他兜底（'-'/放行/未匹配/空）。
   */
  function causeTagType(row) {
    const text = formatCause(row)
    if (!text || text === '-') return 'info'
    if (isAiDgaBlock(row) || text.includes('AI 拦截')) return 'ai'
    // 「疑似/未知」先于「拦截」判定：规范词「疑似威胁（未拦截）」含「拦截」子串，顺序颠倒会被误标红
    if (text.includes('疑似') || text.includes('未知')) return 'warn'
    if ((!!row && row.blocked === true) || text.includes('黑名单') || text.includes('拦截')) return 'block'
    if (text.includes('异常') || text.includes('拒绝') || text.includes('不存在')) return 'warn'
    if (text === '上游解析' || text === '缓存命中' || text === '本地应答') return 'ok'
    return 'info'
  }

  /** AI 概率 → 文案（保留 1 位小数百分比，如 99.2%）；非数值返回 "-"。
   *  注意 Number(null)===0 的 JS 语义坑：后端回查未命中显式下发 null，必须先拦再转数值。 */
  function probabilityText(probability) {
    if (probability === null || probability === undefined || probability === '') return '-'
    const value = Number(probability)
    if (!Number.isFinite(value)) return '-'
    return `${(value * 100).toFixed(1)}%`
  }

  /** 相邻项折叠去重键：域名 + 状态 + 原因 + 客户端一致视为同一事件。 */
  function dedupKey(row) {
    return `${row?.qname || ''}\u0001${row?.status || ''}\u0001${formatCause(row)}\u0001${row?.clientAddress || ''}`
  }

  /**
   * 列表渲染前相邻项折叠：连续相同事件合并为一行并标注重复次数（抑制刷屏）。
   * 仅折叠相邻项（保留时间序），不跨非重复行合并；total 仍为后端真实总数。
   */
  function dedupAdjacent(list) {
    const out = []
    for (const row of list) {
      const prev = out[out.length - 1]
      if (prev && dedupKey(prev) === dedupKey(row)) {
        prev._repeat = (prev._repeat || 1) + 1
      } else {
        out.push({ ...row, _repeat: 1 })
      }
    }
    return out
  }

  onMounted(load)
</script>

<style scoped>
.board-panel {
  display: flex;
  flex-direction: column;
  gap: 16px;
}
.board-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}
.section-title {
  /* 页级标题对齐全局 .page-title 规范（见综合日志同款注释） */
  font-size: 20px;
  font-weight: 600;
  color: var(--yd-title-color, #333);
}
.board-toolbar {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
  padding: 14px 18px;
  /* 无界极简：外层 .page-wrapper 提供留白，筛选栏为浅底工具区（无边框无阴影） */
  background: #f8fafc;
  border: none;
  border-radius: 8px;
  box-shadow: none;
}
.range-select {
  width: 140px;
}
.search-input {
  flex: 1;
  min-width: 200px;
  max-width: 320px;
}
.status-select,
.reason-select {
  width: 140px;
}
.toolbar-hint {
  color: #94a3b8;
  font-size: 12px;
}
.board-table {
  width: 100%;
}
/* 整行可点击：与「点击行打开详情抽屉」交互一致 */
.board-table :deep(.el-table__row) {
  cursor: pointer;
}
.time-cell {
  color: #64748b;
  font-variant-numeric: tabular-nums;
}
.board-pagination {
  margin-top: 14px;
  justify-content: flex-end;
}
.drawer-body {
  padding-bottom: 12px;
}
.drawer-footer {
  display: flex;
  justify-content: flex-end;
  gap: 10px;
}
.answers-cell {
  word-break: break-all;
  white-space: pre-wrap;
  font-family: 'JetBrains Mono', Consolas, monospace;
  font-size: 12px;
}
/* 原因列 AI 拦截紫色标签（视觉规范：#f3e8ff 底 + #a855f7 边/字，与 AI 疑似威胁 Tab 紫色系一致） */
.cause-ai-tag {
  color: #a855f7;
  border-color: #a855f7;
  background: #f3e8ff;
  font-weight: 600;
}
/* 相邻折叠重复次数徽标 */
.repeat-badge {
  margin-left: 6px;
  color: #94a3b8;
  font-size: 11px;
  font-variant-numeric: tabular-nums;
}
</style>
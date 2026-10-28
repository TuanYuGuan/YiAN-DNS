<template>
  <div class="query-settings">
    <div class="toolbar">
      <el-input
        v-model="keyword"
        placeholder="域名或客户端"
        clearable
        class="search-input"
      />
      <el-select v-model="statusFilter" class="filter-select">
        <el-option label="全部状态" value="all" />
        <el-option label="已处理" value="PROCESSED" />
        <el-option label="已拦截" value="BLOCKED" />
        <el-option label="异常" value="ERROR" />
      </el-select>
      <el-select v-model="reasonFilter" class="filter-select">
        <el-option label="全部原因" value="all" />
        <el-option label="命中拦截规则" value="拦截" />
        <el-option label="缓存命中" value="缓存" />
        <el-option label="上游解析" value="上游" />
        <el-option label="解析异常" value="异常" />
        <el-option label="域名不存在" value="域名不存在" />
        <el-option label="本地应答" value="本地" />
      </el-select>
      <el-button type="primary" :loading="loading" @click="load">刷新</el-button>
    </div>

    <div class="table-panel">
      <el-table
        v-loading="loading"
        :data="rows"
        stripe
        empty-text="暂无查询记录"
        class="query-table"
        @row-click="openDetail"
      >
        <el-table-column label="时间" width="180">
          <template #default="{ row }">{{ formatTime(row.timestampEpochMs) }}</template>
        </el-table-column>
        <el-table-column prop="qname" label="请求" min-width="220" show-overflow-tooltip />
        <el-table-column label="状态" width="110">
          <template #default="{ row }">
            <el-tag :type="statusType(row.status)" effect="dark" size="small">
              {{ statusLabel(row.status) }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="reason" label="原因" min-width="200" show-overflow-tooltip />
        <el-table-column prop="clientName" label="客户端" width="170" show-overflow-tooltip />
      </el-table>
    </div>

    <QuerySettingsModal
      v-model="detailVisible"
      :item="selected"
      @action-done="load"
    />
  </div>
</template>

<script setup>
import { onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { ElMessage } from 'element-plus'
import QuerySettingsModal from './QuerySettingsModal.vue'
import { fetchQueries, fetchQueryDetail } from '../api/queries.js'

const STATUS_MAP = {
  PROCESSED: { label: '已处理', type: 'success' },
  BLOCKED: { label: '已拦截', type: 'danger' },
  ERROR: { label: '异常', type: 'info' }
}

const keyword = ref('')
const statusFilter = ref('all')
const reasonFilter = ref('all')
const rows = ref([])
const loading = ref(false)
const detailVisible = ref(false)
const selected = ref(null)

let debounceTimer = null

function statusLabel(status) {
  return STATUS_MAP[status]?.label || status || '-'
}

function statusType(status) {
  return STATUS_MAP[status]?.type || 'info'
}

function formatTime(ts) {
  const value = Number(ts)
  if (!value) return '-'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return '-'
  return date.toLocaleString('zh-CN', { hour12: false })
}

async function load() {
  loading.value = true
  try {
    const data = await fetchQueries({
      q: keyword.value.trim(),
      status: statusFilter.value,
      reason: reasonFilter.value,
      limit: 200
    })
    rows.value = Array.isArray(data?.items) ? data.items : []
  } catch (e) {
    console.error('[DNS控制台] 查询列表加载失败:', e)
    ElMessage.error('查询列表加载失败')
  } finally {
    loading.value = false
  }
}

async function openDetail(row) {
  selected.value = row
  detailVisible.value = true
  try {
    const detail = await fetchQueryDetail(row.id)
    if (detail) selected.value = detail
  } catch (e) {
    console.warn('[DNS控制台] 详情接口失败，使用列表数据:', e)
  }
}

function scheduleLoad() {
  if (debounceTimer) clearTimeout(debounceTimer)
  debounceTimer = setTimeout(load, 300)
}

watch([keyword, statusFilter, reasonFilter], scheduleLoad)

onMounted(load)

onBeforeUnmount(() => {
  if (debounceTimer) clearTimeout(debounceTimer)
})
</script>

<style scoped>
.query-settings {
  display: flex;
  flex-direction: column;
  gap: 16px;
}
.toolbar {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 14px 16px;
  background: #fff;
  border: 1px solid #eef2f7;
  border-radius: 12px;
  box-shadow: 0 1px 3px rgba(15, 23, 42, 0.06);
}
.search-input {
  flex: 1;
  max-width: 360px;
}
.filter-select {
  width: 160px;
}
.table-panel {
  background: #fff;
  border: 1px solid #eef2f7;
  border-radius: 12px;
  padding: 12px 16px 16px;
  box-shadow: 0 1px 3px rgba(15, 23, 42, 0.06);
}
.query-table :deep(.el-table__row) {
  cursor: pointer;
}
.query-table :deep(.el-table__row:hover > td) {
  background: #f1f5ff !important;
}
</style>
<template>
  <el-drawer
    :model-value="modelValue"
    title="查询详情"
    size="480px"
    @update:model-value="(v) => emit('update:modelValue', v)"
  >
    <el-descriptions v-if="item" :column="1" border size="small" class="query-detail">
      <el-descriptions-item label="请求时间">{{ timeText }}</el-descriptions-item>
      <el-descriptions-item label="请求日期">{{ dateText }}</el-descriptions-item>
      <el-descriptions-item label="请求域名">{{ item.qname || '-' }}</el-descriptions-item>
      <el-descriptions-item label="请求IP">{{ item.clientAddress || '-' }}</el-descriptions-item>
      <el-descriptions-item label="客户端名称">{{ item.clientName || item.clientAddress || '-' }}</el-descriptions-item>
      <el-descriptions-item label="请求类型">{{ item.qtype || '-' }}</el-descriptions-item>
      <el-descriptions-item label="请求协议">{{ item.protocol || '-' }}</el-descriptions-item>
      <el-descriptions-item label="是否来自缓存">{{ item.fromCache ? '是' : '否' }}</el-descriptions-item>
      <el-descriptions-item label="上游服务器">{{ item.upstream || '-' }}</el-descriptions-item>
      <el-descriptions-item label="耗时">{{ item.elapsedMs ?? 0 }} ms</el-descriptions-item>
      <el-descriptions-item label="响应码">{{ item.rcode || '-' }}</el-descriptions-item>
      <el-descriptions-item label="响应内容">{{ item.answers || '-' }}</el-descriptions-item>
      <el-descriptions-item label="命中规则">{{ matchedRuleText }}</el-descriptions-item>
    </el-descriptions>
    <el-empty v-else description="未选择查询记录" />

    <template #footer>
      <div class="drawer-footer">
        <el-button type="success" :loading="acting === 'allow'" @click="act('allow')">
          添加到白名单
        </el-button>
        <el-button type="danger" plain :loading="acting === 'block'" @click="act('block')">
          拦截
        </el-button>
      </div>
    </template>
  </el-drawer>
</template>

<script setup>
import { computed, ref } from 'vue'
import { ElMessage } from 'element-plus'
import { addAllowRule, addBlockRule } from '../api/queries.js'

const props = defineProps({
  modelValue: { type: Boolean, default: false },
  item: { type: Object, default: null }
})

const emit = defineEmits(['update:modelValue', 'action-done'])

const acting = ref('')

const timeText = computed(() => formatDate(props.item?.timestampEpochMs, 'time'))
const dateText = computed(() => formatDate(props.item?.timestampEpochMs, 'date'))

// 命中规则展示：有规则原文显示原文；被拦截但无规则则标注未知；未拦截显示未命中
const matchedRuleText = computed(() => {
  const rule = String(props.item?.matchedRule || '').trim()
  if (rule) return rule
  return props.item?.blocked ? '未知规则（已拦截）' : '未命中'
})

function formatDate(ts, part) {
  const value = Number(ts)
  if (!value) return '-'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return '-'
  return part === 'date'
    ? date.toLocaleDateString('zh-CN')
    : date.toLocaleTimeString('zh-CN', { hour12: false })
}

async function act(kind) {
  const domain = (props.item?.qname || '').replace(/\.$/, '')
  if (!domain) {
    ElMessage.warning('缺少域名，无法执行操作')
    return
  }
  acting.value = kind
  try {
    if (kind === 'allow') {
      await addAllowRule(domain)
      ElMessage.success(`已添加到白名单：${domain}`)
    } else {
      await addBlockRule(domain)
      ElMessage.success(`已拦截：${domain}`)
    }
    emit('action-done')
    emit('update:modelValue', false)
  } catch (e) {
    console.error('[DNS控制台] 规则操作失败:', e)
    ElMessage.error(`操作失败：${e.message}`)
  } finally {
    acting.value = ''
  }
}
</script>

<style scoped>
.query-detail :deep(.el-descriptions__label) {
  width: 120px;
  color: #64748b;
  font-weight: 500;
}
.drawer-footer {
  display: flex;
  justify-content: space-between;
  gap: 12px;
}
.drawer-footer .el-button {
  flex: 1;
}
</style>
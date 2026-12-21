<template>
  <el-form label-width="150px" class="tab-form" @submit.prevent>
    <el-form-item label="上游 DNS 服务器">
      <div class="upstream-block">
        <div class="upstream-toolbar">
          <span class="form-tip">支持 UDP / TCP / DOT / DOH / YIANLINK；保存后立即生效，无需重启</span>
          <div class="upstream-actions">
            <el-button size="small" :loading="resetting" @click="emit('reset-upstreams')">
              重置上游状态
            </el-button>
            <el-button type="primary" plain size="small" @click="emit('add')">+ 添加</el-button>
          </div>
        </div>
        <el-table :data="service.upstreams" size="small" border class="upstream-edit-table">
          <el-table-column label="地址" min-width="200">
            <template #default="{ row }">
              <el-input v-model="row.address"
                        placeholder="223.5.5.5 / https://doh.pub/dns-query / tls://dot.pub / yianlink://192.0.2.5:6833" />
            </template>
          </el-table-column>
          <el-table-column label="协议" width="130">
            <template #default="{ row }">
              <el-select v-model="row.protocol">
                <el-option v-for="p in protocols" :key="p" :label="p" :value="p" />
              </el-select>
            </template>
          </el-table-column>
          <el-table-column label="YiANLink 密钥" width="280">
            <template #default="{ row }">
              <div v-if="row.protocol === 'YIANLINK'" class="upstream-psk-cell">
                <el-input :model-value="upstreamPskPreview(row)" readonly
                          placeholder="未设置" class="upstream-psk-preview" />
                <el-button link size="small" @click="openUpstreamPskDialog(row)">重置</el-button>
              </div>
              <span v-else class="form-tip">—</span>
            </template>
          </el-table-column>
          <el-table-column label="操作" width="80" align="center">
            <template #default="{ $index }">
              <el-button link type="danger" @click="emit('remove', $index)">删除</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>
    </el-form-item>

    <el-form-item label="上游查询方式">
      <el-select v-model="service.strategy" class="time-select">
        <el-option label="负载均衡" value="ROUND_ROBIN" />
        <el-option label="趋势预测" value="TREND_PREDICTION" />
        <el-option label="并行请求" value="PARALLEL" />
      </el-select>
    </el-form-item>

    <el-form-item label="保存时重置状态">
      <el-switch v-model="service.resetStateOnUpdate" />
      <span class="form-tip">开启后每次保存都会清空熔断计数与 RTT 积分；关闭则尽量复用（上游节点增删会自动重置）</span>
    </el-form-item>

    <el-form-item>
      <el-button type="primary" :loading="saving" @click="emit('save')">保存配置</el-button>
      <el-button @click="emit('reset')">重置</el-button>
    </el-form-item>

    <el-dialog v-model="pskDialogVisible" title="重置上游 YiANLink 预共享密钥"
               width="560px" :close-on-click-modal="false" :close-on-press-escape="!pskConfirmed">
      <el-alert type="warning" :closable="false" show-icon class="psk-dialog-alert">
        明文 PSK 仅展示此次，关闭后不再显示；保存后该上游需使用新 PSK 才能建立 YiANLink 连接。
      </el-alert>
      <el-input :model-value="generatedPsk" readonly class="psk-plaintext-input">
        <template #append>
          <el-button @click="copyPsk">复制</el-button>
        </template>
      </el-input>
      <el-checkbox v-model="pskConfirmed" class="psk-confirm-check">
        我已保存明文 PSK，确认写入配置
      </el-checkbox>
      <template #footer>
        <el-button @click="pskDialogVisible = false">取消</el-button>
        <el-button type="primary" :disabled="!pskConfirmed" @click="confirmUpstreamResetPsk">确认写入</el-button>
      </template>
    </el-dialog>
  </el-form>
</template>

<script setup>
import { ref } from 'vue'
import { ElMessage } from 'element-plus'

const props = defineProps({
  service: { type: Object, required: true },
  protocols: { type: Array, required: true },
  saving: { type: Boolean, default: false },
  resetting: { type: Boolean, default: false }
})
const emit = defineEmits(['add', 'remove', 'reset-upstreams', 'save', 'reset'])

function maskPsk(psk) {
  if (!psk) return ''
  if (psk.length < 10) return '****'
  return psk.slice(0, 4) + '****' + psk.slice(-6)
}

function upstreamPskPreview(row) {
  if (row.pskNew) return maskPsk(row.pskNew) + '（待保存）'
  return row.psk || '未设置'
}

const pskDialogVisible = ref(false)
const generatedPsk = ref('')
const pskConfirmed = ref(false)
const targetRow = ref(null)

function randomPsk() {
  const bytes = new Uint8Array(32)
  crypto.getRandomValues(bytes)
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary)
}

function openUpstreamPskDialog(row) {
  targetRow.value = row
  generatedPsk.value = randomPsk()
  pskConfirmed.value = false
  pskDialogVisible.value = true
}

function confirmUpstreamResetPsk() {
  if (!pskConfirmed.value || !targetRow.value) return
  targetRow.value.pskNew = generatedPsk.value
  pskDialogVisible.value = false
  ElMessage.warning('新 PSK 将在保存配置后生效；该上游需使用新 PSK')
}

function copyPsk() {
  if (!generatedPsk.value) return
  navigator.clipboard.writeText(generatedPsk.value)
    .then(() => ElMessage.success('已复制到剪贴板，请妥善保管，剪贴板不会自动清除'))
    .catch(() => ElMessage.error('复制失败，请手动选择明文复制'))
}
</script>

<style scoped>
.tab-form {
  width: 100%;
  max-width: none;
}
.upstream-block {
  width: 100%;
}
.upstream-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 8px;
}
.upstream-actions {
  display: flex;
  align-items: center;
  gap: 8px;
}
.upstream-edit-table {
  width: 100%;
  min-width: 680px;
}
.upstream-psk-cell {
  display: flex;
  align-items: center;
  gap: 6px;
}
.upstream-psk-preview {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}
.time-select {
  width: 180px;
}
.form-tip {
  color: #94a3b8;
  font-size: 12px;
  line-height: 1.7;
}
.psk-dialog-alert {
  margin-bottom: 12px;
}
.psk-plaintext-input {
  margin-bottom: 12px;
}
.psk-confirm-check {
  display: block;
}
@media (max-width: 900px) {
  .upstream-toolbar {
    flex-direction: column;
    align-items: flex-start;
  }
}
</style>
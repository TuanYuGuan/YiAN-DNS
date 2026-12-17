<template>
  <div class="page-wrapper zone-panel">
    <div class="zone-head">
      <div class="section-title page-title">Zone 区</div>
      <div class="zone-head-actions">
        <el-tag :type="status.watcherActive ? 'success' : 'info'" size="small">
          {{ status.watcherActive ? '热更新已启用' : '热更新未启用' }}
        </el-tag>
        <el-button size="small" :loading="exporting" :disabled="!canRead('zone')"
                   @click="doExportAll">
          <el-icon><Download /></el-icon>
          导出全部
        </el-button>
        <el-button size="small" :loading="loading" @click="load">
          <el-icon><Refresh /></el-icon>
          刷新
        </el-button>
      </div>
    </div>

    <el-tabs v-model="activeTab" class="zone-tabs" @tab-change="onTabChange">
      <el-tab-pane label="正向解析" name="forward">
        <div class="zone-toolbar">
          <el-select v-model="selectedKey" class="zone-select" placeholder="选择 Zone"
                     @change="loadRecords">
            <el-option v-for="zone in currentZones" :key="zoneKey(zone)"
                       :label="zoneLabel(zone)" :value="zoneKey(zone)" />
          </el-select>
          <el-button type="primary" plain @click="openCreateZone('FORWARD')">+ 新建 Zone</el-button>
          <el-button type="primary" plain :disabled="!selectedZone" @click="openAddRecord">
            + 添加解析记录
          </el-button>
          <el-button type="warning" plain :disabled="!selectedZone" @click="openMoveZone">
            移动 Zone
          </el-button>
          <el-button type="danger" plain :disabled="!selectedZone" @click="removeSelectedZone">
            删除当前 Zone
          </el-button>
          <el-button type="success" plain :loading="exporting"
                     :disabled="!selectedZone || exporting || !canRead('zone')"
                     @click="doExportCurrentZone">
            导出当前 Zone
          </el-button>
        </div>
        <div class="zone-summary">所有视图中的正向权威区：{{ forwardZones.length }} 个</div>
        <el-table :data="recordRows" v-loading="recordsLoading" size="small" border
                  class="zone-table" :empty-text="recordsEmptyText">
          <el-table-column label="#" width="72" align="center">
            <template #default="{ row }">
              <span v-if="row.total > 1">{{ row.index }}/{{ row.total }}</span>
              <span v-else class="zone-row-index-single">—</span>
            </template>
          </el-table-column>
          <el-table-column prop="name" label="主机名" min-width="180" />
          <el-table-column prop="type" label="类型" width="100" />
          <el-table-column prop="ttl" label="TTL" width="110" />
          <el-table-column prop="value" label="记录值" min-width="280" show-overflow-tooltip />
          <el-table-column label="操作" width="150" align="center">
            <template #default="{ row }">
              <el-button link type="primary" :disabled="isProtectedRecord(row)"
                         :title="isProtectedRecord(row) ? 'SOA/NS 为区骨架记录，不允许修改' : ''"
                         @click="openEditRecord(row)">编辑</el-button>
              <el-button link type="danger" :disabled="isProtectedRecord(row)"
                         :title="isProtectedRecord(row) ? 'SOA/NS 为区骨架记录，不允许删除' : ''"
                         @click="removeRecord(row)">删除</el-button>
            </template>
          </el-table-column>
        </el-table>
      </el-tab-pane>

      <el-tab-pane label="反向解析" name="reverse">
        <div class="zone-toolbar">
          <el-select v-model="selectedKey" class="zone-select" placeholder="选择反向 Zone"
                     @change="loadRecords">
            <el-option v-for="zone in currentZones" :key="zoneKey(zone)"
                       :label="zoneLabel(zone)" :value="zoneKey(zone)" />
          </el-select>
          <el-button type="primary" plain @click="openCreateZone('REVERSE')">+ 新建 Zone</el-button>
          <el-button type="primary" plain :disabled="!selectedZone" @click="openAddRecord">
            + 添加解析记录
          </el-button>
          <el-button type="warning" plain :disabled="!selectedZone" @click="openMoveZone">
            移动 Zone
          </el-button>
          <el-button type="danger" plain :disabled="!selectedZone" @click="removeSelectedZone">
            删除当前 Zone
          </el-button>
          <el-button type="success" plain :loading="exporting"
                     :disabled="!selectedZone || exporting || !canRead('zone')"
                     @click="doExportCurrentZone">
            导出当前 Zone
          </el-button>
        </div>
        <div class="zone-summary">in-addr.arpa / ip6.arpa 反向权威区：{{ reverseZones.length }} 个</div>
        <el-table :data="recordRows" v-loading="recordsLoading" size="small" border
                  class="zone-table" :empty-text="recordsEmptyText">
          <el-table-column label="#" width="72" align="center">
            <template #default="{ row }">
              <span v-if="row.total > 1">{{ row.index }}/{{ row.total }}</span>
              <span v-else class="zone-row-index-single">—</span>
            </template>
          </el-table-column>
          <el-table-column prop="name" label="主机名" min-width="180" />
          <el-table-column prop="type" label="类型" width="100" />
          <el-table-column prop="ttl" label="TTL" width="110" />
          <el-table-column prop="value" label="记录值" min-width="280" show-overflow-tooltip />
          <el-table-column label="操作" width="150" align="center">
            <template #default="{ row }">
              <el-button link type="primary" :disabled="isProtectedRecord(row)"
                         :title="isProtectedRecord(row) ? 'SOA/NS 为区骨架记录，不允许修改' : ''"
                         @click="openEditRecord(row)">编辑</el-button>
              <el-button link type="danger" :disabled="isProtectedRecord(row)"
                         :title="isProtectedRecord(row) ? 'SOA/NS 为区骨架记录，不允许删除' : ''"
                         @click="removeRecord(row)">删除</el-button>
            </template>
          </el-table-column>
        </el-table>
      </el-tab-pane>

      <el-tab-pane label="分网段解析" name="subnet">
        <div class="zone-toolbar">
          <el-button type="primary" plain @click="openCreateView">+ 新建网段视图</el-button>
          <el-button :loading="loading" @click="load">刷新</el-button>
        </div>
        <div class="zone-summary">视图（含 default 基线，按客户端 IP 最长前缀匹配网段）：{{ subnetGroups.length }} 个</div>
        <el-table :data="subnetGroups" size="small" border class="zone-table"
                  empty-text="暂无网段视图（data/zones/v4_* 或 v6_*）">
          <el-table-column type="expand">
            <template #default="{ row }">
              <el-table :data="row.zones" size="small" class="zone-nested-table"
                        empty-text="该视图暂无 Zone">
                <el-table-column prop="name" label="Zone" min-width="220" />
                <el-table-column prop="records" label="记录数" width="100" />
                <el-table-column label="最近更新" width="190">
                  <template #default="{ row: zone }">{{ formatTime(zone.lastUpdated) }}</template>
                </el-table-column>
              </el-table>
            </template>
          </el-table-column>
          <el-table-column label="视图" min-width="280">
            <template #default="{ row }">
              <div class="zone-view-name">{{ row.displayName || row.id }}</div>
              <div class="zone-view-id">{{ row.id }}</div>
            </template>
          </el-table-column>
          <el-table-column label="区数量" width="100" align="center">
            <template #default="{ row }">{{ row.zones.length }}</template>
          </el-table-column>
          <el-table-column prop="records" label="记录数" width="100" align="center" />
          <el-table-column label="操作" width="590" align="center">
            <template #default="{ row }">
              <el-button link type="primary" @click="openCreateZone('FORWARD', row.id)">
                新建 Zone
              </el-button>
              <el-button link type="primary" @click="renameView(row)">重命名</el-button>
              <el-button link type="success" :loading="exporting"
                         :disabled="exporting || !canRead('zone')"
                         @click="doExportView(row.id)">导出此视图</el-button>
              <el-tooltip :disabled="row.id !== 'default'"
                          content="默认基线视图不可被整体删除" placement="top">
                <span class="zone-action-wrap">
                  <el-button link type="danger" :disabled="row.id === 'default'"
                             @click="removeViewZones(row)">
                    删除此视图下所有 Zone
                  </el-button>
                </span>
              </el-tooltip>
            </template>
          </el-table-column>
        </el-table>
        <div class="zone-note">
          网段目录存在同名 Zone 时整体覆盖 default，不合并记录；该视图没有此 Zone 时回退 default。
          删除视图下所有 Zone 会删除全部 .zone；目录为空时一并删除，default 基线目录永不删除。
        </div>
      </el-tab-pane>

      <el-tab-pane label="Zone 文件导入" name="import">
        <div class="zone-toolbar">
          <el-button type="primary" plain @click="openCreateZone('FORWARD')">
            + 新建空白 Zone
          </el-button>
        </div>
        <el-form label-width="120px" class="zone-form" @submit.prevent>
          <el-form-item label="目标视图">
            <el-select v-model="uploadView" filterable allow-create default-first-option
                       class="zone-select" placeholder="default 或 v4_/v6_ 目录">
              <el-option v-for="view in status.views" :key="viewId(view)"
               :label="viewLabel(view)" :value="viewId(view)" />
            </el-select>
            <div class="zone-form-tip">可输入新的 v4_192.168.1.0_24 / v6_2001_db8__32 目录名</div>
          </el-form-item>
          <el-form-item label="Zone 文件">
            <el-upload v-model:file-list="fileList" drag :auto-upload="false" :limit="1"
                       accept=".zone" :on-change="onFileChange" :on-remove="onFileRemove"
                       class="zone-upload">
              <el-icon class="el-icon--upload"><UploadFilled /></el-icon>
              <div class="el-upload__text">拖拽 .zone 文件到此处，或<em>点击选择</em></div>
              <template #tip>
                <div class="el-upload__tip">
                  仅支持标准 BIND .zone 文件，单文件 ≤ 8 MiB；同名文件将覆盖。
                </div>
              </template>
            </el-upload>
          </el-form-item>
          <el-form-item>
            <el-button type="primary" :loading="uploading" :disabled="!selectedFile"
                       @click="submitUpload">导入并热加载</el-button>
          </el-form-item>
        </el-form>
        <div class="zone-note">
          导入后立即触发内存快照重载，无需重启；解析失败的文件不会写入生效快照。
          目录默认位于 data/zones/，网段目录需使用 v4_/v6_ 前缀编码。
        </div>
      </el-tab-pane>
    </el-tabs>

    <el-dialog v-model="zoneDialog.visible" title="新建 Zone" width="520px"
               :close-on-click-modal="false">
      <el-form label-width="100px" @submit.prevent>
        <el-form-item label="视图">
          <el-select v-model="zoneDialog.view" class="zone-dialog-select">
            <el-option v-for="view in status.views" :key="viewId(view)"
               :label="viewLabel(view)" :value="viewId(view)" />
          </el-select>
        </el-form-item>
        <el-form-item label="Zone 名称">
          <el-input v-model="zoneDialog.zoneName"
                    placeholder="example.com 或 0.0.127.in-addr.arpa" />
        </el-form-item>
        <el-form-item label="类型">
          <el-radio-group v-model="zoneDialog.type">
            <el-radio value="FORWARD">正向</el-radio>
            <el-radio value="REVERSE">反向</el-radio>
          </el-radio-group>
        </el-form-item>
      </el-form>
      <div class="zone-dialog-tip">新建后自动写入 SOA/NS 骨架并热加载，可在表格中添加解析记录。</div>
      <template #footer>
        <el-button @click="zoneDialog.visible = false">取消</el-button>
        <el-button type="primary" :loading="zoneDialog.saving" @click="submitCreateZone">
          创建
        </el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="recordDialog.visible" title="添加解析记录" width="560px"
               :close-on-click-modal="false">
      <el-form label-width="100px" @submit.prevent>
        <el-form-item label="Zone">
          <el-select v-model="recordDialog.zoneKey" filterable class="zone-dialog-select">
            <el-option v-for="zone in currentZones" :key="zoneKey(zone)"
                       :label="zoneLabel(zone)" :value="zoneKey(zone)" />
          </el-select>
        </el-form-item>
        <el-form-item label="主机名">
          <el-input v-model="recordDialog.name" placeholder="www / @ / *.wild" />
        </el-form-item>
        <el-form-item label="类型">
          <el-select v-model="recordDialog.type" class="zone-type-select">
            <el-option v-for="type in RECORD_TYPES" :key="type" :label="type" :value="type" />
          </el-select>
        </el-form-item>
        <el-form-item label="TTL">
          <el-input-number v-model="recordDialog.ttl" :min="0" :max="2147483647"
                           controls-position="right" class="zone-ttl-input" />
        </el-form-item>
        <el-form-item label="记录值">
          <el-input v-model="recordDialog.value" :placeholder="recordValuePlaceholder" />
        </el-form-item>
      </el-form>
      <div class="zone-dialog-tip">{{ recordDialogTip }}</div>
      <template #footer>
        <el-button @click="recordDialog.visible = false">取消</el-button>
        <el-button type="primary" :loading="recordDialog.saving" @click="submitAddRecord">
          添加
        </el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="editDialog.visible" title="修改解析记录" width="560px"
               :close-on-click-modal="false">
      <el-form label-width="100px" @submit.prevent>
        <el-form-item label="Zone">
          <el-input :model-value="editDialog.zoneLabel" readonly />
        </el-form-item>
        <el-form-item label="主机名">
          <el-input :model-value="editDialog.name" readonly
                    title="主机名不可修改，如需变更请删除后重新添加" />
        </el-form-item>
        <el-form-item label="类型">
          <el-input :model-value="editDialog.type" readonly
                    title="记录类型不可修改，防止破坏解析逻辑" />
        </el-form-item>
        <el-form-item label="TTL">
          <el-input-number v-model="editDialog.ttl" :min="0" :max="2147483647"
                           controls-position="right" class="zone-ttl-input" />
        </el-form-item>
        <el-form-item label="记录值">
          <el-input v-model="editDialog.value" :placeholder="editValuePlaceholder" />
        </el-form-item>
      </el-form>
      <div class="zone-dialog-tip">{{ editDialogTip }}</div>
      <template #footer>
        <el-button @click="editDialog.visible = false">取消</el-button>
        <el-button type="primary" :loading="editDialog.saving" @click="submitEditRecord">
          保存
        </el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="moveDialog.visible" title="移动 Zone 到其他视图" width="480px"
               :close-on-click-modal="false">
      <el-form label-width="100px" @submit.prevent>
        <el-form-item label="目标 Zone">
          <el-input :model-value="moveDialog.zoneName" readonly />
        </el-form-item>
        <el-form-item label="当前视图">
          <el-input :model-value="viewLabelById(moveDialog.view)" readonly />
        </el-form-item>
        <el-form-item label="目标视图">
          <el-select v-model="moveDialog.targetView" class="zone-dialog-select"
                     placeholder="选择目标视图">
            <el-option v-for="view in moveTargetOptions" :key="viewId(view)"
                       :label="viewLabel(view)" :value="viewId(view)" />
          </el-select>
        </el-form-item>
      </el-form>
      <div class="zone-dialog-tip">
        .zone 文件整体移动到目标目录（锁内 ATOMIC_MOVE + 热加载），记录内容不变；
        目标视图已存在同名 Zone 时会被拒绝。
      </div>
      <template #footer>
        <el-button @click="moveDialog.visible = false">取消</el-button>
        <el-button type="primary" :disabled="!moveDialog.targetView"
                   :loading="moveDialog.saving" @click="submitMoveZone">移动</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="viewDialog.visible" title="新建网段视图" width="480px"
               :close-on-click-modal="false">
      <el-form label-width="100px" @submit.prevent>
        <el-form-item label="网段 CIDR">
          <el-input v-model="viewDialog.cidr" placeholder="192.168.1.0/24 或 2001:db8::/32" />
        </el-form-item>
        <el-form-item label="显示名称">
          <el-input v-model="viewDialog.displayName" placeholder="办公室内网（可留空）" />
        </el-form-item>
      </el-form>
      <div class="zone-dialog-tip">
        后端会规范化主机位并创建 v4_192.168.1.0_24 / v6_... 目录，随后热加载。
      </div>
      <template #footer>
        <el-button @click="viewDialog.visible = false">取消</el-button>
        <el-button type="primary" :loading="viewDialog.saving" @click="submitCreateView">
          创建
        </el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { computed, inject, onMounted, reactive, ref } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Download, Refresh, UploadFilled } from '@element-plus/icons-vue'
import {
  addZoneRecord,
  createZone,
  createZoneView,
  deleteZone,
  deleteZoneRecord,
  deleteZoneViewZones,
  exportAllZones,
  exportViewZones,
  exportZoneFile,
  fetchZoneRecords,
  fetchZoneStatus,
  moveZone,
  renameZoneView,
  saveBlob,
  updateZoneRecord,
  uploadZoneFile
} from '../api/zones.js'

/**
 * Zone 资源面只读判定（与 SettingsPanel 同口径）：Dashboard provide 的
 * permissions；未下发权限视为不拦截（向后兼容）。前端禁用仅是体验优化，
 * 后端 GET 导出始终独立校验 ZONE/READ，越权 403。
 */
const permissions = inject('permissions', ref({}))
function canRead(resource) {
  const p = permissions.value && permissions.value[resource]
  if (!p) return true
  return p === 'READ' || p === 'WRITE' || p === 'EXECUTE'
}

const RECORD_TYPES = ['A', 'AAAA', 'CNAME', 'PTR', 'TXT', 'MX']

const activeTab = ref('forward')
const loading = ref(false)
const recordsLoading = ref(false)
const uploading = ref(false)
/** 导出并发锁：进行中禁用全部导出按钮，防重复点击下载（审核体验项）。 */
const exporting = ref(false)
const uploadView = ref('default')
const fileList = ref([])
const selectedFile = ref(null)
const selectedKey = ref('')
const records = ref([])

const status = reactive({
  views: [],
  zones: [],
  watcherActive: false
})

const zoneDialog = reactive({
  visible: false,
  view: 'default',
  zoneName: '',
  type: 'FORWARD',
  saving: false
})

const recordDialog = reactive({
  visible: false,
  zoneKey: '',
  name: '',
  type: 'A',
  ttl: 300,
  value: '',
  saving: false
})

const viewDialog = reactive({
  visible: false,
  cidr: '',
  displayName: '',
  saving: false
})

/** 修改记录弹窗：name/type 只读定位，仅 ttl/value 可编辑。 */
const editDialog = reactive({
  visible: false,
  zoneKey: '',
  zoneLabel: '',
  name: '',
  type: 'A',
  ttl: 300,
  value: '',
  previousValue: '',
  saving: false
})

/** 移动 Zone 弹窗：记录源视图与区名，targetView 由下拉选择。 */
const moveDialog = reactive({
  visible: false,
  view: '',
  zoneName: '',
  targetView: '',
  saving: false
})

const isReverse = name => typeof name === 'string'
  && (name === 'in-addr.arpa' || name.endsWith('.in-addr.arpa')
      || name === 'ip6.arpa' || name.endsWith('.ip6.arpa'))

// 正向：所有视图下的非反向 Zone；不能写死 view === 'default'，
// 否则 v4_/v6_ 网段视图里新建的 Zone 不会出现在下拉列表。
const forwardZones = computed(() => status.zones.filter(
  zone => !isReverse(zone.name)
))

// 反向：所有视图下的 in-addr.arpa / ip6.arpa Zone。
const reverseZones = computed(() => status.zones.filter(zone => isReverse(zone.name)))

const currentZones = computed(() => activeTab.value === 'reverse'
  ? reverseZones.value : forwardZones.value)

const selectedZone = computed(() => {
  if (!selectedKey.value) return null
  return status.zones.find(zone => zoneKey(zone) === selectedKey.value) || null
})

const recordsEmptyText = computed(() => selectedZone.value
  ? '该 Zone 暂无记录' : '请选择或新建 Zone')

/**
 * 记录级行模型：为同名同类型记录附加 index/total，供表格显示 1/3、2/3
 * 以及删除时的“第 X 条”防呆提示。
 */
const recordRows = computed(() => {
  const groups = new Map()
  for (const record of records.value) {
    const key = `${record.name}|${record.type}`
    if (!groups.has(key)) groups.set(key, [])
    groups.get(key).push(record)
  }
  const counters = new Map()
  return records.value.map(record => {
    const key = `${record.name}|${record.type}`
    const total = groups.get(key).length
    const index = (counters.get(key) || 0) + 1
    counters.set(key, index)
    return { ...record, index, total }
  })
})

/** 按记录类型给出值占位符（添加/修改弹窗共用）。 */
function valuePlaceholderFor(type) {
  switch (type) {
    case 'A': return '1.2.3.4'
    case 'AAAA': return '2001:db8::1'
    case 'CNAME':
    case 'PTR': return 'target.example.com'
    case 'TXT': return 'v=spf1 include:_spf.google.com ~all'
    case 'MX': return '10 mail.example.com.'
    default: return ''
  }
}

/** 按记录类型给出格式提示（添加/修改弹窗共用）。 */
function valueTipFor(type) {
  if (type === 'TXT') {
    return 'TXT 内容无需手动加引号：后端会用双引号包裹并转义内部双引号。'
  }
  if (type === 'MX') {
    return 'MX 格式：优先级(0..65535) + 目标域名，如 10 mail.example.com.；无尾点会自动补全。'
  }
  return 'A/AAAA 填 IP 字面量；CNAME/PTR 填完整目标域名（后端按绝对名写入）。'
}

const recordValuePlaceholder = computed(() => valuePlaceholderFor(recordDialog.type))

const recordDialogTip = computed(() => valueTipFor(recordDialog.type))

/** 修改弹窗：主机名与类型锁定，只提示值格式与禁改说明。 */
const editValuePlaceholder = computed(() => valuePlaceholderFor(editDialog.type))

const editDialogTip = computed(() =>
  `${valueTipFor(editDialog.type)}主机名与类型不可修改（防止破坏解析），如需变更请删除后重新添加。`)

/** 移动 Zone 的目标视图下拉：排除 Zone 当前所在视图。 */
const moveTargetOptions = computed(() => status.views.filter(
  item => viewId(item) !== moveDialog.view
))

/** 兼容旧后端字符串数组 / 新后端 {id, displayName} 对象数组。 */
function viewId(item) {
  if (typeof item === 'string') return item
  const id = item?.id
  return typeof id === 'string' ? id : ''
}

function viewName(item) {
  if (typeof item === 'string') return item
  const name = item?.displayName
  if (typeof name === 'string' && name) return name
  const id = item?.id
  return typeof id === 'string' ? id : ''
}

/** 视图下拉展示：优先自定义名称，同时保留物理 ID 便于排障。 */
function viewLabel(item) {
  const id = viewId(item)
  const name = viewName(item)
  return name && name !== id ? `${name} (${id})` : id
}

function viewLabelById(id) {
  const item = status.views.find(view => viewId(view) === id)
  return item ? viewLabel(item) : id
}

const subnetGroups = computed(() => {
  // default 基线视图同样进入列表：可展开管理基线 Zone；
  // 其“删除此视图下所有 Zone”按钮禁用（后端另有 400 拒绝兜底）
  // 空视图也必须显示（zones 为空数组、区数量 0）：新建网段视图后还没有 Zone，
  // 若按 zones.length > 0 过滤，新视图会在 Tab3 消失，也无法在下拉中选中它建区
  return status.views.map(item => {
    const id = viewId(item)
    const displayName = viewName(item)
    const zones = status.zones.filter(zone => zone.view === id)
    const records = zones.reduce((sum, zone) => sum + (Number(zone.records) || 0), 0)
    return { id, displayName, zones, records }
  })
})

/** Zone 在 UI 中的唯一键：视图目录 + 区名，防止不同 View 下同名 Zone 冲突。 */
function zoneKey(zone) {
  return `${zone.view}:${zone.name}`
}

/** Zone 下拉展示文案：显式带 View，避免用户不知道记录属于哪个视图。 */
function zoneLabel(zone) {
  return `${zone.name} (视图: ${viewLabelById(zone.view)})`
}

/** SOA/NS 为区骨架，禁止删除。 */
function isProtectedRecord(row) {
  return row.type === 'SOA' || row.type === 'NS'
}

function formatTime(value) {
  if (!value) return '—'
  const date = new Date(Number(value))
  if (Number.isNaN(date.getTime())) return '—'
  return date.toLocaleString('zh-CN', { hour12: false })
}

/** 让选中 Zone 在当前 Tab 的列表中保持有效；可选优先选中新建的 Zone。 */
function syncSelection(preferredKey) {
  const zones = currentZones.value
  if (preferredKey && zones.some(zone => zoneKey(zone) === preferredKey)) {
    selectedKey.value = preferredKey
    return
  }
  if (!zones.some(zone => zoneKey(zone) === selectedKey.value)) {
    selectedKey.value = zones.length ? zoneKey(zones[0]) : ''
  }
}

/** 加载当前选中 Zone 的记录；失败时清空，避免展示上一个 Zone 的旧数据。 */
async function loadRecords() {
  const zone = selectedZone.value
  if (!zone) {
    records.value = []
    return
  }
  recordsLoading.value = true
  try {
    const data = await fetchZoneRecords(zone.view, zone.name)
    records.value = Array.isArray(data?.records) ? data.records : []
    // 坏行警告：后端容错跳过解析失败的记录（如外部导入的超长 TXT）后，
    // 在前端显式提示剩余记录可能不完整，绝不静默
    const warnings = Array.isArray(data?.warnings) ? data.warnings : []
    if (warnings.length > 0) {
      ElMessage.warning('已跳过 ' + warnings.length
        + ' 条解析失败的记录: ' + warnings[0])
    }
  } catch (e) {
    records.value = []
    ElMessage.error(e.message || '加载 Zone 记录失败')
  } finally {
    recordsLoading.value = false
  }
}

/**
 * 加载 Zone 状态并同步选中/记录。
 *
 * @param {{selectKey?: string}} options 新建 Zone 后可优先选中该 key
 */
async function load(options = {}) {
  loading.value = true
  try {
    const data = await fetchZoneStatus()
    status.views = Array.isArray(data?.views) ? data.views : []
    status.zones = Array.isArray(data?.zones) ? data.zones : []
    status.watcherActive = Boolean(data?.watcherActive)
    syncSelection(options.selectKey)
    await loadRecords()
  } catch (e) {
    // 请求失败保持现状，不清空已有真实数据
    ElMessage.error(e.message || '加载 Zone 状态失败')
  } finally {
    loading.value = false
  }
}

/** 切换正向/反向 Tab 时切换选中 Zone 并加载记录。 */
async function onTabChange(name) {
  if (name !== 'forward' && name !== 'reverse') return
  syncSelection()
  await loadRecords()
}

/**
 * 打开新建 Zone 弹窗。
 *
 * @param {'FORWARD'|'REVERSE'} type 区类型
 * @param {string} [view] 可选目标视图；Tab3 行操作会把当前 View 带入
 */
function openCreateZone(type, view) {
  zoneDialog.type = type === 'REVERSE' ? 'REVERSE' : 'FORWARD'
  zoneDialog.view = view && status.views.some(item => viewId(item) === view)
    ? view
    : (status.views.some(item => viewId(item) === 'default')
        ? 'default' : (viewId(status.views[0]) || 'default'))
  zoneDialog.zoneName = ''
  zoneDialog.visible = true
}

/** 新建 Zone：去尾点、切到对应 Tab，并优先选中新 Zone。 */
async function submitCreateZone() {
  const zoneName = zoneDialog.zoneName.trim().toLowerCase().replace(/\.+$/, '')
  if (!zoneName) {
    ElMessage.warning('请输入 Zone 名称')
    return
  }
  zoneDialog.saving = true
  try {
    await createZone({ zoneName, view: zoneDialog.view, type: zoneDialog.type })
    zoneDialog.visible = false
    activeTab.value = zoneDialog.type === 'REVERSE' ? 'reverse' : 'forward'
    await load({ selectKey: `${zoneDialog.view}:${zoneName}` })
    ElMessage.success('Zone 已创建')
  } catch (e) {
    ElMessage.error(e.message || '创建 Zone 失败')
  } finally {
    zoneDialog.saving = false
  }
}

/** 打开添加记录弹窗；默认选中当前 Zone，反向 Tab 默认 PTR。 */
function openAddRecord() {
  const zone = selectedZone.value || currentZones.value[0]
  if (!zone) {
    ElMessage.warning('请先新建 Zone')
    return
  }
  recordDialog.zoneKey = zoneKey(zone)
  recordDialog.name = ''
  recordDialog.type = activeTab.value === 'reverse' ? 'PTR' : 'A'
  recordDialog.ttl = 300
  recordDialog.value = ''
  recordDialog.visible = true
}

/** 添加解析记录；后端先读取现有记录再完整写回，不会覆盖原记录。 */
async function submitAddRecord() {
  const [view, zoneName] = recordDialog.zoneKey.split(':')
  if (!view || !zoneName) {
    ElMessage.warning('请选择 Zone')
    return
  }
  if (!recordDialog.name.trim()) {
    ElMessage.warning('请输入主机名')
    return
  }
  if (!recordDialog.value.trim()) {
    ElMessage.warning('请输入记录值')
    return
  }
  if (recordDialog.type === 'MX'
      && !/^\d{1,5}\s+\S+$/.test(recordDialog.value.trim())) {
    ElMessage.warning('MX 格式应为：优先级 + 目标域名，如 10 mail.example.com.')
    return
  }
  const ttl = Number.isFinite(Number(recordDialog.ttl))
    ? Number(recordDialog.ttl) : 300
  recordDialog.saving = true
  try {
    await addZoneRecord(view, zoneName, {
      name: recordDialog.name.trim(),
      type: recordDialog.type,
      ttl,
      value: recordDialog.value.trim()
    })
    recordDialog.visible = false
    await load({ selectKey: recordDialog.zoneKey })
    ElMessage.success('解析记录已添加')
  } catch (e) {
    ElMessage.error(e.message || '添加记录失败')
  } finally {
    recordDialog.saving = false
  }
}

/** 删除单条记录（SOA/NS 已在按钮上禁用；多值同名同类型时提示第 X 条并传 value 精确删除）。 */
async function removeRecord(row) {
  const zone = selectedZone.value
  if (!zone || isProtectedRecord(row)) return
  const message = row.total > 1
    ? `该域名下存在多条同类型记录，确认删除第 ${row.index} 条记录（值：${row.value}）？`
    : `确认删除 ${zone.name} 中 ${row.name} 的 ${row.type} 记录（值：${row.value}）？`
  try {
    await ElMessageBox.confirm(message, '删除解析记录',
      { type: 'warning', confirmButtonText: '删除', cancelButtonText: '取消' })
  } catch {
    return
  }
  try {
    await deleteZoneRecord(zone.view, zone.name, row.name, row.type, row.value)
    await load({ selectKey: zoneKey(zone) })
    ElMessage.success('记录已删除')
  } catch (e) {
    ElMessage.error(e.message || '删除记录失败')
  }
}

/** 打开修改记录弹窗：回填行数据；主机名与类型只读，仅 TTL/值可编辑。 */
function openEditRecord(row) {
  const zone = selectedZone.value
  if (!zone || isProtectedRecord(row)) return
  editDialog.zoneKey = zoneKey(zone)
  editDialog.zoneLabel = zone.name
  editDialog.name = row.name
  editDialog.type = row.type
  editDialog.ttl = row.ttl
  editDialog.value = row.value
  editDialog.previousValue = row.value
  editDialog.visible = true
}

/**
 * 提交修改记录：后端锁内 Master 全量读取、原地替换、原子写回并 reload。
 * previousValue 原样回传被编辑行的旧值，保证同名同类型多值时只改这一条。
 */
async function submitEditRecord() {
  const [view, zoneName] = editDialog.zoneKey.split(':')
  if (!view || !zoneName) {
    ElMessage.warning('请选择 Zone')
    return
  }
  if (!editDialog.value.trim()) {
    ElMessage.warning('请输入记录值')
    return
  }
  if (editDialog.type === 'MX'
      && !/^\d{1,5}\s+\S+$/.test(editDialog.value.trim())) {
    ElMessage.warning('MX 格式应为：优先级 + 目标域名，如 10 mail.example.com.')
    return
  }
  const ttl = Number.isFinite(Number(editDialog.ttl))
    ? Number(editDialog.ttl) : 300
  editDialog.saving = true
  try {
    await updateZoneRecord(view, zoneName, {
      name: editDialog.name,
      type: editDialog.type,
      ttl,
      value: editDialog.value.trim(),
      previousValue: editDialog.previousValue
    })
    editDialog.visible = false
    await load({ selectKey: editDialog.zoneKey })
    ElMessage.success('解析记录已修改')
  } catch (e) {
    ElMessage.error(e.message || '修改记录失败')
  } finally {
    editDialog.saving = false
  }
}

/** 打开移动 Zone 弹窗：目标视图排除当前所在视图。 */
function openMoveZone() {
  const zone = selectedZone.value
  if (!zone) {
    ElMessage.warning('请先选择或新建 Zone')
    return
  }
  if (!moveTargetOptions.value.length) {
    ElMessage.warning('没有其他可移动的视图，请先新建网段视图')
    return
  }
  moveDialog.view = zone.view
  moveDialog.zoneName = zone.name
  moveDialog.targetView = ''
  moveDialog.visible = true
}

/** 提交移动：后端锁内 ATOMIC_MOVE + reload；成功后优先选中移动后的 Zone。 */
async function submitMoveZone() {
  if (!moveDialog.targetView) {
    ElMessage.warning('请选择目标视图')
    return
  }
  moveDialog.saving = true
  try {
    const result = await moveZone(moveDialog.view, moveDialog.zoneName, moveDialog.targetView)
    moveDialog.visible = false
    await load({ selectKey: `${result.targetView}:${result.zoneName}` })
    ElMessage.success(`Zone ${result.zoneName} 已移动到 ${viewLabelById(result.targetView)}`)
  } catch (e) {
    ElMessage.error(e.message || '移动 Zone 失败')
  } finally {
    moveDialog.saving = false
  }
}

/** 删除当前 Zone（高危，二次确认）。 */
async function removeSelectedZone() {
  const zone = selectedZone.value
  if (!zone) return
  try {
    await ElMessageBox.confirm(
      `确认删除 Zone ${zone.name}（${zone.view}）及其全部记录？该操作不可恢复。`,
      '删除 Zone',
      { type: 'warning', confirmButtonText: '删除', cancelButtonText: '取消' }
    )
  } catch {
    return
  }
  try {
    await deleteZone(zone.view, zone.name)
    selectedKey.value = ''
    await load()
    ElMessage.success('Zone 已删除')
  } catch (e) {
    ElMessage.error(e.message || '删除 Zone 失败')
  }
}

/** 修改视图显示名：只写 views.json，绝不重命名物理目录。 */
async function renameView(row) {
  let displayName
  try {
    const result = await ElMessageBox.prompt(
      `视图目录 ${row.id} 的物理名称不会改变，仅修改界面展示名称。`,
      '重命名视图',
      {
        inputValue: row.displayName === row.id ? '' : row.displayName,
        inputPlaceholder: '留空可恢复显示目录 ID',
        confirmButtonText: '保存',
        cancelButtonText: '取消'
      }
    )
    displayName = result.value ?? ''
  } catch {
    return
  }
  try {
    await renameZoneView(row.id, displayName.trim())
    await load()
    ElMessage.success('视图显示名称已更新')
  } catch (e) {
    ElMessage.error(e.message || '重命名视图失败')
  }
}

/** 删除某网段视图下全部 .zone（高危，二次确认；目录为空时后端一并删除）。 */
async function removeViewZones(group) {
  const label = group.displayName && group.displayName !== group.id
    ? `${group.displayName}（${group.id}）` : group.id
  try {
    await ElMessageBox.confirm(
      `确认删除视图 ${label} 下的全部 Zone？该操作不可恢复；目录为空时会一并删除。`,
      '高危操作',
      { type: 'warning', confirmButtonText: '删除', cancelButtonText: '取消' }
    )
  } catch {
    return
  }
  try {
    const result = await deleteZoneViewZones(group.id)
    await load()
    const suffix = result.viewDeleted ? '，空视图目录已删除' : '，目录保留'
    ElMessage.success(`已删除 ${result.deleted ?? 0} 个 Zone${suffix}`)
  } catch (e) {
    ElMessage.error(e.message || '删除视图 Zone 失败')
  }
}

function openCreateView() {
  viewDialog.cidr = ''
  viewDialog.displayName = ''
  viewDialog.visible = true
}

/** 新建网段视图：后端把 CIDR 转成 v4_/v6_ 目录并热加载。 */
async function submitCreateView() {
  const cidr = viewDialog.cidr.trim()
  const displayName = viewDialog.displayName.trim()
  if (!cidr) {
    ElMessage.warning('请输入网段 CIDR')
    return
  }
  viewDialog.saving = true
  try {
    await createZoneView(cidr, displayName)
    viewDialog.visible = false
    await load()
    ElMessage.success('网段视图已创建')
  } catch (e) {
    ElMessage.error(e.message || '创建网段视图失败')
  } finally {
    viewDialog.saving = false
  }
}

function onFileChange(file, files) {
  selectedFile.value = file?.raw || null
  fileList.value = Array.isArray(files) ? files.slice(-1) : []
}

function onFileRemove() {
  selectedFile.value = null
}

/** 上传 .zone 文件；失败保留已选文件，便于修正后重试。 */
async function submitUpload() {
  if (!selectedFile.value) return
  uploading.value = true
  try {
    const result = await uploadZoneFile(selectedFile.value, uploadView.value)
    if (result?.status) {
      status.views = Array.isArray(result.status.views) ? result.status.views : []
      status.zones = Array.isArray(result.status.zones) ? result.status.zones : []
      status.watcherActive = Boolean(result.status.watcherActive)
    }
    ElMessage.success(`已导入 ${result.file} 到 ${result.view}`)
    fileList.value = []
    selectedFile.value = null
    await load()
  } catch (e) {
    ElMessage.error(e.message || '上传失败')
  } finally {
    uploading.value = false
  }
}

// ==================== Zone 导出（只读下载） ====================

/**
 * 统一导出封装：单并发防重复点击；无 ZONE 读权限先行拦截（后端独立 403 兜底）；
 * filename 一律取后端 Content-Disposition（审核意见①统一口径，前端不拼时间戳）。
 */
async function withExport(task) {
  if (exporting.value) return
  if (!canRead('zone')) {
    ElMessage.warning('无「本地 Zone 区」读权限')
    return
  }
  exporting.value = true
  try {
    const { blob, filename } = await task()
    saveBlob(blob, filename)
    ElMessage.success('已导出 ' + filename)
  } catch (e) {
    ElMessage.error(e.message || '导出失败')
  } finally {
    exporting.value = false
  }
}

/** 导出全部视图（zip，保留 `<view>/<zoneName>.zone` 目录结构）。 */
function doExportAll() {
  return withExport(() => exportAllZones())
}

/** 导出当前 Tab 选中的 Zone（单 `.zone` 文件，可直接回导入页还原）。 */
function doExportCurrentZone() {
  const zone = selectedZone.value
  if (!zone) {
    ElMessage.warning('请先选择 Zone')
    return Promise.resolve()
  }
  return withExport(() => exportZoneFile(zone.view, zone.name))
}

/** 导出该视图全部 Zone（Tab3 行操作，zip）。 */
function doExportView(viewId) {
  return withExport(() => exportViewZones(viewId))
}

onMounted(load)
</script>

<style scoped>
.zone-panel {
  max-width: 980px;
}
.zone-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 14px;
}
.zone-head-actions {
  display: flex;
  align-items: center;
  gap: 10px;
}
.section-title {
  display: flex;
  align-items: center;
  /* 页级标题对齐全局 .page-title 规范 */
  font-size: 20px;
  font-weight: 600;
  color: var(--yd-title-color, #333);
  letter-spacing: 0.5px;
}
/* 蓝竖线统一由全局 .page-title 的 border-left 绘制——移除旧 ::before
   竖条，避免与挂类后 border-left 形成双重蓝线 */
.zone-tabs :deep(.el-tabs__header) {
  margin-bottom: 14px;
}
.zone-toolbar {
  display: flex;
  align-items: center;
  gap: 8px;
  /* 首选平铺：不换行，宽度不够时由下拉框压缩让位（按钮永不压缩，与下拉同基线一行） */
  flex-wrap: nowrap;
  /* 极窄屏兜底：仍放不下时横向滚动，绝不折行导致工具栏高度翻倍 */
  overflow-x: auto;
  margin-bottom: 12px;
  padding: 12px 14px;
  background: #f8fafc;
  /* 无界极简：卡内工具条去硬边框，浅底自成一区 */
  border: none;
  border-radius: 8px;
}
.zone-head .page-title {
  margin-bottom: 0;
}
.zone-select {
  /* 宽屏保持 320px；flex-shrink 允许在窄容器压缩至 min-width，给右侧 5 个按钮腾位 */
  width: 320px;
  flex: 0 1 auto;
  min-width: 140px;
}
/* 按钮固定不压缩不换行：文字不被挤扁，保证 5 个按钮始终与下拉同一水平线 */
.zone-toolbar :deep(.el-button) {
  flex: 0 0 auto;
  white-space: nowrap;
}
/* Element Plus 相邻按钮默认 margin-left:12px，会与 flex gap 叠加成「忽宽忽窄」；
   归零后间距统一由 .zone-toolbar 的 gap:8px 控制（下拉↔首按钮、按钮↔按钮均 8px） */
.zone-toolbar :deep(.el-button + .el-button) {
  margin-left: 0;
}
.zone-summary {
  margin-bottom: 10px;
  color: #64748b;
  font-size: 13px;
}
.zone-table {
  width: 100%;
}
.zone-view-name {
  font-weight: 600;
  color: #0f172a;
}
.zone-view-id {
  margin-top: 2px;
  color: #94a3b8;
  font-size: 12px;
}
.zone-row-index-single {
  color: #94a3b8;
}
.zone-nested-table {
  width: 100%;
  padding: 8px 24px 12px;
}
.zone-action-wrap {
  display: inline-flex;
}
.zone-form {
  max-width: 760px;
}
.zone-form-tip {
  margin-top: 6px;
  color: #94a3b8;
  font-size: 12px;
  line-height: 1.6;
}
.zone-upload {
  width: 100%;
}
.zone-upload :deep(.el-upload-dragger) {
  padding: 22px 10px;
}
.zone-note {
  margin-top: 14px;
  color: #94a3b8;
  font-size: 12px;
  line-height: 1.7;
}
.zone-dialog-select {
  width: 100%;
}
.zone-type-select {
  width: 160px;
}
.zone-ttl-input {
  width: 180px;
}
.zone-dialog-tip {
  margin-top: 6px;
  color: #94a3b8;
  font-size: 12px;
  line-height: 1.6;
}
</style>
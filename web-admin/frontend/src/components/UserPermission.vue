<template>
  <section class="settings-section user-permission">
    <div class="up-toolbar">
      <span class="up-hint">
        管理后台账户与 API Token：密码以 PBKDF2 高迭代哈希存储，Token 明文仅在生成时展示一次，数据库只存 SHA-256 哈希。
      </span>
      <div class="up-actions">
        <el-button size="small" @click="openChangePassword">修改我的密码</el-button>
        <el-button type="primary" size="small" @click="openCreate">新建用户</el-button>
      </div>
    </div>

    <el-table :data="users" size="small" class="user-table" empty-text="暂无用户">
      <el-table-column prop="username" label="用户名" min-width="140" />
      <el-table-column label="角色" width="140">
        <template #default="{ row }">
          <el-tag :type="roleTagType(row.role)" size="small">{{ roleLabel(row.role) }}</el-tag>
        </template>
      </el-table-column>
      <el-table-column label="状态" width="150">
        <template #default="{ row }">
          <el-tag :type="row.status === 'ACTIVE' ? 'success' : 'info'" size="small">
            {{ row.status === 'ACTIVE' ? '启用' : '禁用' }}
          </el-tag>
          <el-tag v-if="row.mustChangePassword" type="warning" size="small" class="must-change-tag">
            待改密
          </el-tag>
        </template>
      </el-table-column>
      <el-table-column label="操作" min-width="380">
        <template #default="{ row }">
          <el-button link type="primary" @click="openEdit(row)">编辑</el-button>
          <el-button link type="primary" @click="openPermissions(row)">权限</el-button>
          <el-button link type="primary" @click="openTokens(row)">Token 管理</el-button>
          <el-button link type="warning" @click="openReset(row)">重置密码</el-button>
          <el-button link :type="row.status === 'ACTIVE' ? 'info' : 'success'" @click="toggleStatus(row)">
            {{ row.status === 'ACTIVE' ? '禁用' : '启用' }}
          </el-button>
          <el-button link type="danger" :disabled="row.username === 'admin'" @click="removeUser(row)">
            删除
          </el-button>
        </template>
      </el-table-column>
    </el-table>

    <!-- 新建用户 -->
    <el-dialog v-model="createVisible" title="新建用户" width="440px">
      <el-form label-width="90px">
        <el-form-item label="用户名">
          <el-input v-model="createForm.username" placeholder="2-32 位字母、数字、_ . -" />
        </el-form-item>
        <el-form-item label="初始密码">
          <el-input v-model="createForm.password" type="password" show-password placeholder="至少 6 位" />
        </el-form-item>
        <el-form-item label="角色">
          <el-select v-model="createForm.role" style="width: 100%">
            <el-option v-for="r in ROLES" :key="r.value" :label="r.label" :value="r.value" />
          </el-select>
        </el-form-item>
        <el-form-item label-width="0">
          <el-checkbox v-model="createForm.mustChange">首次登录强制改密</el-checkbox>
        </el-form-item>
        <div class="form-tip">勾选后该用户首次登录必须修改初始密码；用户名创建后不可更改。</div>
      </el-form>
      <template #footer>
        <el-button @click="createVisible = false">取消</el-button>
        <el-button type="primary" :loading="saving" @click="submitCreate">创建</el-button>
      </template>
    </el-dialog>

    <!-- 编辑角色/状态 -->
    <el-dialog v-model="editVisible" title="编辑用户" width="420px">
      <el-form label-width="90px">
        <el-form-item label="用户名">
          <span>{{ editTarget.username }}</span>
        </el-form-item>
        <el-form-item label="角色">
          <el-select v-model="editForm.role" style="width: 100%">
            <el-option v-for="r in ROLES" :key="r.value" :label="r.label" :value="r.value" />
          </el-select>
        </el-form-item>
        <el-form-item label="状态">
          <el-switch v-model="editForm.active" active-text="启用" inactive-text="禁用" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="editVisible = false">取消</el-button>
        <el-button type="primary" :loading="saving" @click="submitEdit">保存</el-button>
      </template>
    </el-dialog>

    <!-- 重置密码 -->
    <el-dialog v-model="resetVisible" title="重置密码" width="420px">
      <el-form label-width="90px">
        <el-form-item label="用户">
          <span>{{ resetTarget.username }}</span>
        </el-form-item>
        <el-form-item label="新密码">
          <el-input v-model="resetForm.newPassword" type="password" show-password placeholder="至少 6 位" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="resetVisible = false">取消</el-button>
        <el-button type="primary" :loading="saving" @click="submitReset">确认重置</el-button>
      </template>
    </el-dialog>

    <!-- Token 管理 -->
    <el-dialog v-model="tokenVisible" :title="'Token 管理 - ' + (tokenTarget.username || '')" width="760px">
      <div class="token-toolbar">
        <el-input v-model="tokenForm.tokenName" placeholder="Token 名称（如 ci-server）" style="width: 220px" />
        <el-date-picker
          v-model="tokenForm.expiresAt"
          type="datetime"
          placeholder="过期时间（可选）"
          style="width: 220px"
        />
        <el-button type="primary" :loading="tokenSaving" @click="submitToken">生成 Token</el-button>
      </div>

      <el-alert v-if="newTokenPlain" type="success" :closable="false" class="token-plain-alert">
        <div class="token-plain-title">新 Token（仅此一次显示，请立即复制保存）：</div>
        <div class="token-plain">{{ newTokenPlain }}</div>
        <el-button size="small" @click="copyToken">复制</el-button>
      </el-alert>

      <el-table :data="tokens" size="small" empty-text="暂无 Token">
        <el-table-column prop="tokenName" label="名称" min-width="130" />
        <el-table-column label="状态" width="100">
          <template #default="{ row }">
            <el-tag size="small" :type="row.status === 'ACTIVE' ? 'success' : 'info'">
              {{ row.status === 'ACTIVE' ? '有效' : '已撤销' }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="创建时间" width="170">
          <template #default="{ row }">{{ fmtTime(row.createdAt) }}</template>
        </el-table-column>
        <el-table-column label="最后使用" width="170">
          <template #default="{ row }">{{ row.lastUsedAt ? fmtTime(row.lastUsedAt) : '—' }}</template>
        </el-table-column>
        <el-table-column label="过期时间" width="170">
          <template #default="{ row }">{{ row.expiresAt ? fmtTime(row.expiresAt) : '永不过期' }}</template>
        </el-table-column>
        <el-table-column label="操作" width="90">
          <template #default="{ row }">
            <el-button link type="danger" :disabled="row.status !== 'ACTIVE'" @click="revoke(row)">撤销</el-button>
          </template>
        </el-table-column>
      </el-table>
    </el-dialog>

    <!-- 修改我的密码（旧密码 + 新密码 + 确认，前端校验 + loading 防重） -->
    <el-dialog v-model="pwVisible" title="修改我的密码" width="440px">
      <el-form label-width="110px">
        <el-form-item label="原密码">
          <el-input v-model="pwForm.oldPassword" type="password" show-password />
        </el-form-item>
        <el-form-item label="新密码">
          <el-input v-model="pwForm.newPassword" type="password" show-password
                    placeholder="至少 12 位，含大小写字母、数字、符号" />
        </el-form-item>
        <el-form-item label="确认新密码">
          <el-input v-model="pwForm.confirm" type="password" show-password />
        </el-form-item>
        <el-form-item label-width="0">
          <el-checkbox v-model="pwInvalidateOthers">失效该用户其他会话与 API Token（当前会话保持）</el-checkbox>
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="pwVisible = false">取消</el-button>
        <el-button type="primary" :loading="pwSaving" @click="submitChangePassword">确认修改</el-button>
      </template>
    </el-dialog>

    <!-- 权限配置：7 资源面只读/读写下拉 + 系统操作单独开关（保存后立即生效） -->
    <el-dialog v-model="permVisible" :title="'权限配置 - ' + (permTarget.username || '')" width="520px">
      <el-form label-width="150px">
        <el-form-item v-for="r in RESOURCES" :key="r.key" :label="r.label">
          <el-select v-model="permForm[r.key]" style="width: 100%">
            <el-option label="只读（可查看，不可修改）" value="READ" />
            <el-option label="读写（可查看并修改）" value="WRITE" />
          </el-select>
        </el-form-item>
        <el-form-item label="系统操作（重启/关闭）">
          <el-switch v-model="permSystemOpsOn" active-text="允许" inactive-text="禁止" />
        </el-form-item>
      </el-form>
      <div class="form-tip">权限受角色上限约束：只读角色无法被授予写权限；系统操作默认仅超级管理员。</div>
      <template #footer>
        <el-button @click="permVisible = false">取消</el-button>
        <el-button type="primary" :loading="permSaving" @click="submitPermissions">保存</el-button>
      </template>
    </el-dialog>
  </section>
</template>

<script setup>
import { computed, onMounted, reactive, ref } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import {
  changePassword,
  createToken,
  createUser,
  deleteUser,
  fetchTokens,
  fetchUsers,
  resetUserPassword,
  revokeToken,
  updateUser
} from '../api/auth.js'
import { fetchUserPermissions, saveUserPermissions } from '../api/permissions.js'

const ROLES = [
  { value: 'SUPER_ADMIN', label: '超级管理员' },
  { value: 'ADMIN', label: '管理员' },
  { value: 'VIEWER', label: '只读' }
]

const users = ref([])
const saving = ref(false)

const createVisible = ref(false)
const createForm = reactive({ username: '', password: '', role: 'VIEWER', mustChange: true })

const editVisible = ref(false)
const editTarget = ref({})
const editForm = reactive({ role: 'VIEWER', active: true })

const resetVisible = ref(false)
const resetTarget = ref({})
const resetForm = reactive({ newPassword: '' })

const tokenVisible = ref(false)
const tokenTarget = ref({})
const tokenForm = reactive({ tokenName: '', expiresAt: null })
const tokens = ref([])
const tokenSaving = ref(false)
const newTokenPlain = ref('')

// 修改我的密码（旧密码 + 新密码 + 确认，前端校验 + loading 防重）
const pwVisible = ref(false)
const pwSaving = ref(false)
const pwForm = reactive({ oldPassword: '', newPassword: '', confirm: '' })
const pwInvalidateOthers = ref(true)

// 权限配置（细粒度资源面：只读/读写；系统操作单独开关）
const RESOURCES = [
  { key: 'zone', label: '本地 Zone 区' },
  { key: 'rules', label: '管控规则' },
  { key: 'config', label: '配置管理' },
  { key: 'aiEngine', label: 'AI Engine' },
  { key: 'maintenance', label: '维护清理' },
  { key: 'license', label: '授权管理' },
  { key: 'audit', label: '审计日志' }
]
const permVisible = ref(false)
const permSaving = ref(false)
const permTarget = ref({})
const permForm = reactive({})   // resource → READ/WRITE；systemOps → EXECUTE/NONE
// 系统操作单独开关（红线：默认仅 SUPER_ADMIN）
const permSystemOpsOn = computed({
  get: () => permForm.systemOps === 'EXECUTE',
  set: (v) => { permForm.systemOps = v ? 'EXECUTE' : 'NONE' }
})

function roleLabel(role) {
  return (ROLES.find(r => r.value === role) || {}).label || role || '—'
}

function roleTagType(role) {
  if (role === 'SUPER_ADMIN') return 'danger'
  if (role === 'ADMIN') return 'warning'
  return 'info'
}

function fmtTime(ms) {
  const n = Number(ms)
  return n > 0 ? new Date(n).toLocaleString() : '—'
}

async function loadUsers() {
  try {
    const data = await fetchUsers()
    users.value = Array.isArray(data?.users) ? data.users : []
  } catch (e) {
    ElMessage.error('用户列表加载失败：' + e.message)
  }
}

function openCreate() {
  createForm.username = ''
  createForm.password = ''
  createForm.role = 'VIEWER'
  createForm.mustChange = true
  createVisible.value = true
}

async function submitCreate() {
  if (!createForm.username.trim()) {
    ElMessage.warning('请输入用户名')
    return
  }
  if (!createForm.password || createForm.password.length < 6) {
    ElMessage.warning('初始密码至少 6 位')
    return
  }
  saving.value = true
  try {
    await createUser({
      username: createForm.username.trim(),
      password: createForm.password,
      role: createForm.role,
      mustChangePassword: createForm.mustChange
    })
    ElMessage.success('用户已创建')
    createVisible.value = false
    await loadUsers()
  } catch (e) {
    ElMessage.error('创建失败：' + e.message)
  } finally {
    saving.value = false
  }
}

function openEdit(row) {
  editTarget.value = row
  editForm.role = row.role
  editForm.active = row.status === 'ACTIVE'
  editVisible.value = true
}

async function submitEdit() {
  saving.value = true
  try {
    await updateUser(editTarget.value.id, {
      role: editForm.role,
      status: editForm.active ? 'ACTIVE' : 'DISABLED'
    })
    ElMessage.success('用户已更新')
    editVisible.value = false
    await loadUsers()
  } catch (e) {
    ElMessage.error('更新失败：' + e.message)
  } finally {
    saving.value = false
  }
}

async function toggleStatus(row) {
  try {
    await updateUser(row.id, { status: row.status === 'ACTIVE' ? 'DISABLED' : 'ACTIVE' })
    ElMessage.success(row.status === 'ACTIVE' ? '已禁用' : '已启用')
    await loadUsers()
  } catch (e) {
    ElMessage.error('操作失败：' + e.message)
  }
}

function openReset(row) {
  resetTarget.value = row
  resetForm.newPassword = ''
  resetVisible.value = true
}

async function submitReset() {
  if (!resetForm.newPassword || resetForm.newPassword.length < 6) {
    ElMessage.warning('新密码至少 6 位')
    return
  }
  saving.value = true
  try {
    await resetUserPassword(resetTarget.value.id, resetForm.newPassword)
    ElMessage.success('密码已重置')
    resetVisible.value = false
  } catch (e) {
    ElMessage.error('重置失败：' + e.message)
  } finally {
    saving.value = false
  }
}

async function removeUser(row) {
  try {
    await ElMessageBox.confirm(
      '确认删除用户「' + row.username + '」？其名下所有 Token 将一并失效，且不可恢复。',
      '删除用户',
      { type: 'warning', confirmButtonText: '删除', cancelButtonText: '取消' }
    )
  } catch {
    return
  }
  try {
    await deleteUser(row.id)
    ElMessage.success('用户已删除')
    await loadUsers()
  } catch (e) {
    ElMessage.error('删除失败：' + e.message)
  }
}

async function openTokens(row) {
  tokenTarget.value = row
  tokenForm.tokenName = ''
  tokenForm.expiresAt = null
  newTokenPlain.value = ''
  tokenVisible.value = true
  await loadTokens()
}

async function loadTokens() {
  try {
    const data = await fetchTokens(tokenTarget.value.id)
    tokens.value = Array.isArray(data?.tokens) ? data.tokens : []
  } catch (e) {
    ElMessage.error('Token 列表加载失败：' + e.message)
  }
}

async function submitToken() {
  if (!tokenForm.tokenName.trim()) {
    ElMessage.warning('请输入 Token 名称')
    return
  }
  tokenSaving.value = true
  try {
    const payload = { tokenName: tokenForm.tokenName.trim() }
    if (tokenForm.expiresAt) {
      payload.expiresAt = new Date(tokenForm.expiresAt).getTime()
    }
    const created = await createToken(tokenTarget.value.id, payload)
    newTokenPlain.value = created?.token || ''
    tokenForm.tokenName = ''
    tokenForm.expiresAt = null
    ElMessage.success('Token 已生成，请立即复制保存')
    await loadTokens()
  } catch (e) {
    ElMessage.error('生成失败：' + e.message)
  } finally {
    tokenSaving.value = false
  }
}

async function revoke(row) {
  try {
    await ElMessageBox.confirm(
      '确认撤销 Token「' + row.tokenName + '」？撤销后使用该 Token 的调用将立即失效。',
      '撤销 Token',
      { type: 'warning', confirmButtonText: '撤销', cancelButtonText: '取消' }
    )
  } catch {
    return
  }
  try {
    await revokeToken(tokenTarget.value.id, row.id)
    ElMessage.success('Token 已撤销')
    await loadTokens()
  } catch (e) {
    ElMessage.error('撤销失败：' + e.message)
  }
}

async function copyToken() {
  try {
    await navigator.clipboard.writeText(newTokenPlain.value)
    ElMessage.success('已复制到剪贴板')
  } catch {
    ElMessage.warning('复制失败，请手动选择文本复制')
  }
}

/** 改密前端校验：非空、复杂度（≥12 含大小写数字符号）、新旧不同、确认一致。 */
function passwordProblem(oldPw, newPw, confirmPw) {
  if (!oldPw) return '请输入原密码'
  if (!newPw || newPw.length < 12 || newPw.length > 128) return '新密码长度必须为 12-128 字符'
  if (!/[A-Z]/.test(newPw) || !/[a-z]/.test(newPw) || !/\d/.test(newPw)
      || !/[^A-Za-z0-9]/.test(newPw)) {
    return '新密码必须包含大写字母、小写字母、数字和符号'
  }
  if (newPw === oldPw) return '新密码不能与旧密码相同'
  if (confirmPw !== newPw) return '两次输入的新密码不一致'
  return ''
}

function openChangePassword() {
  pwForm.oldPassword = ''
  pwForm.newPassword = ''
  pwForm.confirm = ''
  pwVisible.value = true
}

async function submitChangePassword() {
  if (pwSaving.value) return // loading 防重
  const problem = passwordProblem(pwForm.oldPassword, pwForm.newPassword, pwForm.confirm)
  if (problem) {
    ElMessage.warning(problem)
    return
  }
  pwSaving.value = true
  try {
    const res = await changePassword(pwForm.oldPassword, pwForm.newPassword,
      pwForm.confirm, pwInvalidateOthers.value)
    ElMessage.success('密码修改成功' + (res && res.invalidatedSessions
      ? '，已失效其他会话 ' + res.invalidatedSessions + ' 个、Token ' + (res.revokedTokens || 0) + ' 个'
      : '')
      + (res && res.sessionInvalidationIncomplete
        ? '。部分会话/Token 未能即时失效（将在下次认证时拒绝）'
        : ''))
    pwVisible.value = false
    pwForm.oldPassword = ''
    pwForm.newPassword = ''
    pwForm.confirm = ''
  } catch (e) {
    ElMessage.error('修改失败：' + e.message)
  } finally {
    pwSaving.value = false
  }
}

async function openPermissions(row) {
  permTarget.value = row
  permVisible.value = true
  await loadPermissions()
}

async function loadPermissions() {
  try {
    const data = await fetchUserPermissions(permTarget.value.id)
    const eff = data?.effective || {}
    for (const r of RESOURCES) {
      permForm[r.key] = eff[r.key] === 'WRITE' ? 'WRITE' : 'READ'
    }
    permForm.systemOps = eff.systemOps === 'EXECUTE' ? 'EXECUTE' : 'NONE'
  } catch (e) {
    ElMessage.error('权限加载失败：' + e.message)
  }
}

async function submitPermissions() {
  if (permSaving.value) return // loading 防重
  permSaving.value = true
  try {
    const permissions = {}
    for (const r of RESOURCES) permissions[r.key] = permForm[r.key]
    permissions.systemOps = permForm.systemOps
    await saveUserPermissions(permTarget.value.id, permissions)
    ElMessage.success('权限已保存并立即生效')
    permVisible.value = false
  } catch (e) {
    ElMessage.error('保存失败：' + e.message)
  } finally {
    permSaving.value = false
  }
}

onMounted(loadUsers)
</script>

<style scoped>
.user-permission {
  padding-top: 4px;
}
.up-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  margin-bottom: 12px;
}
.up-hint {
  font-size: 12px;
  color: #94a3b8;
  line-height: 1.5;
}
.user-table {
  width: 100%;
}
.token-toolbar {
  display: flex;
  align-items: center;
  gap: 12px;
  margin-bottom: 14px;
}
.token-plain-alert {
  margin-bottom: 14px;
}
.token-plain-title {
  font-size: 13px;
  margin-bottom: 6px;
}
.token-plain {
  font-family: Consolas, Monaco, monospace;
  font-size: 13px;
  word-break: break-all;
  background: #f4f6f9;
  border-radius: 6px;
  padding: 8px 10px;
  margin-bottom: 8px;
}
</style>
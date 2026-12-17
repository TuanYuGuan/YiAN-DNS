<template>
  <div class="login-page">
    <div class="login-card">
      <div class="login-logo">易安云网联<span>DNS网关系统控制台</span></div>
      <div class="login-sub">管理员登录</div>
      <el-form @submit.prevent="onSubmit">
        <el-input
          v-model="username"
          placeholder="用户名"
          autocomplete="username"
          size="large"
        />
        <el-input
          v-model="password"
          type="password"
          placeholder="密码"
          show-password
          autocomplete="current-password"
          size="large"
          @keyup.enter="onSubmit"
        />
        <el-button
          type="primary"
          size="large"
          class="login-btn"
          :loading="loading"
          native-type="submit"
          @click="onSubmit"
        >
          登录
        </el-button>
      </el-form>
    </div>
  </div>
</template>

<script setup>
import { ref } from 'vue'
import { ElMessage } from 'element-plus'
import { setToken } from '../api/http.js'

const emit = defineEmits(['success'])

const username = ref('admin')
const password = ref('')
const loading = ref(false)

async function onSubmit() {
  if (loading.value) return
  if (!username.value || !password.value) {
    ElMessage.warning('请输入用户名和密码')
    return
  }
  loading.value = true
  try {
    const res = await fetch('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: username.value, password: password.value })
    })
    if (res.status === 429) {
      // 等保二级：账号/IP 锁定统一返回 429，按后端 Retry-After 展示等待秒数（60 / 300）
      const retryAfter = Number.parseInt(res.headers.get('Retry-After') || '', 10)
      const waitSeconds = Number.isFinite(retryAfter) && retryAfter > 0 ? retryAfter : 60
      ElMessage.error(`登录尝试过于频繁，请 ${waitSeconds} 秒后再试`)
      return
    }
    if (!res.ok) {
      ElMessage.error('账号或密码错误')
      return
    }
    const data = await res.json()
    if (!data || !data.token) {
      ElMessage.error('登录响应缺少 Token')
      return
    }
    setToken(data.token)
    emit('success')
  } catch (e) {
    console.error('[DNS控制台] 登录请求失败:', e)
    ElMessage.error('网络异常，请稍后重试')
  } finally {
    loading.value = false
  }
}
</script>

<style scoped>
.login-page {
  min-height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
  background: #f5f7fb;
}
.login-card {
  width: 360px;
  max-width: calc(100vw - 32px);   /* 响应式红线：极窄屏不溢出 */
  background: var(--yd-card-bg, #fff);
  border: none;
  border-radius: var(--yd-card-radius, 8px);
  padding: 36px 28px;
  box-shadow: var(--yd-card-shadow, 0 2px 12px 0 rgba(0, 0, 0, 0.05));
}
.login-logo {
  font-size: 17px;
  font-weight: 700;
  color: #0f172a;
  text-align: center;
}
.login-logo span {
  color: #3b82f6;
}
.login-sub {
  margin: 6px 0 24px;
  text-align: center;
  font-size: 13px;
  color: #64748b;
}
.login-card :deep(.el-input) {
  margin-bottom: 14px;
}
.login-btn {
  width: 100%;
}
</style>
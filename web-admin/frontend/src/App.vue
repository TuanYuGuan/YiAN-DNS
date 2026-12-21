<template>
  <div v-if="checking" class="boot-checking" />
  <Login v-else-if="!token" @success="onLoginSuccess" />
  <Dashboard v-else @logout="onLogout" />
</template>

<script setup>
import { ref, onMounted } from 'vue'
import Login from './components/Login.vue'
import Dashboard from './components/Dashboard.vue'
import { getToken, clearToken, setUnauthorizedHandler } from './api/http.js'
import { fetchMe } from './api/auth.js'

const token = ref(getToken())
// 修复（12-21）：本地 token 仅证明「存在」，不证明服务端会话有效
// （后端重启清空会话 / H6 90 天过期 / P1-7 空闲过期均使其失效）。
// 直接挂载 Dashboard 会令首屏并发请求全部吃 401。现以 /api/auth/me
// preflight：服务端确认会话后才挂载 Dashboard；核验期间渲染空占位，
// 避免登录表单闪现。鉴权失败绝不放行——任何异常一律清会话回落登录页。
const checking = ref(Boolean(token.value))

setUnauthorizedHandler(() => {
  token.value = ''
})

onMounted(async () => {
  if (!checking.value) {
    return
  }
  try {
    await fetchMe()
    token.value = getToken()
  } catch {
    clearToken()
    token.value = ''
  } finally {
    checking.value = false
  }
})

function onLoginSuccess() {
  token.value = getToken()
}

function onLogout() {
  clearToken()
  token.value = ''
}
</script>
<style>
* {
  box-sizing: border-box;
  margin: 0;
  padding: 0;
}
html,
body,
#app {
  height: 100%;
}
.boot-checking {
  min-height: 100vh;
}
body {
  font-family: 'Segoe UI', 'PingFang SC', 'Microsoft YaHei', system-ui, sans-serif;
  background: #f57fbf;
  color: #0f172a;
}
</style>
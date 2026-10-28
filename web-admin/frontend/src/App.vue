<template>
  <Login v-if="!token" @success="onLoginSuccess" />
  <Dashboard v-else @logout="onLogout" />
</template>

<script setup>
import { ref, onMounted } from 'vue'
import Login from './components/Login.vue'
import Dashboard from './components/Dashboard.vue'
import { getToken, clearToken, setUnauthorizedHandler } from './api/http.js'

const token = ref(getToken())

setUnauthorizedHandler(() => {
  token.value = ''
})

onMounted(() => {
  if (!getToken()) {
    clearToken()
    token.value = ''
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
body {
  font-family: 'Segoe UI', 'PingFang SC', 'Microsoft YaHei', system-ui, sans-serif;
  background: #f5f7fb;
  color: #0f172a;
}
</style>
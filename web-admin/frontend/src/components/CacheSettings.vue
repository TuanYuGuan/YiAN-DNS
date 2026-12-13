<template>
  <el-form label-width="150px" class="tab-form" @submit.prevent>
    <el-form-item label="开启缓存">
      <el-switch v-model="service.cache.enabled" />
    </el-form-item>
    <el-form-item label="最大缓存时间">
      <el-input-number v-model="service.cache.maxTtlSeconds" :min="0" :max="604800"
                       controls-position="right" :disabled="!service.cache.enabled" class="cache-input" />
      <span class="time-hint">秒（0 = 不限制，超过则截断）</span>
    </el-form-item>
    <el-form-item label="最小缓存时间">
      <el-input-number v-model="service.cache.minTtlSeconds" :min="0" :max="604800"
                       controls-position="right" :disabled="!service.cache.enabled" class="cache-input" />
      <span class="time-hint">秒（0 = 不限制，低于则提升）</span>
    </el-form-item>
    <el-form-item label="缓存条目">
      <el-input-number v-model="service.cache.maxEntries" :min="1" :max="10000000"
                       controls-position="right" :disabled="!service.cache.enabled" class="cache-input" />
    </el-form-item>
    <el-form-item label="默认 TTL">
      <el-input-number v-model="service.cache.defaultTtlSeconds" :min="1" :max="604800"
                       controls-position="right" :disabled="!service.cache.enabled" class="cache-input" />
      <span class="time-hint">秒（上游未返回 TTL 时使用）</span>
    </el-form-item>
    <el-form-item label="否定缓存 TTL">
      <el-input-number v-model="service.cache.negativeTtlSeconds" :min="0" :max="604800"
                       controls-position="right" :disabled="!service.cache.enabled" class="cache-input" />
      <span class="time-hint">秒（NXDOMAIN 负缓存）</span>
    </el-form-item>
    <el-form-item>
      <el-button type="primary" :loading="saving" @click="emit('save')">保存配置</el-button>
      <el-button @click="emit('reset')">重置</el-button>
    </el-form-item>
  </el-form>
</template>

<script setup>
const props = defineProps({
  service: { type: Object, required: true },
  saving: { type: Boolean, default: false }
})
const emit = defineEmits(['save', 'reset'])
</script>

<style scoped>
.tab-form {
  width: 100%;
  max-width: none;
}
.cache-input {
  width: 150px;
}
.time-hint {
  margin-left: 10px;
  color: #64748b;
  font-size: 12px;
}
</style>
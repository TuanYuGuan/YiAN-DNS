<!--
  AI Engine 一级页面（AiEngine）：
  原「设置 → AI Engine」子分区提为左侧一级菜单（置于「API 设置」与「综合日志」
  之间），页面顶部 el-tabs 两页签：
  - AI 设置（AiEngineSettings）：引擎开关/运行模式/上报开关/特征库版本信息，
    自 SettingsPanel 完整迁移，保存与热更新契约不变；
  - AI 威胁告警（ThreatLogTable）：原「综合日志 → AI 疑似威胁」页签迁移件，
    ai_dga_logs 数据源与置信概率口径原样保留。
  状态保留：el-tab-pane lazy 首激活挂载后 v-show 保活，切签不销毁 DOM、
  不重复初始化列表与图表（子组件通过 active prop 感知复显做静默刷新）。
-->
<template>
  <div class="page-wrapper page-container ai-engine-page">
    <div class="ai-engine-head">
      <div class="page-title">
        <span>AI Engine</span>

      </div>
      <span class="head-sub">
        检测引擎总览：AI 设置 · AI 威胁告警
      </span>
    </div>
    <div class="ai-engine-body">
      <el-tabs v-model="activeTab" class="ai-engine-tabs">
        <el-tab-pane label="AI 设置" name="settings" lazy>
          <AiEngineSettings :active="activeTab === 'settings'" />
        </el-tab-pane>
        <el-tab-pane label="AI 威胁告警" name="threat" lazy>
          <ThreatLogTable :active="activeTab === 'threat'" />
        </el-tab-pane>
      </el-tabs>
    </div>
  </div>
</template>

<script setup>
import { ref } from 'vue'
import AiEngineSettings from './AiEngineSettings.vue'
import ThreatLogTable from './ThreatLogTable.vue'

// 默认落地页签=AI 设置（与旧「设置→AI Engine」入口心智延续）
const activeTab = ref('settings')
</script>

<style scoped>
.ai-engine-page {
  display: flex;
  flex-direction: column;
  gap: 16px;
}
.ai-engine-head {
  display: flex;
  align-items: flex-end;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  /* 无界极简：页头不再带分割线，蓝竖线由 .page-title（全局样式系统）承载 */
  padding-bottom: 0;
  border-bottom: none;
}
.ai-engine-body {
  /* 外层留白由 .page-wrapper 提供：Tabs 直接铺底，不再套白底卡片 */
  min-width: 0;
}
.ai-engine-head .page-title {
  margin-bottom: 0;
}
.head-sub {
  color: #94a3b8;
  font-size: 13px;
}
.ai-engine-tabs :deep(.el-tabs__header) {
  margin-bottom: 14px;
}
</style>
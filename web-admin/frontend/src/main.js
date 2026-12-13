import { createApp } from 'vue'
import ElementPlus from 'element-plus'
import 'element-plus/dist/index.css'
// 全局「无界极简」设计系统：必须排在 element-plus 之后，保证覆盖生效
import './styles/borderless.css'
import zhCn from 'element-plus/es/locale/lang/zh-cn'
import * as echarts from 'echarts'
import App from './App.vue'

const app = createApp(App)
app.use(ElementPlus, { locale: zhCn })
app.provide('echarts', echarts)
app.mount('#app')
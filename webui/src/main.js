import { createApp } from 'vue'
import ElementPlus from 'element-plus'
import 'element-plus/dist/index.css'
import * as ElementPlusIconsVue from '@element-plus/icons-vue'
import * as echarts from 'echarts/core'
import { LineChart } from 'echarts/charts'
import { DatasetComponent, GridComponent, LegendComponent, TooltipComponent, TitleComponent } from 'echarts/components'
import { CanvasRenderer } from 'echarts/renderers'
import App from './App.vue'
import TraceList from './TraceList.vue'
import TraceDetail from './TraceDetail.vue'
import { syncDocument } from './i18n/index.js'
import './style.css'

echarts.use([CanvasRenderer, DatasetComponent, GridComponent, LegendComponent, LineChart, TooltipComponent, TitleComponent])

const nativeFetch = window.fetch.bind(window)
window.fetch = async (...args) => {
  const response = await nativeFetch(...args)
  const target = typeof args[0] === 'string' ? args[0] : args[0]?.url || ''
  if (response.status === 401 && !target.includes('/v2/auth/')) {
    window.dispatchEvent(new Event('audit-unauthorized'))
  }
  return response
}

const app = createApp(App)
app.use(ElementPlus)
for (const [key, component] of Object.entries(ElementPlusIconsVue)) {
  app.component(key, component)
}
app.component('TraceList', TraceList)
app.component('TraceDetail', TraceDetail)
syncDocument()
app.mount('#app')

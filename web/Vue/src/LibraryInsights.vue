<template>
  <section class="library-insights" :class="{ 'is-embedded': embedded }" :aria-label="isDomain ? 'URL 情报统计' : '样本库统计'">
    <header v-if="!embedded" class="library-heading">
      <h2>{{ isDomain ? 'URL 情报概览' : '样本库概览' }}</h2>
      <span v-if="stats.updated_at">更新于 {{ updatedAt }}</span>
    </header>
    <template v-if="stats.available">
      <div class="library-overview">
        <div v-if="!embedded" class="library-totals">
          <article v-for="item in kpis" :key="item.label" :class="item.kind">
            <span><i></i>{{ item.label }}</span>
            <strong>{{ number(item.count) }}</strong>
            <small>{{ item.note }}</small>
          </article>
        </div>
        <article class="library-trend">
          <header><h3>{{ isDomain ? '域名情报月度增长' : '恶意样本月度增长' }}</h3><span v-if="monthly.length">{{ monthRange }}</span></header>
          <InsightChart v-if="monthly.length" :option="trendOption" :label="trendDescription" />
          <div v-else class="library-empty">暂无月度统计</div>
        </article>
      </div>

      <section class="library-breakdown" aria-label="分类分布">
        <header class="library-breakdown-heading">
          <h3>{{ isDomain ? '域名情报分布' : '样本特征分布' }}</h3>
          <div class="library-tabs" role="tablist" :aria-label="isDomain ? '域名统计维度' : '样本统计维度'">
            <button v-for="group in groups" :id="`${chartId}-tab-${group.key}`" :key="group.key" type="button" role="tab"
              :aria-selected="selectedGroup.key === group.key" :aria-controls="`${chartId}-panel`"
              :tabindex="selectedGroup.key === group.key ? 0 : -1" :class="{ active: selectedGroup.key === group.key }"
              @click="activeGroup = group.key" @keydown="moveTab($event, group.key)">{{ group.label }}</button>
          </div>
        </header>
        <div :id="`${chartId}-panel`" class="library-distribution" role="tabpanel" :aria-labelledby="`${chartId}-tab-${selectedGroup.key}`">
          <template v-if="distributionTotal">
            <div class="library-ring-wrap">
              <InsightChart :option="ringOption" :label="distributionDescription" />
              <div class="library-ring-center"><strong>{{ compactNumber(distributionTotal) }}</strong><span>{{ !isDomain && hasCompleteTotal ? '有效记录总数' : '所示分类合计' }}</span></div>
            </div>
            <div class="library-details">
              <div class="library-detail-heading"><span>{{ selectedGroup.label }}</span><span>记录数 / 占比</span></div>
              <ul class="library-legend">
                <li v-for="(row, index) in selectedGroup.rows" :key="row.name">
                  <i :style="{ background: chartColors[index % chartColors.length] }"></i>
                  <span :title="row.name">{{ row.name }}</span>
                  <b>{{ number(row.count) }}</b><small>{{ share(row.count) }}%</small>
                </li>
              </ul>
              <p class="library-chart-note">{{ distributionNote }}</p>
            </div>
          </template>
          <div v-else class="library-empty">暂无{{ selectedGroup.label }}统计</div>
        </div>
      </section>
    </template>
    <div v-else class="library-empty" role="status">{{ stats.reason || '统计暂不可用' }}<button class="portal-account-button" type="button" @click="$emit('refresh')">刷新统计</button></div>
  </section>
</template>

<script setup>
import { computed, ref, useId, watch } from 'vue'
import InsightChart from './InsightChart.vue'
import { sortedStats, visibleDomainSources, withOtherStats } from './libraryStats.js'
import { chartColors, compactNumber, distributionOption, monthlyTrendOption } from './libraryChartOptions.js'

const props = defineProps({ stats: { type: Object, required: true }, mode: { type: String, default: 'samples' }, embedded: Boolean, theme: { type: String, default: 'dark' } })
defineEmits(['refresh'])
const chartId = useId()
const activeGroup = ref('category')
const isDomain = computed(() => props.mode === 'domains')
watch(isDomain, value => { activeGroup.value = value ? 'source' : 'category' }, { immediate: true })
const data = computed(() => (isDomain.value ? props.stats.domains : props.stats.samples) || {})
const number = value => Number(value || 0).toLocaleString('zh-CN')
const updatedAt = computed(() => String(props.stats.updated_at || '').replace('T', ' ').replace(/(?:\.\d+)?Z$/, ''))
const monthly = computed(() => (data.value.monthly || []).slice().sort((a, b) => a.name.localeCompare(b.name)).slice(-12))
const monthRange = computed(() => `${monthly.value[0].name.replace('-', '.')} — ${monthly.value.at(-1).name.replace('-', '.')}`)
const kpis = computed(() => isDomain.value ? [
  { label: '域名情报累计记录', count: data.value.total, kind: 'is-blue', note: '已收录域名情报' },
  { label: '最近月份新增', count: monthly.value.at(-1)?.count, kind: 'is-green', note: monthly.value.at(-1)?.name || '暂无月度数据' }
] : [
  { label: '恶意样本', count: data.value.malicious_total, kind: 'is-purple', note: '已收录恶意样本' },
  { label: '白样本', count: data.value.benign_total, kind: 'is-green', note: '已收录白样本' }
])
const groups = computed(() => (isDomain.value
  ? [{ key: 'source', label: '情报来源' }, { key: 'category', label: '威胁分类' }]
  : [{ key: 'category', label: '威胁类别' }, { key: 'family', label: '恶意家族' },
    { key: 'platform', label: '目标平台' }, { key: 'filetype', label: '文件类型' }])
  .map(group => ({ ...group, rows: group.key === 'source'
    ? visibleDomainSources(data.value.source) : isDomain.value ? sortedStats(data.value[group.key])
      : withOtherStats(data.value[group.key], data.value.distribution_totals?.[group.key]) })))
const selectedGroup = computed(() => groups.value.find(group => group.key === activeGroup.value) || groups.value[0])
const distributionTotal = computed(() => selectedGroup.value.rows.reduce((sum, row) => sum + Number(row.count || 0), 0))
const share = count => (Number(count || 0) / distributionTotal.value * 100).toFixed(1)
const trendOption = computed(() => monthlyTrendOption(monthly.value, isDomain.value ? '域名情报' : '恶意样本'))
const ringOption = computed(() => distributionOption(selectedGroup.value.rows, chartColors, props.theme))
const trendDescription = computed(() => monthly.value.map(row => `${row.name} ${number(row.count)}`).join('，'))
const distributionDescription = computed(() => selectedGroup.value.rows.map(row => `${row.name} ${number(row.count)}`).join('，'))
const hasCompleteTotal = computed(() => Number.isFinite(data.value.distribution_totals?.[selectedGroup.value.key]))
const distributionNote = computed(() => !isDomain.value && hasCompleteTotal.value
  ? `按有名称的有效记录计算占比，展示前10名，其余合并为“其他”；空白及未知记录不计入。`
  : '占比按当前列示记录计算')


function moveTab(event, key) {
  if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return
  event.preventDefault()
  const index = groups.value.findIndex(group => group.key === key)
  const next = event.key === 'Home' ? 0 : event.key === 'End' ? groups.value.length - 1
    : (index + (event.key === 'ArrowRight' ? 1 : -1) + groups.value.length) % groups.value.length
  activeGroup.value = groups.value[next].key
  event.currentTarget.parentElement.children[next].focus()
}
</script>

<style scoped>
.library-insights { padding: 12px 0 8px; color: #dce4f3; }
.library-heading { display: flex; align-items: baseline; justify-content: space-between; gap: 18px; margin-bottom: 24px; }
.library-heading h2 { margin: 0; color: #e8edf9; font-size: 22px; font-weight: 600; letter-spacing: -.025em; }
.library-heading > span { color: #7886a2; font-size: 11px; }
.library-overview { display: grid; grid-template-columns: minmax(245px, .75fr) minmax(0, 2fr); overflow: hidden; border: 1px solid #2b3650; border-radius: 16px; background: linear-gradient(120deg, #1a2339, #141d30 65%); }
.library-totals { display: grid; grid-template-rows: repeat(2, 1fr); padding: 10px 30px; border-right: 1px solid #2a354e; }
.library-totals article { display: flex; flex-direction: column; justify-content: center; padding: 22px 0; }
.library-totals article + article { border-top: 1px solid #2a354e; }
.library-totals article > span { display: flex; align-items: center; gap: 9px; color: #b8c3d9; font-size: 13px; }
.library-totals i { width: 7px; height: 7px; border-radius: 50%; background: #a095e1; }
.library-totals strong { margin: 12px 0 7px; font-size: clamp(29px, 3vw, 39px); font-weight: 550; line-height: 1.1; letter-spacing: -.04em; font-variant-numeric: tabular-nums; }
.library-totals small { color: #7886a2; font-size: 11px; }
.is-green i { background: #69b9ab; }
.is-blue i { background: #809bfa; }
.library-trend { min-width: 0; padding: 26px 24px 16px; }
.library-trend header { display: flex; justify-content: space-between; align-items: baseline; flex-wrap: wrap; gap: 8px; margin-bottom: 14px; }
.library-trend h3, .library-breakdown h3 { margin: 0; color: #cdd7eb; font-size: 14px; font-weight: 550; }
.library-trend header > span { color: #7d8ba7; font-size: 11px; }
.library-trend > .insight-chart { height: 235px; }
.library-breakdown { margin-top: 20px; overflow: hidden; border: 1px solid #2b3650; border-radius: 16px; background: #141d30; }
.library-breakdown-heading { display: flex; align-items: center; justify-content: space-between; gap: 20px; padding: 20px 28px; border-bottom: 1px solid #27324a; }
.library-tabs { display: flex; gap: 4px; padding: 4px; border: 1px solid #2b3650; border-radius: 9px; background: #101829; }
.library-tabs button { padding: 8px 14px; border: 0; border-radius: 6px; color: #8e9cb6; background: transparent; font-size: 12px; cursor: pointer; white-space: nowrap; transition: color .15s, background .15s; }
.library-tabs button.active { color: #e0e8fa; background: #2b3b5d; box-shadow: 0 1px 4px #080e1c55; }
.library-tabs button:hover { color: #e0e8fa; }
.library-tabs button:focus-visible { outline: 2px solid #91acf2; outline-offset: 2px; }
.library-distribution { display: grid; grid-template-columns: minmax(230px, .8fr) minmax(0, 1.6fr); align-items: center; gap: 36px; padding: 26px 34px 22px; min-height: 340px; }
.library-ring-wrap { position: relative; width: 100%; height: 285px; }
.library-ring-center { position: absolute; top: 50%; left: 50%; display: flex; align-items: center; flex-direction: column; gap: 8px; transform: translate(-50%, -50%); pointer-events: none; white-space: nowrap; }
.library-ring-center strong { color: #e4eaf7; font-size: 31px; font-weight: 550; letter-spacing: -.035em; }
.library-ring-center span { color: #8795b2; font-size: 11px; }
.library-details { min-width: 0; }
.library-detail-heading { display: flex; justify-content: space-between; padding-bottom: 12px; color: #7585a1; font-size: 11px; }
.library-legend { display: grid; grid-template-columns: minmax(0, 1fr); margin: 0; padding: 0; list-style: none; }
.library-legend li { display: grid; grid-template-columns: 7px minmax(0, 1fr) auto 45px; align-items: center; gap: 11px; min-height: 30px; font-size: 12px; }
.library-legend i { width: 6px; height: 6px; border-radius: 2px; }
.library-legend span { overflow: hidden; color: #b1bed5; text-overflow: ellipsis; white-space: nowrap; }
.library-legend b { color: #d9e1f0; font-weight: 500; font-variant-numeric: tabular-nums; }
.library-legend small { color: #7d8da9; font-size: 10px; text-align: right; font-variant-numeric: tabular-nums; }
.library-chart-note { margin: 14px 0 0; color: #7585a1; font-size: 10px; }
.library-empty { display: flex; grid-column: 1 / -1; min-height: 180px; align-items: center; justify-content: center; gap: 14px; color: #8797b4; font-size: 13px; }
.is-embedded { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); gap: 34px; padding: 0; }
.is-embedded .library-overview { display: block; align-self: start; border: 0; border-radius: 0; background: transparent; }
.is-embedded .library-trend { padding: 8px 0 0; }
.is-embedded .library-trend header { margin-bottom: 32px; }
.is-embedded .library-trend > .insight-chart { height: 320px; }
.is-embedded .library-breakdown { margin-top: 0; border: 0; border-radius: 0; background: transparent; }
.is-embedded .library-breakdown-heading { justify-content: flex-end; padding: 0 0 16px; border: 0; }
.is-embedded .library-breakdown-heading h3 { display: none; }
.is-embedded .library-tabs { border-color: transparent; background: #182138; }
.is-embedded .library-tabs button { padding: 8px 11px; font-size: 11px; }
.is-embedded .library-distribution { grid-template-columns: minmax(150px, .8fr) minmax(0, 1.3fr); gap: 20px; padding: 0; min-height: 300px; }
.is-embedded .library-ring-wrap { height: 220px; }
.is-embedded .library-ring-center strong { font-size: 25px; }
.is-embedded .library-ring-center span { font-size: 10px; }
.is-embedded .library-legend li { grid-template-columns: 6px minmax(0, 1fr) auto 37px; gap: 7px; font-size: 12px; min-height: 27px; }
.is-embedded .library-legend small { font-size: 11px; }
.is-embedded .library-chart-note { font-size: 11px; }
@media (max-width: 1250px) {
  .is-embedded { grid-template-columns: minmax(0, 1fr); gap: 30px; }
  .is-embedded .library-trend > .insight-chart { height: 250px; }
  .is-embedded .library-breakdown-heading { justify-content: flex-start; }
  .is-embedded .library-distribution { grid-template-columns: minmax(180px, .8fr) minmax(0, 1.3fr); gap: 30px; }
  .is-embedded .library-legend li { font-size: 12px; min-height: 29px; }
}
@media (max-width: 800px) {
  .library-overview { grid-template-columns: minmax(0, 1fr); }
  .library-totals { grid-template-columns: repeat(2, minmax(0, 1fr)); grid-template-rows: auto; padding: 0 24px; border-right: 0; border-bottom: 1px solid #2a354e; }
  .library-totals article + article { padding-left: 24px; border-top: 0; border-left: 1px solid #2a354e; }
  .library-totals strong { font-size: 30px; }
  .library-breakdown-heading { flex-wrap: wrap; padding: 20px 24px; }
  .library-distribution { gap: 20px; padding: 20px 24px; }
}
@media (max-width: 540px) {
  .is-embedded .library-distribution { grid-template-columns: minmax(0, 1fr); gap: 12px; }
  .is-embedded .library-tabs { width: 100%; }
  .is-embedded .library-tabs button { padding: 8px 4px; }
  .is-embedded .library-ring-wrap { height: 230px; }
  .is-embedded .library-legend li { font-size: 11px; }
  .library-heading { flex-direction: column; gap: 8px; margin-bottom: 18px; }
  .library-totals { padding: 0 18px; }
  .library-totals article + article { padding-left: 16px; }
  .library-totals strong { font-size: clamp(21px, 5.8vw, 29px); }
  .library-totals article > span { font-size: 12px; }
  .library-trend { padding: 22px 12px 12px; }
  .library-trend > .insight-chart { height: 205px; }
  .library-breakdown-heading { padding: 20px 18px 16px; gap: 16px; }
  .library-tabs { width: 100%; gap: 1px; }
  .library-tabs button { flex: 1; padding: 9px 6px; font-size: 11px; }
  .library-distribution { grid-template-columns: minmax(0, 1fr); gap: 12px; padding: 10px 18px 22px; }
  .library-ring-wrap { width: 270px; max-width: 100%; height: 250px; justify-self: center; }
  .library-legend li { gap: 8px; }
}
</style>

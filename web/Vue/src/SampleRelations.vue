<template>
  <div>
    <SampleReportStatus :report="report" label="网络关系证据" @load="$emit('load')" />
    <section v-for="group in groups" :key="group.type" class="sample-relation-group">
      <h2>{{ group.label }} <span class="sample-section-count">{{ group.items.length }}</span></h2>
      <p v-if="!group.items.length" class="sample-detail-note">{{ emptyMessage }}</p>
      <details v-for="item in group.items.slice(0, limits[group.type])" :key="item.key" class="sample-relation-object">
        <summary>
          <code>{{ item.value }}</code>
          <span>{{ item.sources.join(' · ') }}<template v-if="item.evidence.length"> · {{ item.evidence.length }} 条证据</template></span>
        </summary>
        <button class="portal-link-button" type="button" @click="copyValue(item.value)">复制{{ group.label }}</button>
        <ul v-if="item.evidence.length"><li v-for="(evidence, index) in item.evidence" :key="index"><b>{{ evidence.source }}</b><span>{{ evidence.text }}</span></li></ul>
        <p v-else class="sample-detail-note">结构化 IOC 提供了该对象，具体关系证据待读取或补充。</p>
      </details>
      <button v-if="group.items.length > limits[group.type]" class="portal-link-button sample-relation-more" type="button" @click="limits[group.type] += 20">显示更多（已显示 {{ limits[group.type] }} / {{ group.items.length }}）</button>
    </section>
    <section v-for="group in fileGroups" :key="group.type" class="sample-relation-group">
      <h2>{{ group.label }} <span class="sample-section-count">{{ group.items.length }}</span></h2>
      <SampleReportStatus v-if="group.type === 'resources'" :report="fileReport" label="资源关系证据" @load="$emit('load-file')" />
      <p v-if="group.type === 'dropped' && group.items.length" class="sample-detail-note">来自行为报告的释放记录。仅有路径的记录，其文件身份与实体类型待确认。</p>
      <p v-if="!group.items.length" class="sample-detail-note">{{ relationEmptyMessage(group.type === 'resources' ? fileReport : report, group.type === 'resources' ? '文件报告资源字段' : '行为报告释放字段') }}</p>
      <details v-for="item in group.items.slice(0, limits[group.type])" :key="item.key" class="sample-relation-object">
        <summary><code>{{ item.name }}</code><span>{{ item.evidence.length }} 条证据 · {{ item.sha256 ? '报告提供 SHA256' : '有效 SHA256 缺失' }}</span></summary>
        <div v-if="item.sha256" class="sample-related-hash"><code>{{ item.sha256 }}</code><button class="portal-link-button" type="button" @click="copyValue(item.sha256)">复制 SHA256</button></div>
        <section v-for="(evidence, index) in item.evidence" :key="index" class="sample-file-evidence">
          <p>{{ evidence.source }} · 第 {{ evidence.recordNumber }} 条记录</p>
          <dl class="sample-report-properties"><template v-for="field in evidence.fields" :key="field.label"><dt>{{ field.label }}</dt><dd>{{ field.value }}</dd></template></dl>
        </section>
      </details>
      <button v-if="group.items.length > limits[group.type]" class="portal-link-button sample-relation-more" type="button" @click="limits[group.type] += 20">显示更多（已显示 {{ limits[group.type] }} / {{ group.items.length }}）</button>
    </section>
  </div>
</template>

<script setup>
import { computed, reactive } from 'vue'
import { ElMessage } from 'element-plus'
import SampleReportStatus from './SampleReportStatus.vue'
import { buildSampleRelations, buildFileRelations } from './sampleRelations.js'

const props = defineProps({ iocs: Array, report: Object, fileReport: Object })
defineEmits(['load', 'load-file'])
const limits = reactive({ domain: 20, ip: 20, url: 20, dropped: 20, resources: 20 })
const groups = computed(() => buildSampleRelations(props.iocs, props.report?.raw_content))
const fileGroups = computed(() => buildFileRelations(props.report?.raw_content, props.fileReport?.raw_content?.data?.attributes))
const emptyMessage = computed(() => relationEmptyMessage(props.report))
function relationEmptyMessage(report, source = '摘要与行为字段') {
  const state = report?.load_state
  if (state === 'loading' || state === 'idle') return `${source}待读取。`
  if (state === 'error') return `${source}读取失败，可在上方重试。`
  if (!report || state === 'missing') return '当前记录缺少可读取的来源报告。'
  return `已读取的${source}中未提供此类关系。`
}

async function copyValue(value) {
  try {
    await navigator.clipboard.writeText(value)
    ElMessage.success('已复制')
  } catch {
    ElMessage.error('复制失败，请选择文本复制')
  }
}
</script>

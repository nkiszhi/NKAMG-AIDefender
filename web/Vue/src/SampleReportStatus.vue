<template>
  <div v-if="report" class="sample-report-load-state" :aria-busy="report.load_state === 'loading'">
    <span v-if="report.load_state === 'loading'" role="status">
      <i class="sample-report-spinner" aria-hidden="true"></i>正在读取{{ label }}…
    </span>
    <template v-else-if="report.load_state === 'error'">
      <span class="is-error" role="alert">{{ report.message }}</span>
      <button type="button" @click="$emit('load')">重试{{ label }}</button>
    </template>
    <template v-else-if="report.load_state === 'idle'">
      <span>{{ label }}可按需加载</span>
      <button type="button" @click="$emit('load')">加载{{ label }}</button>
    </template>
    <span v-else-if="report.load_state === 'missing'">{{ label }}未收录</span>
    <span v-else>正文已通过 SHA256 校验</span>
  </div>
</template>

<script setup>
defineProps({ report: Object, label: { type: String, default: '报告' } })
defineEmits(['load'])
</script>

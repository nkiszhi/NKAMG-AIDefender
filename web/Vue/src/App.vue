<template>
  <main class="page-shell">
    <section class="header">
      <div class="brand-lockup">
        <div class="brand-mark" aria-hidden="true"><img src="/nkamg-logo.png" alt="NKAMG-AIDefender" /></div>
        <div>
          <div class="eyebrow">NKAMG · 南开大学反病毒实验室</div>
          <div class="brand-title-row">
            <h1>NKAMG-AIDefender</h1>
            <a class="project-repo-link" href="https://github.com/nkiszhi/NKAMG-AIDefender" target="_blank" rel="noopener noreferrer" aria-label="访问 NKAMG-AIDefender 开源项目 GitHub 仓库（新窗口打开）">https://github.com/nkiszhi/NKAMG-AIDefender</a>
          </div>
          <p>面向 PE 样本的多模型威胁分析平台</p>
        </div>
      </div>
      <div class="header-tools">
        <div class="status-tags">
        <span class="service-status" :class="modelService.dispatch_paused || modelService.ready_workers < modelService.total_workers ? 'is-warning' : modelService.ready ? 'is-ready' : modelService.connected ? 'is-warning' : 'is-offline'">
          <i></i>
          {{ checkingModels ? '正在检查模型服务' : serviceStatus(modelService) }}
        </span>
        </div>
      </div>
    </section>

    <section class="workbench">
      <nav class="analysis-tabs" aria-label="检测类型">
        <button v-for="tab in analysisTabs" :key="tab.id" type="button"
          :class="['analysis-tab', { 'is-active': activeTool === tab.id }]"
          :aria-pressed="activeTool === tab.id" :disabled="dgaLoading" @click="activeTool = tab.id">
          <span>{{ tab.id.toUpperCase() }}</span><small>{{ tab.label }}</small>
        </button>
      </nav>

      <div v-if="activeTool === 'file'" class="upload-zone" @drop="handleDrop" @dragover.prevent>
        <input ref="fileInput" class="hidden-input" type="file" @change="handleFileChange" />
        <div class="upload-orbit" aria-hidden="true"><el-icon class="upload-icon"><UploadFilled /></el-icon></div>
        <div class="eyebrow">STATIC FILE ANALYSIS</div>
        <div class="upload-title">上传样本，开始安全分析</div>
        <div class="upload-subtitle">选择或拖入 PE 文件，查看检测结果。</div>
        <div class="upload-actions">
          <el-button type="primary" :loading="loading" @click="selectFile">选择待检文件</el-button>
          <span>单文件不超过 {{ formatFileSize(maxUploadSize) }}</span>
        </div>
        <div v-if="loading" class="upload-progress" role="status"><span class="pulse-dot"></span>{{ detectionMessage }}</div>
        <el-alert v-if="detectionFailure" type="error" :closable="false" show-icon title="分析失败 · Failed" role="alert">
          <p>{{ detectionFailure.detail }}</p>
          <p v-if="detectionFailure.code">错误码：{{ detectionFailure.code }}</p>
          <p>未取得最终联合判定。{{ detectionFailure.retryable === false ? '请勿重复上传此样本；如需复测，请联系管理员。' : '请先检查服务状态。' }}</p>
        </el-alert>
      </div>

      <form v-else-if="activeTool === 'url'" class="url-zone" @submit.prevent="submitDga">
        <div class="url-orbit" aria-hidden="true">◎</div>
        <div class="eyebrow">DOMAIN / DGA ANALYSIS</div>
        <h2 class="upload-title">检测 URL 域名风险</h2>
        <p class="upload-subtitle">分析 URL 中的域名特征，不会访问网站或跟随跳转。</p>
        <div class="url-input-row">
          <input v-model="dgaInput" type="text" maxlength="2048" autocomplete="url"
            placeholder="输入域名或 URL，例如 https://example.com/path"
            aria-label="输入要检测的域名或URL" :disabled="dgaLoading" />
          <el-button type="primary" native-type="submit" :loading="dgaLoading"
            :disabled="dgaLoading || !dgaInput.trim()">{{ dgaLoading ? '检测中' : '检测 URL' }}</el-button>
        </div>
        <div v-if="dgaLoading" class="upload-progress" role="status" aria-live="polite">
          <span class="pulse-dot"></span>请求已提交，正在排队或检测；请保持当前页面打开（{{ dgaWaitSeconds }} 秒）
        </div>
        <el-alert v-if="dgaError" type="error" :closable="false" show-icon title="检测未完成" role="alert">
          <p>{{ dgaError }}</p>
        </el-alert>
      </form>

      <div v-else class="search-zone">
        <div class="url-orbit search-orbit" aria-hidden="true"><el-icon><Search /></el-icon></div>
        <div class="eyebrow">SHA256 LOOKUP</div>
        <h2 class="upload-title">查询样本库</h2>
        <p class="upload-subtitle">SHA256 精确查询已有样本与检测记录。</p>
        <form class="hash-search search-form" @submit.prevent="searchSample">
          <el-icon aria-hidden="true"><Search /></el-icon>
          <input v-model.trim="hashQuery" type="search" maxlength="64" spellcheck="false" placeholder="输入64位SHA256查询" aria-label="SHA256精确查询" />
          <button type="submit" :disabled="searching || !hashQuery">{{ searching ? '查询中' : '查询' }}</button>
        </form>
      </div>

      <el-collapse v-model="modelsOpen" class="models-collapse">
        <el-collapse-item name="modelCatalog">
          <template #title>
            <div class="collapse-title"><span class="collapse-title-mark">01</span><span>检测引擎 · 33 模型介绍</span><small>模型目录</small></div>
          </template>
          <div class="section-intro">
            <div>
              <div class="eyebrow">MODEL CATALOG</div>
              <h2>33 个模型，分别观察样本的不同特征</h2>
            </div>
            <p>每个模型从不同的字节、结构、图和元数据视角观察样本。向下浏览可以了解它们各自负责的分析方向。</p>
          </div>
          <div class="model-story">
            <article v-for="(item, index) in modelDetails" :key="item.name" class="model-story-card">
              <div class="model-story-index">{{ String(index + 1).padStart(2, '0') }}</div>
              <div class="model-story-body">
                <div class="model-story-meta"><span>{{ item.view || '多视角特征' }}</span><b>{{ item.source || 'CoDefenderC3' }}</b></div>
                <h3>{{ item.name }}</h3>
                <p>{{ modelDescription(item) }}</p>
                <div class="model-story-details">
                  <span><b>特征</b>{{ item.features || '项目特征' }}</span>
                  <span><b>用途</b>{{ item.role || '参与多模型恶意文件判定' }}</span>
                </div>
                <div v-if="modelPapers[item.name]" class="model-paper-reference">
                  <b>参考文献</b>
                  <span>{{ modelPapers[item.name].title }}</span>
                  <a class="model-paper-link" :href="modelPapers[item.name].url" target="_blank" rel="noopener noreferrer" :aria-label="`${item.name} 参考文献：${modelPapers[item.name].label}（新窗口打开）`">{{ modelPapers[item.name].label }}</a>
                </div>
              </div>
            </article>
          </div>
        </el-collapse-item>
        <el-collapse-item name="sampleLibrary">
          <template #title>
            <div class="collapse-title"><span class="collapse-title-mark">02</span><span>样本库</span><small>样本与域名统计</small></div>
          </template>
          <div class="catalog-divider"><span>DATA INSIGHTS</span></div>
          <div v-if="stats.available" class="stats-dashboard">
            <div class="stats-kpis">
              <div class="kpi-card kpi-danger"><span>恶意样本</span><strong>{{ formatNumber(stats.samples?.malicious_total) }}</strong><small>已收录样本</small></div>
              <div class="kpi-card kpi-safe"><span>良性样本</span><strong>{{ formatNumber(stats.samples?.benign_total) }}</strong><small>对照样本</small></div>
              <div class="kpi-card kpi-blue"><span>恶意域名</span><strong>{{ formatNumber(stats.domains?.total) }}</strong><small>情报记录</small></div>
            </div>
            <div class="charts-grid">
              <article class="chart-card chart-wide">
                <div class="chart-heading"><div><span class="eyebrow">TREND</span><h3>近 12 个月情报增长</h3></div><div class="chart-legend"><span><i class="legend-dot samples"></i>恶意样本</span><span><i class="legend-dot domains"></i>恶意域名</span></div></div>
                <div v-if="monthlyChart.labels.length" class="line-chart-wrap">
                  <svg class="line-chart" viewBox="0 0 720 280" role="img" aria-label="近十二个月情报增长折线图">
                    <g class="chart-grid-lines"><line v-for="y in chartGridY" :key="y" x1="46" :y1="y" x2="700" :y2="y" /></g>
                    <polyline class="chart-line chart-line-samples" :points="monthlyChart.samplePoints" />
                    <polyline class="chart-line chart-line-domains" :points="monthlyChart.domainPoints" />
                    <g v-for="point in monthlyChart.sampleDots" :key="`s-${point.x}`"><circle class="chart-dot chart-dot-samples" :cx="point.x" :cy="point.y" r="4" /><title>{{ point.label }}：{{ formatNumber(point.value) }}</title></g>
                    <g v-for="point in monthlyChart.domainDots" :key="`d-${point.x}`"><circle class="chart-dot chart-dot-domains" :cx="point.x" :cy="point.y" r="4" /><title>{{ point.label }}：{{ formatNumber(point.value) }}</title></g>
                    <text v-for="point in monthlyChart.sampleDots" :key="`l-${point.x}`" class="chart-axis-label" :x="point.x" y="266" text-anchor="middle">{{ point.label.slice(5) }}</text>
                  </svg>
                </div>
                <div v-else class="chart-empty">暂无月度数据</div>
              </article>
              <article class="chart-card chart-donut-card">
                <div class="chart-heading"><div><span class="eyebrow">COLLECTION MIX</span><h3>样本库构成</h3></div></div>
                <div class="donut-layout"><div class="donut-chart" :style="sampleDonutStyle"><div><strong>{{ formatNumber(sampleTotal) }}</strong><span>样本总量</span></div></div><div class="donut-legend"><span><i class="legend-dot malicious"></i>恶意样本 <b>{{ formatNumber(stats.samples?.malicious_total) }}</b></span><span><i class="legend-dot benign"></i>良性样本 <b>{{ formatNumber(stats.samples?.benign_total) }}</b></span></div></div>
              </article>
            </div>
            <div class="top-lists-grid">
              <article v-for="field in sampleTopFields" :key="field.key" class="top-list-card"><div class="chart-heading"><div><span class="eyebrow">样本分类</span><h3>{{ field.label }}分布</h3></div></div><div v-if="stats.samples?.[field.key]?.length" class="bar-list"><div v-for="item in stats.samples[field.key].slice(0, 5)" :key="item.name" class="bar-row"><div><span>{{ item.name }}</span><b>{{ formatNumber(item.count) }}</b></div><i><em :style="{ width: `${topBarWidth(stats.samples[field.key], item.count)}%` }"></em></i></div></div><div v-else class="chart-empty compact">暂无数据</div></article>
              <article v-for="field in domainTopFields" :key="`domain-${field.key}`" class="top-list-card"><div class="chart-heading"><div><span class="eyebrow">域名情报</span><h3>域名{{ field.label }}分布</h3></div></div><div v-if="stats.domains?.[field.key]?.length" class="bar-list"><div v-for="item in stats.domains[field.key].slice(0, 5)" :key="item.name" class="bar-row"><div><span>{{ item.name }}</span><b>{{ formatNumber(item.count) }}</b></div><i><em :style="{ width: `${topBarWidth(stats.domains[field.key], item.count)}%` }"></em></i></div></div><div v-else class="chart-empty compact">暂无数据</div></article>
            </div>
            <p class="muted-text stats-updated">数据更新时间：{{ stats.updated_at || '-' }}</p>
          </div>
          <div v-else class="stats-unavailable"><span class="pulse-dot"></span>{{ stats.reason || '统计数据暂不可用' }}</div>
        </el-collapse-item>
        <el-collapse-item name="detectionStats">
          <template #title>
            <div class="collapse-title"><span class="collapse-title-mark">03</span><span>检测统计</span><small>检测记录与结果分布</small></div>
          </template>
          <DetectionStats ref="detectionStatsPanel" :api="apiService" :base-url="apiBaseUrl" />
        </el-collapse-item>
      </el-collapse>
    </section>

    <section v-if="dgaResult" class="results dga-results" aria-live="polite">
      <div class="dga-verdict" :class="`is-${dgaResult.label}`" role="status">
        <svg v-if="dgaResult.verdict === 0" class="dga-icon" viewBox="0 0 48 48" aria-hidden="true">
          <path d="M24 3 6.5 9.5v12.1c0 10.1 7.1 18.8 17.5 23.4 10.4-4.6 17.5-13.3 17.5-23.4V9.5L24 3Z" fill="currentColor" opacity=".2" />
          <path d="M24 3 6.5 9.5v12.1c0 10.1 7.1 18.8 17.5 23.4 10.4-4.6 17.5-13.3 17.5-23.4V9.5L24 3Z" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linejoin="round" />
          <path d="m15.5 24 5.7 5.7 11.4-12" fill="none" stroke="currentColor" stroke-width="3.4" stroke-linecap="round" stroke-linejoin="round" />
        </svg>
        <svg v-else-if="dgaResult.verdict === 1" class="dga-icon" viewBox="0 0 48 48" aria-hidden="true">
          <path d="M24 4 45 42H3L24 4Z" fill="currentColor" opacity=".18" />
          <path d="M24 4 45 42H3L24 4Z" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linejoin="round" />
          <path d="M24 17v12" stroke="currentColor" stroke-width="3.5" stroke-linecap="round" />
          <circle cx="24" cy="35" r="1.8" fill="currentColor" />
        </svg>
        <svg v-else class="dga-icon" viewBox="0 0 48 48" aria-hidden="true">
          <path d="M24 3 6.5 9.5v12.1c0 10.1 7.1 18.8 17.5 23.4 10.4-4.6 17.5-13.3 17.5-23.4V9.5L24 3Z" fill="currentColor" opacity=".2" />
          <path d="M24 3 6.5 9.5v12.1c0 10.1 7.1 18.8 17.5 23.4 10.4-4.6 17.5-13.3 17.5-23.4V9.5L24 3Z" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linejoin="round" />
          <path d="M18.5 18.5a5.7 5.7 0 1 1 9.4 4.3c-2.3 2-3.9 2.6-3.9 5.2" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" />
          <circle cx="24" cy="34" r="1.8" fill="currentColor" />
        </svg>
        <div>
          <span>{{ dgaVerdictTitle(dgaResult.verdict) }}</span>
          <strong>{{ dgaResult.hostname }}</strong>
        </div>
      </div>
      <p class="dga-scope-note">这是基于域名特征的 DGA 风险判断，不代表网站内容、跳转或完整 URL 安全性。</p>
      <el-descriptions :column="1" border>
        <el-descriptions-item label="输入域名">{{ dgaResult.hostname }}</el-descriptions-item>
        <el-descriptions-item label="分析注册域名">{{ dgaResult.feature_domain }}</el-descriptions-item>
        <el-descriptions-item label="排队等待">{{ formatDuration(dgaResult.queue_wait_ms) }}</el-descriptions-item>
        <el-descriptions-item label="模型推理">{{ formatDuration(dgaResult.duration_ms) }}</el-descriptions-item>
        <el-descriptions-item label="模型版本">{{ dgaResult.model_version }}</el-descriptions-item>
      </el-descriptions>
      <el-collapse class="dga-model-collapse">
        <el-collapse-item name="model-details">
          <template #title>查看 10 个模型结果</template>
          <el-table :data="dgaResult.models" border stripe>
            <el-table-column prop="name" label="模型" min-width="130" />
            <el-table-column label="判定" width="110">
              <template #default="{ row }">{{ row.verdict === 1 ? '恶意' : row.verdict === 0 ? '安全' : '可疑' }}</template>
            </el-table-column>
            <el-table-column label="模型分数" width="130">
              <template #default="{ row }">{{ Number(row.score).toFixed(4) }}</template>
            </el-table-column>
            <el-table-column label="p 值" width="120">
              <template #default="{ row }">{{ Number(row.p_value).toFixed(4) }}</template>
            </el-table-column>
          </el-table>
        </el-collapse-item>
      </el-collapse>
    </section>

    <section v-if="uploadResult" ref="resultSection" class="results">
      <div class="result-head">
        <div>
          <button class="back-button" type="button" @click="resetResult">返回工作台</button>
          <h2>检测报告如下</h2>
          <div class="tags">
            <el-tag v-if="!uploadResult.hash_search || uploadResult.pe_info_source === 'local'" :type="uploadResult.is_pe ? 'success' : 'warning'">
              {{ uploadResult.is_pe ? 'PE结构：有效' : '检测失败：非 PE 文件' }}
            </el-tag>
            <el-tag v-if="uploadResult.hash_search" :type="uploadResult.database_hit ? 'danger' : 'info'">{{ uploadResult.database_hit ? '判断恶意' : uploadResult.record_found ? '已有检测结果' : '查询未命中 · 不代表安全' }}</el-tag>
            <el-tag v-else-if="uploadResult.database_hit" type="danger">判断恶意</el-tag>
            <el-tag v-else-if="uploadResult.is_pe && uploadResult.record_found" type="info">已有检测结果</el-tag>
            <el-tag v-else-if="uploadResult.is_pe && uploadResult.detection_mode === 'models'" type="info">待分析结果</el-tag>
            <el-tag v-if="!isModelReport && ensembleResult && ['Malicious', 'Benign'].includes(ensembleResult.result)" :type="ensembleResult.result === 'Malicious' ? 'danger' : 'success'">
              {{ uploadResult.database_hit ? `CoDefender：${ensembleLabel}` : ensembleLabel }}
            </el-tag>
          </div>
        </div>
        <el-radio-group v-model="showSection">
          <el-radio-button v-for="item in sectionOptions" :key="item.value" :label="item.value">
            {{ item.label }}
          </el-radio-button>
        </el-radio-group>
      </div>

      <div v-if="isModelReport || storedReport" class="ensemble-verdict" :class="ensembleResult?.result === 'Malicious' ? 'is-malicious' : ensembleResult?.result === 'Benign' ? 'is-benign' : 'is-pending'" role="status">
        <div class="ensemble-verdict-main">
          <span class="ensemble-verdict-title">{{ storedReport ? 'CoDefender库内结果' : 'CoDefender结果' }}</span>
          <strong>{{ storedReport ? (ensembleLabel || (ensembleResult ? '未取得有效CoDefender结果' : 'CoDefender结果尚未补充')) : detectionFailure ? '分析失败 · 未取得CoDefender结果' : uploadResult.partial ? '等待CoDefender结果' : (ensembleLabel || '未取得有效结果') }}</strong>
          <span v-if="!storedReport && !uploadResult.partial && ensembleLabel === 'Malicious'" class="ensemble-verdict-note">引擎未返回恶意等级</span>
        </div>
        <div v-if="ensembleResult?.source === 'models'" class="ensemble-verdict-metrics">
          <span>参与联合判定 <b>{{ ensembleResult.ok_models }} / {{ ensembleResult.total_models }}</b></span>
          <span v-if="ensembleResult.probability !== null && ensembleResult.probability !== undefined">联合评分 <b>{{ getProbabilityPercent(ensembleResult.probability) }}%</b></span>
          <span v-if="ensembleResult.excluded_models">未取得有效结果 <b>{{ ensembleResult.excluded_models }}</b></span>
        </div>
      </div>

      <div v-show="showSection === 'fileInfo'" class="panel">
        <div v-if="uploadResult.hash_search" class="database-hit" :class="`hash-result-${uploadResult.verdict.toLowerCase()}`">
          <strong>{{ uploadResult.database_hit ? '判断恶意' : `查询未命中，不代表安全 · ${uploadResult.reason}` }}</strong>
          <span class="mono break-text">{{ uploadResult.hash_type.toUpperCase() }}：{{ uploadResult.query_hash }}</span>
        </div>
        <div v-else-if="!uploadResult.is_pe" class="detection-warning">
          <strong>检测状态：检测失败</strong>
          <div>文件类型：非 PE 文件</div>
          <div>原因：{{ uploadResult.reason || '不是有效PE样本' }}</div>
          <div>文件头：<span class="mono">{{ uploadResult.file_header || '-' }}</span></div>
        </div>
        <el-descriptions :column="1" border>
          <el-descriptions-item v-if="!uploadResult.hash_search || uploadResult.pe_info_source === 'local'" label="文件名">{{ uploadResult.filename || '-' }}</el-descriptions-item>
          <el-descriptions-item label="SHA256">
            <span class="mono break-text">{{ uploadResult.sha256 || '-' }}</span>
          </el-descriptions-item>
          <el-descriptions-item v-if="!uploadResult.hash_search || uploadResult.pe_info_source === 'local'" label="MD5">
            <span class="mono break-text">{{ uploadResult.md5 || uploadResult.query_result?.MD5 || '-' }}</span>
          </el-descriptions-item>
          <el-descriptions-item v-if="!uploadResult.hash_search || uploadResult.pe_info_source === 'local'" label="文件大小">{{ formatFileSize(uploadResult.file_size) }}</el-descriptions-item>
          <el-descriptions-item v-if="!uploadResult.hash_search || uploadResult.pe_info_source === 'local'" label="文件类型">{{ uploadResult.file_type || '-' }}</el-descriptions-item>
          <el-descriptions-item label="检测时间">{{ uploadResult.detection_time || '-' }}</el-descriptions-item>
        </el-descriptions>

        <h3 v-if="uploadResult.is_pe && uploadResult.pe_structure_checked !== false" class="subhead">PE结构信息</h3>
        <el-descriptions v-if="uploadResult.is_pe && uploadResult.pe_structure_checked !== false" :column="2" border>
          <el-descriptions-item label="PE格式">{{ peInfo.format || '-' }}</el-descriptions-item>
          <el-descriptions-item label="架构">{{ peInfo.architecture || '-' }}</el-descriptions-item>
          <el-descriptions-item label="Machine">{{ peInfo.machine || '-' }}</el-descriptions-item>
          <el-descriptions-item label="子系统">{{ peInfo.subsystem || '-' }}</el-descriptions-item>
          <el-descriptions-item label="入口点">{{ peInfo.entry_point || '-' }}</el-descriptions-item>
          <el-descriptions-item label="镜像基址">{{ peInfo.image_base || '-' }}</el-descriptions-item>
          <el-descriptions-item label="节数量">{{ peInfo.number_of_sections ?? '-' }}</el-descriptions-item>
          <el-descriptions-item label="编译时间">{{ peInfo.compile_time || '-' }}</el-descriptions-item>
          <el-descriptions-item label="SizeOfImage">{{ formatFileSize(peInfo.size_of_image) }}</el-descriptions-item>
          <el-descriptions-item label="SizeOfHeaders">{{ formatFileSize(peInfo.size_of_headers) }}</el-descriptions-item>
        </el-descriptions>

        <h3 v-if="uploadResult.is_pe && uploadResult.pe_structure_checked !== false" class="subhead">节表</h3>
        <el-table v-if="uploadResult.is_pe && uploadResult.pe_structure_checked !== false" :data="peInfo.sections || []" border stripe>
          <el-table-column prop="name" label="名称" min-width="110" />
          <el-table-column prop="virtual_address" label="VirtualAddress" min-width="140" />
          <el-table-column prop="virtual_size" label="VirtualSize" min-width="120" />
          <el-table-column prop="raw_size" label="RawSize" min-width="120" />
          <el-table-column prop="raw_pointer" label="RawPointer" min-width="130" />
          <el-table-column prop="characteristics" label="Characteristics" min-width="150" />
        </el-table>
      </div>

      <div v-show="showSection === 'modelDetection'" class="panel">
        <div v-if="uploadResult.database_hit && !storedReport" class="database-hit">判断恶意。模型结果尚未补充。</div>
        <div v-else-if="uploadResult.hash_search && !uploadResult.record_found && !storedReport" class="database-hit">SHA256查询未命中，不代表安全。</div>
        <div v-else-if="uploadResult.hash_search && uploadResult.record_found && !storedReport" class="database-hit">已有记录，模型结果尚未补充。</div>
        <div v-else-if="!storedReport && !uploadResult.is_pe" class="detection-warning">本文件不是 PE，未提交 33 模型检测。</div>
        <div v-else-if="ensembleResult?.source === 'signature'" class="database-hit">Malicious · 命中引擎签名库，已跳过 33 模型检测。</div>
        <template v-if="isModelReport">
        <div class="summary-row">
          <el-tag size="large" type="info">{{ storedReport ? '库内已保存结果' : detectionFailure ? '分析已中止 · 以下仅为部分结果' : uploadResult.partial ? '检测中 · 已返回部分结果' : '检测结束' }} · 共 {{ modelCount }} 个模型</el-tag>
          <el-tag v-if="storedReport && uploadResult.stored_model_report.missing_model_count" size="large" type="info">尚未补充 {{ uploadResult.stored_model_report.missing_model_count }} 项</el-tag>
          <el-tag size="large" type="danger">Malicious: {{ maliciousCount }}</el-tag>
          <el-tag size="large" type="success">Benign: {{ safeCount }}</el-tag>
          <el-tag v-if="incompleteCount" size="large" type="warning">未取得有效结果: {{ incompleteCount }}</el-tag>
        </div>
        <div v-if="storedReport && !modelRows.length" class="database-hit">逐模型结果尚未补充。</div>
        <el-table v-if="!storedReport || modelRows.length" :data="modelRows" border stripe class="model-table">
          <el-table-column type="index" label="序号" width="70" />
          <el-table-column prop="model" label="检测模型" min-width="180" />
          <el-table-column label="恶意概率" min-width="180">
            <template #default="{ row }">
              <span v-if="row.probability === null || row.probability === undefined">—</span>
              <el-progress v-else :percentage="getProbabilityPercent(row.probability)" :color="getProbabilityColor(row.probability)" />
            </template>
          </el-table-column>
          <el-table-column label="结果" width="160">
            <template #default="{ row }">
              <el-tag :type="row.result === 'Malicious' ? 'danger' : row.result === 'Benign' ? 'success' : 'info'">
                {{ ['Malicious', 'Benign'].includes(row.result) ? row.result : (row.result || '—') }}
              </el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="reason" label="说明" min-width="180">
            <template #default="{ row }">{{ row.reason || '-' }}</template>
          </el-table-column>
        </el-table>
        </template>
        <div v-if="uploadResult.is_pe && !isModelReport && !uploadResult.hash_search" class="database-hit">暂无模型结果</div>
      </div>
    </section>
  </main>
</template>

<script setup>
import axios from 'axios'
import { computed, nextTick, onMounted, onUnmounted, ref } from 'vue'
import { ElMessage } from 'element-plus'
import { Search, UploadFilled } from '@element-plus/icons-vue'
import { modelPapers } from './modelPapers'
import { getClientId } from './clientIdentity'
import DetectionStats from './DetectionStats.vue'
import { failedModelResults, serviceStatus } from './detectionFailure'
import { hashFile } from './hashFile.js'
import { submitWithPreflight } from './uploadPreflight.js'
import { mergeLocalFileInfo } from './localPeInfo.js'
import { hasStoredModelReport, initialReportSection } from './storedModelReport.js'

const detectionStatsPanel = ref(null)

let identityStorage
try { identityStorage = window.localStorage } catch { /* Use page memory. */ }
const apiService = axios.create({
  timeout: 600000,
  headers: { 'X-Client-ID': getClientId(identityStorage, window.crypto) }
})

const showSection = ref('fileInfo')
const activeTool = ref('file')
const analysisTabs = [
  { id: 'file', label: '文件检测' },
  { id: 'url', label: 'URL 检测' },
  { id: 'search', label: 'SHA256 查询' }
]
const modelsOpen = ref(['modelCatalog', 'sampleLibrary'])
const loading = ref(false)
const maxUploadSize = ref(1024 * 1024 * 1024)
const detectionMessage = ref('正在检测，可刷新页面继续等待')
const detectionFailure = ref(null)
const detectionAbort = new AbortController()
const TASK_KEY = 'aidefender_detection_task'
const TASK_PHASE_KEY = 'aidefender_detection_phase'
const uploadResult = ref(null)
const localFileInfo = ref(null)
const apiBaseUrl = ref('/api-backend')
const modelService = ref({ connected: false, ready: false, model_count: 0 })
const checkingModels = ref(true)
const stats = ref({ available: false, reason: '启动后正在读取统计数据' })
let modelHealthTimer
const fileInput = ref(null)
const resultSection = ref(null)
const hashQuery = ref('')
const searching = ref(false)
const dgaInput = ref('')
const dgaLoading = ref(false)
const dgaWaitSeconds = ref(0)
const dgaResult = ref(null)
const dgaError = ref('')
let dgaWaitTimer
const modelNames = ref([
  'MalConv', 'MalConv2', 'ByteTransformer', 'SaxeBerlinDNN', 'EmberDNN',
  'NatarajKNN', 'DrebinSVM', 'DL4MD', 'PEMinerRF', 'DrebinImport',
  'ALOHANet', 'EmberGBDT_Import', 'RaffFeatureNet', 'DrebinString',
  'OpcodeLSTM', 'OpcodeTransformer', 'OpcodeStatNet', 'AsmEmbedNet',
  'MalGraph', 'CFGGAT', 'CFGGCN', 'CFGDGCNN', 'CallGraphGNN',
  'GraphStatNet', 'GrayscaleCNN', 'InceptionV3', 'IMCFN', 'ColorCNN',
  'MarkovCNN', 'EntropyMapCNN', 'HashEmbedNet', 'MetadataNet', 'ResourceNet'
])
const modelDetails = ref(modelNames.value.map(name => ({ name, view: '多视角特征', features: '项目特征', source: 'CoDefenderC3 项目模型实现', role: '参与多模型恶意文件判定', optimization: '参见项目模型资料' })))
const sampleTopFields = [
  { key: 'category', label: '类别' }, { key: 'platform', label: '平台' },
  { key: 'family', label: '家族' }, { key: 'filetype', label: '文件类型' }
]
const domainTopFields = [{ key: 'source', label: '来源' }, { key: 'category', label: '类别' }]
const chartGridY = [52, 100, 148, 196, 244]

const sectionOptions = [
  { label: '基础信息', value: 'fileInfo' },
  { label: '模型检测', value: 'modelDetection' }
]

const peInfo = computed(() => uploadResult.value?.pe_info || {})

const sampleTotal = computed(() => Number(stats.value.samples?.malicious_total || 0) + Number(stats.value.samples?.benign_total || 0))

const sampleDonutStyle = computed(() => {
  const total = sampleTotal.value
  const maliciousPercent = total > 0 ? (Number(stats.value.samples?.malicious_total || 0) / total) * 100 : 0
  const benignEnd = total > 0 ? 100 : 0
  return { background: `conic-gradient(#ff596d 0% ${maliciousPercent}%, #35c89b ${maliciousPercent}% ${benignEnd}%, #27354b ${benignEnd}% 100%)` }
})

const monthlyChart = computed(() => {
  const sampleRows = stats.value.samples?.monthly || []
  const domainRows = stats.value.domains?.monthly || []
  const sampleMap = new Map(sampleRows.map(item => [item.name, Number(item.count || 0)]))
  const domainMap = new Map(domainRows.map(item => [item.name, Number(item.count || 0)]))
  const labels = [...new Set([...sampleMap.keys(), ...domainMap.keys()])].sort().slice(-12)
  if (!labels.length) return { labels: [], samplePoints: '', domainPoints: '', sampleDots: [], domainDots: [] }
  const sampleMax = Math.max(1, ...labels.map(label => sampleMap.get(label) || 0))
  const domainMax = Math.max(1, ...labels.map(label => domainMap.get(label) || 0))
  const x = index => labels.length === 1 ? 373 : 52 + (index * 642) / (labels.length - 1)
  const dotsFor = (values, max) => values.map((value, index) => ({
    x: x(index), y: 238 - (value / max) * 184, value, label: labels[index]
  }))
  const sampleDots = dotsFor(labels.map(label => sampleMap.get(label) || 0), sampleMax)
  const domainDots = dotsFor(labels.map(label => domainMap.get(label) || 0), domainMax)
  return {
    labels,
    sampleDots,
    domainDots,
    samplePoints: sampleDots.map(point => `${point.x},${point.y}`).join(' '),
    domainPoints: domainDots.map(point => `${point.x},${point.y}`).join(' ')
  }
})

const modelResults = computed(() => {
  const results = uploadResult.value?.exe_result || uploadResult.value?.results || {}
  return Object.fromEntries(Object.entries(results).filter(([model]) => model !== '集成结果' && model !== 'error'))
})

const ensembleResult = computed(() => {
  const results = uploadResult.value?.exe_result || uploadResult.value?.results || {}
  return results['集成结果'] || null
})

const isModelReport = computed(() => Boolean(uploadResult.value?.is_pe && Object.keys(modelResults.value).length && ensembleResult.value?.source !== 'signature'))
const storedReport = computed(() => hasStoredModelReport(uploadResult.value))
const ensembleLabel = computed(() => {
  const label = ensembleResult.value?.display_result || ensembleResult.value?.result
  return ['Generic.ML.Low', 'Generic.ML.Medium', 'Generic.ML.High', 'Malicious', 'Benign'].includes(label) ? label : ''
})

const modelRows = computed(() => Object.entries(modelResults.value).map(([model, data]) => ({
  model,
  probability: data.probability,
  result: data.result,
  reason: displayModelReason(data.reason)
})))

function displayModelReason(reason) {
  if (typeof reason === 'string' && reason.toLowerCase().includes('extraction process failed')) {
    return '深度特征提取进程启动或运行失败；相关模型暂未取得结果，其他已完成模型结果仍可参考。'
  }
  return reason
}

const modelCount = computed(() => modelRows.value.length)
const maliciousCount = computed(() => modelRows.value.filter(row => row.result === 'Malicious').length)
const safeCount = computed(() => modelRows.value.filter(row => row.result === 'Benign').length)
const incompleteCount = computed(() => modelRows.value.filter(row => !['Malicious', 'Benign'].includes(row.result)).length)

onMounted(async () => {
  window.addEventListener('pagehide', notifyPageLeave)
  loading.value = Boolean(localStorage.getItem(TASK_KEY))
  if (loading.value) modelsOpen.value = []
  await loadConfig()
  try {
    const { data } = await apiService.get(`${apiBaseUrl.value}/upload-policy`, { timeout: 5000 })
    if (Number(data.max_upload_size) > 0) maxUploadSize.value = Number(data.max_upload_size)
  } catch { /* Older servers keep the conservative client limit. */ }
  void Promise.allSettled([loadModels(), loadModelHealth(), loadStats()])
  modelHealthTimer = window.setInterval(loadModelHealth, 30000)
  await restoreDetectionTask()
})
onUnmounted(() => {
  notifyPageLeave()
  window.removeEventListener('pagehide', notifyPageLeave)
  detectionAbort.abort()
  window.clearInterval(modelHealthTimer)
  window.clearInterval(dgaWaitTimer)
})

function notifyPageLeave() {
  const taskId = localStorage.getItem(TASK_KEY)
  if (loading.value && taskId) navigator.sendBeacon(apiBaseUrl.value + '/detect/tasks/' + taskId + '/leave', '')
}

async function loadConfig() {
  try {
    const response = await apiService.get('/config.ini', { responseType: 'text', timeout: 5000 })
    const parsed = parseIni(response.data)
    apiBaseUrl.value = parsed.codefender?.baseUrl || parsed.api?.baseUrl || apiBaseUrl.value
  } catch (error) {
    console.warn('加载配置文件失败:', error.message)
  }
}

async function loadModelHealth() {
  try {
    const response = await apiService.get(`${apiBaseUrl.value}/model-health`, { timeout: 15000 })
    modelService.value = response.data || modelService.value
  } catch (error) {
    modelService.value = { connected: false, ready: false, model_count: 0 }
  } finally {
    checkingModels.value = false
  }
}

async function loadModels() {
  try {
    const response = await apiService.get(`${apiBaseUrl.value}/models`, { timeout: 5000 })
    if (Array.isArray(response.data?.models)) {
      modelNames.value = response.data.models
      modelDetails.value = Array.isArray(response.data?.catalog)
        ? response.data.catalog
        : modelNames.value.map(name => modelDetails.value.find(item => item.name === name) || ({ name, view: '多视角特征', features: '项目特征', source: 'CoDefenderC3 项目模型实现', role: '参与多模型恶意文件判定', optimization: '参见项目模型资料' }))
    }
  } catch (error) {
    console.warn('加载模型清单失败:', error.message)
  }
}

async function loadStats() {
  try {
    const response = await apiService.get(`${apiBaseUrl.value}/stats`, { timeout: 15000 })
    stats.value = response.data || stats.value
  } catch {
    stats.value = { available: false, reason: '统计接口暂不可用' }
  }
}

function parseIni(text) {
  const result = {}
  let section = ''
  for (const line of text.split('\n')) {
    const trimmed = line.trim()
    if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith(';')) continue
    if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
      section = trimmed.slice(1, -1)
      result[section] = result[section] || {}
      continue
    }
    const index = trimmed.indexOf('=')
    if (index > -1 && section) {
      result[section][trimmed.slice(0, index).trim()] = trimmed.slice(index + 1).trim()
    }
  }
  return result
}

async function submitDga() {
  if (dgaLoading.value) return
  const input = dgaInput.value.trim()
  if (!input || input.length > 2048) {
    dgaError.value = '请输入不超过2048个字符的域名或URL'
    return
  }
  dgaError.value = ''
  dgaResult.value = null
  dgaLoading.value = true
  dgaWaitSeconds.value = 0
  dgaWaitTimer = window.setInterval(() => { dgaWaitSeconds.value += 1 }, 1000)
  try {
    const { data } = await apiService.post(`${apiBaseUrl.value}/dga/predict`, { input }, { timeout: 120000 })
    dgaResult.value = data
  } catch (error) {
    dgaError.value = error.response?.data?.detail || '域名检测服务暂不可用，请稍后重试'
  } finally {
    window.clearInterval(dgaWaitTimer)
    dgaWaitTimer = undefined
    dgaLoading.value = false
  }
}

function dgaVerdictTitle(verdict) {
  return verdict === 0 ? '安全' : verdict === 1 ? '恶意' : '可疑'
}

function formatDuration(value) {
  const ms = Number(value)
  return Number.isFinite(ms) ? `${ms < 1000 ? Math.round(ms) : (ms / 1000).toFixed(2)}${ms < 1000 ? ' ms' : ' 秒'}` : '—'
}

function resetResult() {
  localFileInfo.value = null
  detectionFailure.value = null
  uploadResult.value = null
  showSection.value = 'fileInfo'
  modelsOpen.value = ['modelCatalog', 'sampleLibrary']
  void detectionStatsPanel.value?.refresh()
}

async function searchSample() {
  localFileInfo.value = null
  if (!/^[0-9a-fA-F]{64}$/.test(hashQuery.value)) {
    ElMessage.warning('请输入64位十六进制SHA256')
    return
  }
  searching.value = true
  modelsOpen.value = []
  try {
    const response = await apiService.get(`${apiBaseUrl.value}/sample-search`, { params: { value: hashQuery.value.toLowerCase() }, timeout: 15000 })
    setDetectionResult(response.data)
    ElMessage.success(response.data.database_hit ? '判断恶意' : response.data.record_found ? '已有检测结果' : 'SHA256查询未命中，不代表安全')
  } catch (error) {
    ElMessage.error(error.response?.data?.detail || '样本库查询失败')
  } finally {
    searching.value = false
    void detectionStatsPanel.value?.refresh()
  }
}

function selectFile() {
  if (!loading.value) fileInput.value?.click()
}

function handleFileChange(event) {
  const file = event.target.files?.[0]
  if (file) uploadFile(file)
  event.target.value = ''
}

function handleDrop(event) {
  event.preventDefault()
  if (loading.value) return
  const files = event.dataTransfer.files
  if (files.length !== 1) {
    ElMessage.error('只支持上传一个文件')
    return
  }
  uploadFile(files[0])
}

async function uploadFile(file) {
  if (loading.value) return
  if (file.size > maxUploadSize.value) {
    ElMessage.warning(`文件超过大小限制：${formatFileSize(maxUploadSize.value)}`)
    return
  }
  resetResult()
  modelsOpen.value = []
  loading.value = true
  const randomBytes = new Uint8Array(16)
  window.crypto.getRandomValues(randomBytes)
  const requestId = Array.from(randomBytes, byte => byte.toString(16).padStart(2, '0')).join('')
  // Save the request ID before uploading: refreshing after server acceptance
  // but before the POST response arrives can still recover the existing task.
  localStorage.setItem(TASK_KEY, requestId)
  localStorage.setItem(TASK_PHASE_KEY, 'preparing')
  try {
    const response = await submitWithPreflight({ file, api: apiService, baseUrl: apiBaseUrl.value,
      requestId, hashFile, signal: detectionAbort.signal,
      onFileInfo: info => { localFileInfo.value = info },
      onPhase: (phase, percent) => {
        localStorage.setItem(TASK_PHASE_KEY, phase)
        detectionMessage.value = phase === 'preparing' ? `正在读取文件${percent == null ? '' : ` · ${percent}%`}`
          : phase === 'preflight' ? '正在查询样本库…'
            : '正在上传并准备检测…'
      }
    })
    if (response.data?.task_id) {
      localStorage.setItem(TASK_KEY, response.data.task_id)
      localStorage.setItem(TASK_PHASE_KEY, 'accepted')
      await pollDetectionTask(response.data.task_id)
    } else {
      clearSavedTask()
      setDetectionResult(response.data)
      ElMessage.success('检测完成')
    }
  } catch (error) {
    if (detectionAbort.signal.aborted) return
    if (!error.response && localStorage.getItem(TASK_PHASE_KEY) === 'uploading') {
      // A network failure does not prove the server rejected the upload.
      await pollDetectionTask(requestId)
      return
    }
    clearSavedTask()
    showDetectionFailure({ error: error.response?.data?.detail || error.message,
      error_code: error.response?.data?.error_code, retryable: error.response?.data?.retryable })
  } finally {
    loading.value = false
    void detectionStatsPanel.value?.refresh()
  }
}

async function restoreDetectionTask() {
  const taskId = localStorage.getItem(TASK_KEY)
  if (!taskId) return
  try {
    const { data } = await apiService.get(`${apiBaseUrl.value}/detect/tasks/${taskId}`, { timeout: 10000 })
    if (['failed', 'cancelled'].includes(data?.status)) {
      showDetectionFailure(data)
      loading.value = false
      return
    }
    if (data?.status === 'completed') {
      clearSavedTask()
      loading.value = false
      resetResult()
      return
    }
  } catch (error) {
    if (error.response?.status === 404 && localStorage.getItem(TASK_PHASE_KEY) !== 'uploading') {
      clearSavedTask()
      loading.value = false
      resetResult()
      return
    }
  }
  await pollDetectionTask(taskId)
}

function clearSavedTask() {
  localStorage.removeItem(TASK_KEY)
  localStorage.removeItem(TASK_PHASE_KEY)
}

async function pollDetectionTask(taskId) {
  loading.value = true
  let missingCount = 0
  let connectionErrors = 0
  try {
    while (!detectionAbort.signal.aborted) {
      let response
      try {
        response = await apiService.get(`${apiBaseUrl.value}/detect/tasks/${taskId}`, {
          timeout: 15000, signal: detectionAbort.signal
        })
        missingCount = 0
        connectionErrors = 0
      } catch (error) {
        if (detectionAbort.signal.aborted) return
        if (error.response?.status === 404) {
          const uploading = localStorage.getItem(TASK_PHASE_KEY) === 'uploading'
          if (!uploading || ++missingCount >= 12) {
            clearSavedTask()
            throw new Error(uploading ? '上传是否被接收尚未确认；未自动重复上传，请联系管理员检查。' : '检测记录不存在或已过期；未自动重复上传。')
          }
        } else if (error.response && error.response.status < 500 && error.response.status !== 429) {
          throw error
        }
        if (++connectionErrors >= 20) throw new Error('连接持续中断，已停止查询。任务可能仍在运行；请稍后刷新查询同一任务，请勿重复上传。')
        detectionMessage.value = '连接暂时中断，正在恢复检测结果…'
        await new Promise(resolve => window.setTimeout(resolve, 3000))
        continue
      }
      const task = response.data || {}
      if (task.status === 'completed') {
        setDetectionResult(task.result || {})
        clearSavedTask()
        ElMessage.success('检测完成')
        return
      }
      if (task.status === 'failed' || task.status === 'cancelled') {
        showDetectionFailure(task)
        return
      }
      localStorage.setItem(TASK_PHASE_KEY, 'accepted')
      if (task.progress?.models) {
        const labels = { waiting: '等待中', running: '正在检测', timeout: '超时', error: '失败', unavailable: '不可用', skipped: '已跳过' }
        const results = Object.fromEntries(task.progress.models.map(item => [item.model, {
          probability: item.status === 'ok' ? item.score : null,
          result: item.status === 'ok' ? (item.prediction === 1 ? 'Malicious' : 'Benign') : (labels[item.status] || '等待中'),
          reason: item.reason || ''
        }]))
        const firstProgress = !uploadResult.value
        uploadResult.value = normalizeDetectionResponse({ ...task.progress.file_info, partial: true, exe_result: results })
        if (firstProgress) showSection.value = 'modelDetection'
      }
      detectionMessage.value = task.status === 'queued'
        ? (task.queue_message || (Number(task.tasks_ahead) > 0 ? `正在排队，前方还有 ${task.tasks_ahead} 个任务` : '任务已接收，即将开始检测'))
        : '正在检测，可刷新页面继续等待'
      if (task.progress?.stage === 'binaryninja') detectionMessage.value = '正在进行反汇编与图特征分析，已完成的模型结果可先查看'
      if (task.progress?.stage === 'binaryninja_slow') detectionMessage.value = '深度分析已超过 90 秒，仍在继续（本阶段上限 180 秒）；已完成的模型结果可先查看'
      if (task.progress?.stage === 'features') detectionMessage.value = '正在提取样本特征并进行反汇编分析'
      if (task.progress?.stage === 'models') detectionMessage.value = '正在检测，已完成的模型结果可先查看'
      if (task.progress?.stage === 'finalizing') detectionMessage.value = '模型检测已结束，正在汇总联合判定'
      await new Promise(resolve => window.setTimeout(resolve, 2500))
    }
  } catch (error) {
    if (detectionAbort.signal.aborted) return
    showDetectionFailure({ error: error.response?.data?.detail || error.message })
  } finally {
    loading.value = false
  }
}

function setDetectionResult(data) {
  detectionFailure.value = null
  const normalized = normalizeDetectionResponse(data)
  uploadResult.value = normalized
  showSection.value = initialReportSection(normalized)
  modelsOpen.value = []
  void detectionStatsPanel.value?.refresh()
  nextTick(() => resultSection.value?.scrollIntoView({ behavior: 'smooth', block: 'start' }))
}

function showDetectionFailure(task) {
  detectionFailure.value = { detail: task.error || '检测任务失败', code: task.error_code || '', retryable: task.retryable }
  if (task.progress?.models) {
    uploadResult.value = normalizeDetectionResponse({ ...task.progress.file_info, partial: true,
      exe_result: failedModelResults(task.progress.models) })
    showSection.value = 'modelDetection'
  } else if (uploadResult.value?.partial) {
    const results = Object.fromEntries(Object.entries(uploadResult.value.exe_result || {})
      .filter(([name]) => name !== '集成结果').map(([name, value]) => [name,
        ['Malicious', 'Benign'].includes(value.result) ? value : { ...value, probability: null, result: '未完成' }]))
    uploadResult.value = { ...uploadResult.value, exe_result: results, results }
  }
  ElMessage.error(detectionFailure.value.detail)
}

function topBarWidth(rows, count) {
  const max = Math.max(1, ...(rows || []).map(item => Number(item.count || 0)))
  return Math.max(4, Math.min(100, (Number(count || 0) / max) * 100))
}

function modelDescription(item) {
  const modelDescriptions = {
    MalConv: '直接读取文件字节序列，用较长的上下文寻找恶意代码、填充区和异常编码留下的整体模式。适合快速判断文件内容是否呈现已知恶意结构。',
    MalConv2: '在字节级模型基础上强化局部片段与长距离依赖的建模，关注入口附近、节区边界和高风险片段，为最终判定提供内容证据。',
    ByteTransformer: '使用注意力机制比较不同位置的字节片段，捕捉跨节区关联、混淆片段和重复载荷等序列关系，补充传统统计模型的盲区。',
    SaxeBerlinDNN: '针对 PE 静态特征进行深度非线性建模，综合文件结构、导入信息和基础属性，识别多种特征共同出现时的风险变化。',
    EmberDNN: '学习 EMBER 风格的 PE 特征组合，包括头部、节区、导入、字符串和熵等信息，用于评估文件的综合恶意概率。',
    NatarajKNN: '比较当前文件与特征空间中相近样本的距离，寻找与历史恶意文件相似的结构模式，结果便于解释和追溯近邻样本。',
    DrebinSVM: '基于可解释的静态特征边界进行分类，重点观察权限、调用、字符串和结构信号的组合，适合作为稳定的基线判断。',
    DL4MD: '从多类恶意软件静态特征中学习层次化表示，识别常见家族的组合特征和变种漂移，提供面向家族的风险参考。',
    PEMinerRF: '通过随机森林分析 PE 头、节表、导入和资源等离散特征，利用多棵决策树交叉判断异常结构，结果具有较好的可读性。',
    DrebinImport: '专门分析导入 API 与库的组合，关注进程注入、持久化、网络通信和系统修改等能力是否同时出现。',
    ALOHANet: '从多源静态特征中学习恶意软件的非线性关联，关注单个特征不明显但组合后具有辨识度的行为线索。',
    EmberGBDT_Import: '将 EMBER 特征与导入表统计交给梯度提升树分析，重点识别 API 组合、调用密度和文件结构之间的异常关系。',
    RaffFeatureNet: '对经过筛选和编码的 PE 特征进行深度表示学习，减少冗余字段影响，突出对恶意判别更有贡献的特征。',
    DrebinString: '提取 URL、命令行、路径、注册表和脚本等字符串信号，识别下载执行、持久化和远程控制相关内容。',
    OpcodeLSTM: '按顺序读取反汇编操作码，利用循环网络观察指令之间的先后关系，寻找解码、注入和加载器常见的代码节奏。',
    OpcodeTransformer: '使用注意力机制分析更长的操作码上下文，比较不同函数和代码区域之间的关联，适合发现复杂的指令组合。',
    OpcodeStatNet: '统计算术、跳转、调用、内存访问等指令类别及其 n-gram 分布，用代码风格变化发现异常编译或混淆痕迹。',
    AsmEmbedNet: '把汇编函数编码成向量，比较函数级语义和结构相似性，辅助识别常见加载器、解密例程和恶意功能片段。',
    MalGraph: '把函数与调用关系组织成图，观察节点连接、调用深度和关键路径，补充单纯字节或统计特征无法表达的结构信息。',
    CFGGAT: '在控制流图上使用图注意力聚合关键邻居，突出分支、循环和异常跳转等结构，识别复杂函数中的可疑控制逻辑。',
    CFGGCN: '通过图卷积传播控制流节点信息，学习基本块之间的局部结构模式，评估函数是否具有恶意代码常见的控制流形态。',
    CFGDGCNN: '对控制流图进行动态卷积式聚合，关注不同规模的子图结构和异常路径，提升对变形代码与复杂分支的识别能力。',
    CallGraphGNN: '分析函数调用图中的入口、中心节点和调用链，定位网络、进程、文件和注册表能力之间的组合关系。',
    GraphStatNet: '把图的节点数、边数、深度、度分布等统计量进行联合建模，用整体图形态快速筛查异常程序结构。',
    GrayscaleCNN: '将文件字节排列为灰度图像，利用纹理、密度和区域边界识别压缩、填充、重复载荷及代码区域的视觉模式。',
    InceptionV3: '从字节可视化图像中提取多尺度纹理特征，兼顾局部高密度区域与整体布局，为视觉检测链路提供成熟的图像表征。',
    IMCFN: '融合多通道文件图像信息，比较不同通道中的纹理和边缘变化，识别仅在某一种视觉表示中明显的恶意模式。',
    ColorCNN: '把字节映射到彩色通道并分析颜色纹理，观察不同数据区域的通道关系，为灰度图难以区分的样本提供补充证据。',
    MarkovCNN: '根据字节状态转移构造马尔可夫图像，分析相邻状态变化和重复转移路径，寻找编码、解码及混淆带来的规律。',
    EntropyMapCNN: '把局部熵变化绘制成热度图，定位高熵压缩区、低熵填充区和突变边界，帮助判断打包、加密与载荷分布。',
    HashEmbedNet: '联合建模文件哈希与相似性摘要，利用内容指纹关联相近样本，为样本库命中之外的变种识别提供线索。',
    MetadataNet: '分析版本信息、清单、资源、签名和编译元数据，检查声明信息是否缺失、矛盾或与可疑文件行为不一致。',
    ResourceNet: '专注 PE 资源、图标、清单和嵌入对象，识别异常资源大小、类型组合及隐藏载荷等资源层面的风险。'
  }
  if (modelDescriptions[item.name]) return modelDescriptions[item.name]
  const view = String(item.view || '').toLowerCase()
  const descriptions = [
    [/byte-level/, '直接观察文件原始字节序列中的局部模式，为分析提供最接近文件内容本身的证据。'],
    [/bytestat/, '统计字节分布与熵特征，寻找可疑编码、压缩或打包行为留下的结构痕迹。'],
    [/pe-struct/, '读取 PE 头部与节区等静态结构，评估文件布局和关键字段是否呈现异常模式。'],
    [/import/, '分析导入表中的 API 与依赖组合，观察程序声明需要调用的系统能力。'],
    [/string/, '从文件中提取可读字符串及其统计信息，辅助发现命令、路径和可疑配置线索。'],
    [/opcodeseq/, '读取反汇编后的指令序列，学习操作码的先后关系与代码行为模式。'],
    [/opcodestat/, '统计指令类别与 n-gram 分布，以紧凑特征描述代码的整体风格。'],
    [/funcembed/, '把汇编函数映射为向量表示，比较函数级代码结构和行为特征。'],
    [/graph/, '从控制流或函数调用关系观察代码连接方式，补充单纯统计特征看不到的结构信息。'],
    [/grayvis/, '将文件字节映射为灰度图像，通过纹理和区域变化识别具有区分度的视觉模式。'],
    [/colorvis/, '将字节内容映射为彩色图像，利用颜色通道间的纹理差异补充视觉分析线索。'],
    [/markovvis/, '以字节状态转移关系构造图像，观察文件内容在状态之间的变化规律。'],
    [/entropyvis/, '把局部熵变化绘制为热度分布，定位数据密度和编码规律显著变化的区域。'],
    [/hash/, '对多种文件哈希与相似性摘要进行联合表示，提供基于内容指纹的风险线索。'],
    [/metadata/, '分析版本信息、资源、清单等元数据，检查文件声明和资源布局中的异常信号。']
  ]
  return descriptions.find(([pattern]) => pattern.test(view))?.[1]
    || `基于 ${item.view || '多视角特征'} 提取的 ${item.features || '项目特征'} 进行独立判别，为综合结果提供补充证据。`
}

function normalizeDetectionResponse(input) {
  const data = mergeLocalFileInfo(input, localFileInfo.value)
  const queryResult = data.query_result || {}
  return {
    ...data,
    filename: data.filename || data.original_filename || queryResult.name || '-',
    sha256: data.sha256 || queryResult['SHA-256'] || queryResult.SHA256 || '',
    md5: data.md5 || queryResult.MD5 || '',
    file_size: data.file_size || queryResult['文件大小'] || 0,
    file_type: data.file_type || queryResult['文件类型'] || queryResult['类型'] || '-',
    detection_time: data.detection_time || new Date().toLocaleString(),
    file_header: data.file_header || data.pe_info?.header || '',
    exe_result: data.exe_result || data.results || {},
    pe_info: data.pe_info || {}
  }
}

function formatFileSize(value) {
  if (value === null || value === undefined || value === '') return '-'
  if (typeof value === 'string' && value.includes('bytes')) {
    value = Number.parseInt(value, 10)
  } else if (typeof value === 'string') {
    return value
  }
  const bytes = Number(value)
  if (!Number.isFinite(bytes)) return '-'
  const units = ['B', 'KB', 'MB', 'GB']
  const index = Math.min(Math.floor(Math.log(bytes || 1) / Math.log(1024)), units.length - 1)
  return `${Math.round((bytes / Math.pow(1024, index)) * 100) / 100} ${units[index]}`
}

function formatNumber(value) {
  return Number(value || 0).toLocaleString('zh-CN')
}

function getProbabilityPercent(probability) {
  if (probability === null || probability === undefined) return 0
  if (typeof probability === 'string') return Number.parseFloat(probability.replace('%', '')) || 0
  return Math.round(Number(probability) * 10000) / 100
}

function getProbabilityColor(probability) {
  const percent = getProbabilityPercent(probability)
  if (percent >= 70) return '#d94f45'
  if (percent >= 40) return '#b7791f'
  return '#2f855a'
}
</script>

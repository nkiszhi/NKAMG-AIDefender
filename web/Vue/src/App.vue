<template>
  <main class="page-shell" :class="{ 'portal-mode': portalUser, 'portal-light': portalUser && portalTheme === 'light' }">
    <section v-if="!portalUser" class="header">
      <div class="brand-lockup">
        <div class="brand-mark" aria-hidden="true"><img src="/nkamg-logo.png" alt="NKAMG-AIDefender" /></div>
        <div class="brand-copy">
          <div class="eyebrow">NKAMG · 南开大学反病毒实验室</div>
          <h1>NKAMG-AIDefender</h1>
        </div>
      </div>
      <div class="status-tags">
        <span class="service-status" :class="modelService.dispatch_paused || modelService.ready_workers < modelService.total_workers ? 'is-warning' : modelService.ready ? 'is-ready' : modelService.connected ? 'is-warning' : 'is-offline'">
          <i></i>
          {{ checkingModels ? '正在检查模型服务' : serviceStatus(modelService) }}
        </span>
        <div class="portal-account-actions">
          <template v-if="!portalUser">
            <button class="portal-link-button" type="button" @click="openPortalAuth('login')">登录</button>
            <button class="portal-primary-button" type="button" @click="openPortalAuth('register')">注册</button>
          </template>
          <template v-else>
            <button class="portal-account-button" type="button" @click="portalMenuOpen = !portalMenuOpen">
              <span class="portal-avatar">{{ portalUser.name.slice(0, 1) }}</span>{{ portalUser.name }}
            </button>
            <div v-if="portalMenuOpen" class="portal-account-menu">
              <button type="button" @click="openPortalKeys">API Key 管理</button>
              <button type="button" @click="leavePortalDemo">退出登录</button>
            </div>
          </template>
        </div>
      </div>
    </section>

    <header v-if="portalUser" class="portal-topbar">
      <a class="portal-topbar-brand" href="#" aria-label="AIDefender 搜索首页" @click.prevent="activePortalPage = 'home'">
        <img src="/nkamg-logo.png" alt="" /><span>NKAMG-AIDefender</span>
      </a>
      <div class="portal-topbar-actions">
        <button class="portal-theme-toggle" type="button" :aria-pressed="portalTheme === 'light'" :aria-label="portalTheme === 'dark' ? '切换浅色主题' : '切换深色主题'" :title="portalTheme === 'dark' ? '切换浅色主题' : '切换深色主题'" @click="togglePortalTheme"><span aria-hidden="true">{{ portalTheme === 'dark' ? '☼' : '◐' }}</span></button>
        <PlatformMessages v-if="portalSession" :key="portalSession.user.id" :session="portalSession" />
        <button type="button" title="社区讨论" aria-label="社区讨论" @click="activePortalPage = 'community'"><el-icon aria-hidden="true"><ChatDotRound /></el-icon></button>
        <button type="button" title="API 使用说明" aria-label="API 使用说明" @click="activePortalPage = 'api-docs'"><el-icon aria-hidden="true"><Document /></el-icon></button>
        <button class="portal-topbar-user" type="button" aria-label="账号菜单" :aria-expanded="portalMenuOpen" @click="portalMenuOpen = !portalMenuOpen"><span>{{ portalUser.name.slice(0, 1) }}</span>{{ portalUser.name }}</button>
        <div v-if="portalMenuOpen" class="portal-account-menu"><button type="button" @click="openPersonalPage('profile')">个人资料</button><button type="button" @click="openPersonalPage('comments')">我的评论</button><button type="button" @click="openPortalKeys">API Key 管理</button><button type="button" @click="leavePortalDemo">退出登录</button></div>
      </div>
    </header>

    <p v-if="portalSessionNotice" class="portal-inline-note" role="alert">{{ portalSessionNotice }}</p>
    <aside v-if="portalUser" class="portal-sidebar" :class="{ expanded: sidebarExpanded }" @mouseenter="sidebarExpanded = true" @mouseleave="sidebarExpanded = false">
      <div class="portal-sidebar-role"><span>{{ portalRoleLabel.slice(0, 1) }}</span><b>{{ portalRoleLabel }}</b></div>
      <div class="portal-sidebar-group">
        <button type="button" :class="{ active: activePortalPage === 'home' }" @click="activePortalPage = 'home'" aria-label="威胁搜索"><el-icon class="portal-nav-icon" aria-hidden="true"><Search /></el-icon><span>威胁搜索</span></button>
        <button type="button" :class="{ active: activePortalPage === 'tasks' }" @click="activePortalPage = 'tasks'" aria-label="任务中心"><el-icon class="portal-nav-icon" aria-hidden="true"><List /></el-icon><span>任务中心</span></button>
      </div>
      <div class="portal-sidebar-label">工作区</div>
      <div class="portal-sidebar-group">
        <button type="button" :class="{ active: activePortalPage === 'community' }" @click="activePortalPage = 'community'" aria-label="社区讨论"><el-icon class="portal-nav-icon" aria-hidden="true"><ChatDotRound /></el-icon><span>社区讨论</span></button>
        <button type="button" :class="{ active: activePortalPage === 'api-keys' }" @click="openPortalKeys" aria-label="API Key 与用量"><el-icon class="portal-nav-icon" aria-hidden="true"><Key /></el-icon><span>API Key 与用量</span></button>
        <button type="button" :class="{ active: activePortalPage === 'api-docs' }" @click="activePortalPage = 'api-docs'" aria-label="API 使用说明"><el-icon class="portal-nav-icon" aria-hidden="true"><Document /></el-icon><span>API 使用说明</span></button>
      </div>
      <div v-if="portalRole === 'admin'" class="portal-sidebar-label">管理</div>
      <div v-if="portalRole === 'admin'" class="portal-sidebar-group"><button type="button" :class="{ active: activePortalPage === 'admin' }" @click="activePortalPage = 'admin'" aria-label="平台管理"><el-icon class="portal-nav-icon" aria-hidden="true"><Setting /></el-icon><span>平台管理</span></button></div>
    </aside>

    <AiAssistant v-if="portalUser && portalCanSeeAi" v-model:open="aiAssistantOpen" :sample-sha="aiSampleSha" :csrf-token="portalSession?.csrf_token || ''" @clear-sample="aiSampleSha = ''" />

    <section v-if="portalUser && activePortalPage === 'sample-report'" class="portal-search-dashboard sample-report-page">
      <button class="sample-report-back" type="button" @click="returnToSearch">← 返回搜索结果</button>
      <div v-if="sampleDetailLoading" class="sample-report-load-state" role="status"><i class="sample-report-spinner" aria-hidden="true"></i>正在读取样本摘要…</div>
      <div v-if="sampleDetailMessage" class="sample-report-load-state is-error" role="alert">{{ sampleDetailMessage }}<button type="button" @click="openSampleReport(sampleDetail.sample.sha256, { updateHistory: false })">重试摘要</button></div>
      <template v-if="sampleDetail">
        <header class="sample-report-header">
          <div class="sample-detection-ring" :style="vendorRingStyle" :aria-label="`安全厂商检出 ${sampleReportStats.malicious ?? '未知'}，总数 ${vendorTotal}`"><div><strong>{{ sampleReportStats.malicious ?? '—' }}</strong><span>/ {{ vendorTotal }}</span></div></div>
          <div class="sample-report-identity">
            <h1>{{ sampleDetail.sample.names?.slice(-1)[0] || '样本分析报告' }}</h1>
            <code>{{ sampleDetail.sample.sha256 }}</code>
            <p>{{ sampleDetail.sample.file_type || '文件类型待读取' }}<template v-if="sampleDetail.sample.file_size != null"> · {{ formatNumber(sampleDetail.sample.file_size) }} bytes</template></p>
          </div>
          <button v-if="portalCanSeeAi" class="portal-primary-button sample-ai-button" type="button" @click="openAiAssistant(sampleDetail.sample.sha256)">✦ 询问助手</button>
          <div class="sample-report-verdict"><span>安全厂商检测</span><small>检出 {{ sampleReportStats.malicious ?? '—' }} · 可疑 {{ sampleReportStats.suspicious ?? '—' }} · 未检出 {{ sampleReportStats.undetected ?? '—' }}</small></div>
        </header>
        <nav class="sample-report-tabs" aria-label="样本报告栏目"><button v-for="tab in sampleReportTabs" :key="tab.key" type="button" :class="{ active: activeSampleReportTab === tab.key }" @click="selectSampleReportTab(tab.key)">{{ tab.label }}<span v-if="tab.key === 'community' && sampleCommunityTotal !== null" class="sample-tab-count">{{ sampleCommunityTotal }}</span></button></nav>
        <section v-if="activeSampleReportTab === 'detection'" class="sample-report-panel">
          <h2>安全厂商检测结果</h2>
          <p v-if="fileAttributes.popular_threat_classification?.suggested_threat_label" class="sample-threat-label">{{ fileAttributes.popular_threat_classification.suggested_threat_label }}</p>
          <SampleReportStatus :report="fileReport" label="检测报告" @load="loadReport('file')" />
          <p v-if="!sampleDetailLoading && !sampleDetailMessage && (!fileReport || fileReport.load_state === 'loaded') && !vendorFindings.length" class="sample-detail-note">当前记录没有逐家安全厂商的检测结果。</p>
          <div class="sample-vendor-heading"><span>检测引擎</span><span>结果</span><span>检测引擎</span><span>结果</span></div>
          <div class="sample-vendor-list">
            <div v-for="finding in vendorFindings" :key="finding.engine">
              <b>{{ finding.engine }}</b><span :class="finding.category"><i class="sample-finding-icon" aria-hidden="true">{{ ['malicious', 'suspicious'].includes(finding.category) ? '!' : ['undetected', 'harmless'].includes(finding.category) ? '✓' : '–' }}</i><strong>{{ finding.result || finding.status }}</strong></span>
            </div>
          </div>
          <h3>样本标签</h3><div class="sample-report-tags"><span v-for="tag in sampleDetail.sample.tags || []" :key="tag">{{ tag }}</span><span v-if="!sampleDetail.sample.tags?.length">暂无标签</span></div>
          <section v-if="sandboxVerdicts.length" class="sample-property-section">
            <h3>沙箱判定（VirusTotal 归档） <span class="sample-section-count">{{ sandboxVerdicts.length }}</span></h3>
            <div class="sample-pe-table-wrap" tabindex="0" aria-label="沙箱判定，可横向滚动">
              <table class="sample-pe-table">
                <thead><tr><th>沙箱</th><th>判定</th><th>分类</th><th>威胁名称</th><th>置信值</th></tr></thead>
                <tbody><tr v-for="(verdict, index) in sandboxVerdicts" :key="index">
                  <td>{{ verdict.name }}</td><td>{{ verdict.category || '—' }}</td>
                  <td>{{ verdict.classification || '—' }}</td><td>{{ verdict.malwareNames || '—' }}</td>
                  <td>{{ verdict.confidence ?? '—' }}</td>
                </tr></tbody>
              </table>
            </div>
          </section>
          <section v-if="sampleAlertGroups.length" class="sample-property-section">
            <h3>规则告警（VirusTotal 归档）</h3>
            <details v-for="group in sampleAlertGroups" :key="group.label" class="sample-pe-import">
              <summary>{{ group.label }} <span>{{ group.alerts.length }} 条</span></summary>
              <div class="sample-pe-table-wrap" tabindex="0" :aria-label="group.label + ' 告警，可横向滚动'">
                <table class="sample-pe-table">
                  <thead><tr><th>规则</th><th>来源</th><th>级别</th><th>说明</th></tr></thead>
                  <tbody><tr v-for="(alert, index) in group.alerts" :key="index">
                    <td>{{ alert.title }}</td><td>{{ alert.source || '—' }}</td>
                    <td>{{ alert.severity || '—' }}</td><td>{{ alert.description || '—' }}</td>
                  </tr></tbody>
                </table>
              </div>
            </details>
          </section>
        </section>
        <section v-else-if="activeSampleReportTab === 'details'" class="sample-report-panel">
          <SampleReportStatus :report="fileReport" label="文件报告" @load="loadReport('file')" />
          <p class="sample-detail-note">此处整理展示常用文件字段。完整报告正文可在“行为分析与原始报告”中展开查看。</p>
          <section v-for="section in samplePropertySections" :key="section.title" class="sample-property-section">
            <h2>{{ section.title }}</h2>
            <dl class="sample-report-properties">
              <template v-for="item in section.items" :key="item.label">
                <dt>{{ item.label }}</dt>
                <dd :class="{ 'is-fingerprint': section.title === '文件指纹' }">{{ item.value }}</dd>
              </template>
            </dl>
          </section>
          <section v-if="sampleNames.length" class="sample-property-section">
            <h2>文件名称 <span class="sample-section-count">{{ sampleNames.length }}</span></h2>
            <ul class="sample-name-list"><li v-for="name in sampleNames" :key="name">{{ name }}</li></ul>
          </section>
          <section v-if="peSections.length" class="sample-property-section">
            <h2>PE 节表 <span class="sample-section-count">{{ peSections.length }}</span></h2>
            <div class="sample-pe-table-wrap" tabindex="0" aria-label="PE 节表，可横向滚动">
              <table class="sample-pe-table">
                <thead><tr><th>名称</th><th>虚拟地址</th><th>虚拟大小</th><th>原始大小</th><th>熵</th><th>权限</th><th>MD5</th><th>Chi²</th></tr></thead>
                <tbody><tr v-for="(section, index) in peSections" :key="index">
                  <td>{{ section.name ?? '—' }}</td><td>{{ section.virtual_address ?? '—' }}</td><td>{{ section.virtual_size ?? '—' }}</td><td>{{ section.raw_size ?? '—' }}</td><td>{{ section.entropy ?? '—' }}</td><td>{{ section.flags ?? '—' }}</td><td><code>{{ section.md5 ?? '—' }}</code></td><td>{{ section.chi2 ?? '—' }}</td>
                </tr></tbody>
              </table>
            </div>
          </section>
          <section v-if="peImports.length" class="sample-property-section">
            <h2>导入库 <span class="sample-section-count">{{ peImports.length }}</span></h2>
            <details v-for="(library, index) in peImports" :key="index" class="sample-pe-import">
              <summary>{{ library.library_name || '未提供库名' }} <span v-if="Array.isArray(library.imported_functions)">{{ library.imported_functions.length }} 个函数</span></summary>
              <ul v-if="library.imported_functions?.length" class="sample-name-list"><li v-for="(name, functionIndex) in library.imported_functions" :key="functionIndex"><code>{{ name }}</code></li></ul>
              <p v-else class="sample-detail-note">报告未提供导入函数。</p>
            </details>
          </section>
          <section v-if="peResourceTypes.length || peResources.length" class="sample-property-section">
            <h2>PE 资源</h2>
            <dl v-if="peResourceTypes.length" class="sample-report-properties"><template v-for="item in peResourceTypes" :key="item.type"><dt>{{ item.type }}</dt><dd>{{ item.count }}</dd></template></dl>
            <details v-if="peResources.length" class="sample-pe-import">
              <summary>资源明细 <span>{{ peResources.length }} 条</span></summary>
              <div class="sample-pe-table-wrap" tabindex="0" aria-label="PE 资源明细，可横向滚动">
                <table class="sample-pe-table">
                  <thead><tr><th>资源类型</th><th>语言</th><th>文件类型</th><th>熵</th><th>Chi²</th><th>SHA256</th></tr></thead>
                  <tbody><tr v-for="(resource, index) in peResources" :key="index"><td>{{ resource.type ?? '—' }}</td><td>{{ resource.lang ?? '—' }}</td><td>{{ resource.filetype ?? '—' }}</td><td>{{ resource.entropy ?? '—' }}</td><td>{{ resource.chi2 ?? '—' }}</td><td><code>{{ resource.sha256 ?? '—' }}</code></td></tr></tbody>
                </table>
              </div>
            </details>
          </section>
        </section>
        <section v-else-if="activeSampleReportTab === 'relations'" class="sample-report-panel">
          <SampleRelations :key="sampleDetail.sample.sha256" :iocs="sampleDetail.sample.iocs" :report="behaviorReport" :file-report="fileReport" @load="loadReport('behavior')" @load-file="loadReport('file')" />
        </section>
        <section v-else-if="activeSampleReportTab === 'community'" class="sample-report-panel">
          <SampleCommunity :key="sampleDetail.sample.sha256" :sha256="sampleDetail.sample.sha256" :csrf-token="portalSession?.csrf_token || ''" @total="sampleCommunityTotal = $event" />
        </section>
        <section v-else-if="activeSampleReportTab === 'behavior'" class="sample-report-panel">
          <h2>行为分析与原始报告</h2>
          <p class="sample-detail-note">行为摘要按常见字段整理。各报告原始 JSON 可在下方对应报告卡片中展开查看。</p>
          <div class="sample-report-list">
            <article v-for="report in sampleDetail.reports" :key="report.report_type" class="sample-report-card">
              <div><h3>{{ reportTypeLabel(report.report_type) }}</h3><span v-if="report.file_size">{{ formatNumber(report.file_size) }} bytes</span></div>
              <SampleReportStatus :report="report" :label="reportTypeLabel(report.report_type)" @load="loadReport(report.report_type)" />
              <details v-if="report.load_state === 'loaded'"><summary>查看报告正文</summary><pre>{{ formatReport(report.raw_content) }}</pre></details>
            </article>
          </div>
          <section v-if="behaviorEvidenceSections.length" class="sample-detail-behavior"><h3>行为摘要与进程树</h3><div class="sample-behavior-sections"><details v-for="(section, index) in behaviorEvidenceSections" :key="section.label" :open="index === 0"><summary>{{ section.label }} <span>{{ section.events.length }} 条</span></summary><ol><li v-for="(event, eventIndex) in section.events" :key="eventIndex">{{ behaviorEvidenceLabel(event) }}</li></ol></details></div></section>
          <section v-if="sampleAttackSources.length" class="sample-detail-attack">
            <h3>ATT&CK 战术与技术</h3>
            <div class="sample-behavior-sections">
              <details v-for="source in sampleAttackSources" :key="source.name">
                <summary>{{ source.name }} <span>{{ source.tactics.length }} 项战术</span></summary>
                <section v-for="(tactic, index) in source.tactics" :key="index">
                  <h4>{{ tactic.id }} {{ tactic.name }}</h4>
                  <div class="sample-detail-attack-list">
                    <span v-for="(technique, index) in tactic.techniques" :key="index"><b>{{ technique.id }}</b> {{ technique.name }}</span>
                  </div>
                </section>
              </details>
            </div>
          </section>
          <section v-else-if="sampleDetail.sample.attack?.length" class="sample-detail-attack"><h3>ATT&CK 技术</h3><div class="sample-detail-attack-list"><span v-for="technique in sampleDetail.sample.attack" :key="technique.id"><b>{{ technique.id }}</b> {{ technique.name || '报告未提供名称' }}</span></div></section>
        </section>
      </template>
      <section v-else-if="communityOnlyMode" class="sample-report-panel sample-community-only">
        <h1>样本社区</h1>
        <p>当前账号可以查看并参与此样本讨论，完整样本报告需要公共溯源权限。</p>
        <SampleCommunity :key="communitySampleSha" :sha256="communitySampleSha" :csrf-token="portalSession?.csrf_token || ''" />
      </section>
    </section>

    <section v-if="portalUser && activePortalPage === 'home' && !portalAnalysisVisible" class="portal-search-dashboard">
      <div class="portal-search-intro">
        <svg class="portal-wave" viewBox="0 0 640 140" preserveAspectRatio="none" aria-hidden="true">
          <defs>
            <linearGradient id="signal" x2="100%" y2="0%">
              <stop stop-color="#6b8fff" stop-opacity="0" />
              <stop offset=".36" stop-color="#759aff" stop-opacity=".48" />
              <stop offset=".68" stop-color="#53cdd1" stop-opacity=".38" />
              <stop offset="1" stop-color="#637aff" stop-opacity="0" />
            </linearGradient>
          </defs>
          <path v-for="i in 20" :key="i" :d="`M0 ${52+i*3} C150 ${145-i*6} 182 ${-45+i*6} 320 72 S490 ${-15+i*8} 640 60`"
            fill="none" stroke="url(#signal)" stroke-width=".85" />
        </svg>
        <div class="portal-welcome"><span class="eyebrow">NKAMG · 南开大学反病毒实验室</span><h1>威胁情报搜索</h1><p>{{ portalRole === 'user' ? '查询样本、URL 和 SHA256，或选择文件进行检测。' : '搜索威胁线索，查看样本情报与联合检测结果。' }}</p></div>
        <div class="portal-engine-status"><span :class="{ 'is-ready': modelService.ready }"><i></i>{{ checkingModels ? '正在检查模型服务' : serviceStatus(modelService) }}</span><small>33 个文件模型 · {{ urlDgaModelCount }} 个 URL 模型</small></div>
      </div>
      <form class="portal-search-box" :class="{ 'is-dragging': searchDragDepth > 0 }" role="search" @submit.prevent="submitPortalSearch"
        @dragenter.prevent="searchDragDepth++" @dragover.prevent @dragleave.prevent="searchDragDepth = Math.max(0, searchDragDepth - 1)" @drop.prevent="dropSearchFiles">
        <el-icon><Search /></el-icon><input ref="portalSearchInput" v-model="portalSearchQuery" type="search" :placeholder="portalRole === 'user' ? '搜索样本、URL 或 SHA256' : '搜索 SHA256、文件名、URL、域名、IP、CVE、ATT&CK 或威胁线索'" aria-label="威胁搜索" @input="clearPortalSearchResult" />
        <button v-if="portalRole !== 'user'" class="portal-search-filters" type="button" aria-label="打开组合搜索条件" @click="searchBuilderOpen = !searchBuilderOpen">☷</button>
        <details v-if="portalCanBatch" ref="searchUploadMenu" class="portal-search-upload"
          @keydown.esc.stop="closeSearchUploadMenu(true)" @focusout="leaveSearchUploadMenu">
          <summary class="portal-file-search" aria-label="上传文件或文件夹">上传</summary>
          <div class="portal-search-upload-options">
            <button type="button" @click="chooseSearchUpload('files')">选择文件</button>
            <button type="button" @click="chooseSearchUpload('folder')">选择文件夹</button>
          </div>
        </details>
        <button v-else type="button" class="portal-file-search" @click="selectSearchFile">选择文件</button>
        <button type="submit" class="portal-submit-search" :disabled="portalSearchLoading">{{ portalDetectedQueryType.key === 'url' ? 'URL DGA 检测' : '搜索' }}</button>
      </form>
      <p v-if="searchDragDepth > 0" class="portal-drop-hint" role="status">{{ portalCanBatch ? '松开以选择文件或文件夹' : '松开以检测单个文件' }}</p>
      <BatchDetection v-if="portalCanBatch" ref="searchBatchUpload" :key="portalSession.user.id" mode="upload"
        :api="apiService" :base-url="apiBaseUrl" :csrf-token="portalSession.csrf_token" :max-size="maxUploadSize"
        @open-batch="openBatchTasks" @single-file="uploadFile" />
      <div v-if="portalSearchQuery.trim()" class="portal-search-detection" aria-live="polite"><span>自动识别</span><strong>{{ portalDetectedQueryType.label }}</strong></div>
      <button v-if="portalCanTrace && portalDetectedQueryType.key === 'url'" class="portal-link-button" type="button" @click="submitPortalSearch({ lookupUrl: true })">查询 URL 情报</button>
      <button v-if="portalCanTrace && portalDetectedQueryType.key === 'domain'" class="portal-link-button" type="button" @click="detectPortalUrl(portalSearchQuery.trim())">URL DGA 检测</button>
      <div v-if="portalRole !== 'user' && searchBuilderOpen" class="portal-search-builder"><label>时间范围<select v-model="portalFilters.time"><option>任意时间</option><option>最近 7 天</option><option>最近 30 天</option><option>最近一年</option></select></label><label>威胁判定<select v-model="portalFilters.verdict"><option>全部判定</option><option>恶意</option><option>可疑</option><option>良性</option></select></label><label>数据类型<select v-model="portalFilters.source"><option>全部来源</option><option>样本报告</option><option>URL 情报</option><option>社区线索</option></select></label><button type="button" @click="submitPortalSearch">应用条件</button></div>
      <p v-if="portalSearchMessage" class="portal-search-message" role="status">{{ portalSearchMessage }}</p>

      <div class="portal-metrics-strip" aria-label="情报库规模">
        <article><span>恶意样本</span><strong>{{ stats.samples?.malicious_total != null ? formatNumber(stats.samples.malicious_total) : '—' }}</strong></article>
        <article><span>白样本</span><strong>{{ stats.samples?.benign_total != null ? formatNumber(stats.samples.benign_total) : '—' }}</strong></article>
        <article><span>域名情报</span><strong>{{ stats.domains?.total != null ? formatNumber(stats.domains.total) : '—' }}</strong></article>
      </div>
      <section class="portal-home-insights" aria-label="情报趋势与分布">
        <header class="portal-insights-heading">
          <h2>情报动态</h2>
          <div class="portal-insights-modes" role="group" aria-label="情报数据类型">
            <button type="button" :aria-pressed="portalDataMode === 'samples'" @click="portalDataMode = 'samples'">样本情报</button>
            <button type="button" :aria-pressed="portalDataMode === 'domains'" @click="portalDataMode = 'domains'">URL 情报</button>
          </div>
        </header>
        <LibraryInsights :stats="stats" :mode="portalDataMode" :theme="portalTheme" embedded @refresh="loadStats" />
      </section>
      <div class="portal-home-columns"><article class="portal-home-panel"><div class="portal-panel-heading"><div><h3>最近查询与检测</h3></div><button type="button" @click="activePortalPage = 'tasks'">查看个人记录 →</button></div>
        <p v-if="portalTasksError || portalDetectionError" class="portal-auth-error" role="alert">{{ portalTasksError || portalDetectionError }}<button type="button" class="portal-account-button" @click="refreshHomeTasks">重试</button></p>
        <p v-if="portalTasksLoading || portalDetectionLoading" class="portal-task-empty" role="status">正在读取最近记录…</p>
        <div v-else-if="homeTaskRows.length" class="portal-home-task-list">
          <article v-for="task in homeTaskRows" :key="`${task.kind}-${task.task_id || task.id}`" class="portal-home-task-row">
            <div class="portal-home-task-identity"><strong :title="task.filename || task.subject">{{ task.kind === 'detection' ? task.filename || task.sha256 : task.subject }}</strong><small>{{ task.kind === 'detection' ? '文件检测' : '情报搜索' }} · {{ formatTaskTime(task.created_at, task.kind) }}</small></div>
            <span class="portal-task-status" :class="`status-${task.status}`"><i></i>{{ detectionStatusLabel(task.status) }}</span>
            <button type="button" :disabled="loading" @click="task.kind === 'detection' ? openDetectionTask(task) : reopenTaskSearch(task)">{{ task.kind === 'detection' ? '查看报告' : '重新查询' }} →</button>
          </article>
        </div>
        <p v-else-if="!portalTasksError && !portalDetectionError" class="portal-task-empty">暂无记录，从上方开始一次查询或检测。</p>
      </article>
        <aside class="portal-home-panel portal-quick-panel">
          <h3>常用入口</h3>
          <button type="button" @click="openPortalKeys"><el-icon aria-hidden="true"><Key /></el-icon><span><b>API Key 与用量</b><small>查看专属 Key 和当前接入状态</small></span><strong aria-hidden="true">›</strong></button>
          <button type="button" @click="activePortalPage = 'api-docs'"><el-icon aria-hidden="true"><Document /></el-icon><span><b>API 使用说明</b><small>接口用途、权限与请求示例</small></span><strong aria-hidden="true">›</strong></button>
          <button type="button" @click="activePortalPage = 'community'"><el-icon aria-hidden="true"><ChatDotRound /></el-icon><span><b>样本社区</b><small>讨论威胁线索与分析证据</small></span><strong aria-hidden="true">›</strong></button>
          <button v-if="portalRole === 'admin'" type="button" @click="activePortalPage = 'admin'"><el-icon aria-hidden="true"><Setting /></el-icon><span><b>平台管理</b><small>管理账号、角色与平台权限</small></span><strong aria-hidden="true">›</strong></button>
        </aside></div>
      <section v-if="portalRole === 'admin'" class="portal-admin-statistics" aria-label="管理员检测统计">
        <h2 class="portal-analytics-title">检测统计</h2>
        <DetectionStats ref="detectionStatsPanel" :api="apiService" :base-url="apiBaseUrl" :theme="portalTheme" />
      </section>
      <AptSampleBrowser v-if="portalRole === 'advanced' && portalSession?.user.capabilities?.includes('download.sample')" @open-sample="openSampleReport($event)" />
    </section>



    <section v-if="activePortalPage === 'api-keys'" class="portal-keys-page">
      <header class="portal-keys-heading">
        <div>
          <button class="portal-back-button" type="button" @click="activePortalPage = 'home'">← 返回检测工作台</button>
          <h2>API Key 与用量</h2>
        </div>
        <button type="button" class="portal-account-button" @click="activePortalPage = 'api-docs'">
          <el-icon aria-hidden="true"><Document /></el-icon> API 使用说明
        </button>
      </header>
      <article v-if="portalSession" class="portal-key-card" :aria-busy="portalOwnKeyBusy">
        <header class="portal-key-card-heading">
          <h3>专属访问密钥</h3>
          <span v-if="portalOwnKey" class="portal-key-status" :class="{ 'is-disabled': portalOwnKey.status !== 'active' }">{{ portalOwnKey.status === 'active' ? '● 已启用' : '● 已停用' }}</span>
        </header>
        <div class="portal-key-card-body">
        <p v-if="portalOwnKeyBusy && !portalOwnKey" role="status">正在读取 Key 信息…</p>
        <template v-if="portalOwnKey">
          <div class="portal-key-value"><code>{{ portalOwnKeyPlaintext || `${portalOwnKey.key_prefix}••••••••` }}</code>
          <div class="portal-real-key-actions">
            <button class="portal-account-button" type="button" :disabled="portalOwnKeyBusy || portalOwnKey.status !== 'active'" @click="togglePortalOwnKey">{{ portalOwnKeyPlaintext ? '隐藏 Key' : '显示完整 Key' }}</button>
            <button v-if="portalOwnKeyPlaintext" class="portal-account-button" type="button" @click="copyPortalOwnKey">复制 Key</button>
          </div></div>
          <p class="portal-inline-note">请妥善保管 Key。完整 Key 会在 60 秒后或离开页面时隐藏。</p>
          <dl class="portal-key-scope">
            <div><dt>所属账号</dt><dd>{{ portalSession.user.email }}</dd></div>
            <div><dt>账号角色</dt><dd>{{ portalRoleLabel }}</dd></div>
            <div><dt>创建时间</dt><dd>{{ formatPortalKeyTime(portalOwnKey.created_at) }}</dd></div>
            <div><dt>最近调用</dt><dd>{{ portalOwnKey.last_used_at ? formatPortalKeyTime(portalOwnKey.last_used_at) : '暂无调用记录' }}</dd></div>
          </dl>
        </template>
        <p v-if="portalOwnKeyError" class="portal-auth-error" role="alert">{{ portalOwnKeyError }}</p>
        <button v-if="portalOwnKeyError && !portalOwnKey" class="portal-account-button" type="button" :disabled="portalOwnKeyBusy" @click="loadPortalOwnKey">重新读取</button>
        <p v-if="portalOwnKeyNotice" class="portal-inline-note" role="status">{{ portalOwnKeyNotice }}</p>
        </div>
      </article>
      <article v-if="portalSession" class="portal-key-card" :aria-busy="portalApiUsageBusy">
        <header class="portal-key-card-heading">
          <h3>API 样本配额</h3>
          <button class="portal-account-button" type="button" :disabled="portalApiUsageBusy" @click="loadPortalApiUsage">{{ portalApiUsageBusy ? '正在刷新…' : '刷新用量' }}</button>
        </header>
        <div class="portal-key-card-body">
          <p v-if="portalApiUsageError" class="portal-auth-error" role="alert">{{ portalApiUsageError }}</p>
          <p v-else-if="!portalApiUsage" class="portal-inline-note" role="status">{{ portalApiUsageBusy ? '正在读取 API 配额…' : '等待刷新 API 配额。' }}</p>
          <template v-else>
            <div class="portal-key-metrics">
              <div v-for="metric in portalQuotaMetrics" :key="metric.label">
                <span>{{ metric.label }}</span>
                <div class="portal-key-metric-value">
                  <strong>{{ formatNumber(metric.used) }}</strong>
                  <small>/ {{ quotaText(metric.limit) }} 样本</small>
                </div>
                <progress v-if="metric.limit > 0" :value="metric.used" :max="metric.limit" :aria-label="metric.label"></progress>
                <small>剩余 {{ quotaText(metric.remaining) }} · {{ metric.note }}</small>
              </div>
            </div>
            <p v-if="!portalApiUsage.enabled || !portalApiUsage.capability_allowed" class="portal-inline-note">当前账号的 API 文件检测未启用。</p>
          </template>
          <p class="portal-inline-note">单文件和批量上传共用额度，按 v2 Key 成功接收的样本数计。重试沿用原回执，进度查询单独限频。</p>
        </div>
      </article>
      <article v-if="portalSession && portalApiUsage && !portalApiUsageError" class="portal-key-card">
        <header class="portal-key-card-heading"><h3>最近 30 天用量</h3><span class="portal-chart-legend"><i></i> 接收样本 · 北京时间</span></header>
        <div class="portal-key-card-body">
          <template v-if="portalUsageHistory.length">
            <div class="portal-chart-summary">
              <span>期间合计 <strong>{{ formatNumber(portalUsageHistory.reduce((total, day) => total + day.used, 0)) }}</strong> 个样本</span>
              <span>{{ portalChartDay.date }} · {{ formatNumber(portalChartDay.used) }} 个样本</span>
            </div>
            <svg class="portal-usage-chart" viewBox="0 0 960 230" preserveAspectRatio="none"
              role="img" aria-label="本人最近30天按日成功接收样本数量折线图">
              <g class="portal-chart-grid">
                <line v-for="tick in portalChartTicks" :key="tick.value" x1="52" :y1="tick.y" x2="946" :y2="tick.y" />
              </g>
              <g class="portal-chart-axis">
                <text x="44" :y="portalChartTicks[0].y + 4" text-anchor="end">{{ portalChartPeak }}</text>
                <text x="44" :y="portalChartTicks[1].y + 4" text-anchor="end">{{ Math.round(portalChartPeak / 2) }}</text>
                <text x="44" :y="portalChartTicks[2].y + 4" text-anchor="end">0</text>
                <text x="52" y="220">{{ portalUsageHistory[0].date }}</text>
                <text x="499" y="220" text-anchor="middle">{{ portalUsageHistory[14].date }}</text>
                <text x="946" y="220" text-anchor="end">{{ portalUsageHistory.at(-1).date }}</text>
              </g>
              <polyline class="portal-usage-line" :points="portalUsagePolyline" />
              <circle v-for="point in portalChartPoints" :key="point.date"
                :cx="point.x" :cy="point.y" :r="portalChartDay.date === point.date ? 5 : 3"
                :class="{ 'is-active': portalChartDay.date === point.date }" tabindex="0"
                :aria-label="`${point.date} 接收 ${point.used} 个样本`"
                @mouseenter="hoveredPortalUsageDate = point.date"
                @focus="hoveredPortalUsageDate = point.date"
                @click="hoveredPortalUsageDate = point.date" />
            </svg>
          </template>
          <p v-else class="portal-inline-note">当前服务暂未提供按日用量。</p>
        </div>
      </article>
      <details v-if="portalSession" class="portal-key-card portal-key-access">
        <summary class="portal-key-card-heading"><span>账号权限</span><span class="portal-key-permission-count">{{ portalSession.user.capabilities?.length || 0 }} 项</span></summary>
        <div class="portal-key-card-body portal-key-capabilities">
          <code v-for="capability in portalSession.user.capabilities || []" :key="capability">{{ capability }}</code>
          <span v-if="!portalSession.user.capabilities?.length">当前账号尚未分配权限。</span>
        </div>
      </details>
      <p v-if="!portalSession" class="portal-inline-note">登录后可查看本人专属 Key。</p>
    </section>

    <section v-show="!portalUser" class="workbench">
      <nav class="workbench-tabs" aria-label="检测类型">
        <button id="tool-tab-file" class="workbench-tab" :class="{ 'is-active': activeToolTab === 'file' }" type="button" :aria-selected="activeToolTab === 'file'" @click="activeToolTab = 'file'">FILE</button>
        <button v-if="!portalUser" id="tool-tab-url" class="workbench-tab" :class="{ 'is-active': activeToolTab === 'url' }" type="button" :aria-selected="activeToolTab === 'url'" @click="activeToolTab = 'url'">URL</button>
        <button v-if="!portalUser" id="tool-tab-search" class="workbench-tab" :class="{ 'is-active': activeToolTab === 'search' }" type="button" :aria-selected="activeToolTab === 'search'" @click="activeToolTab = 'search'">SHA256</button>
        <a class="workbench-tab github-shortcut" href="https://github.com/nkiszhi/NKAMG-AIDefender" target="_blank" rel="noopener noreferrer" aria-label="打开 NKAMG-AIDefender GitHub 代码仓库（新窗口）" title="GitHub 代码仓库">
          <svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path fill="currentColor" d="M12 .9a11.1 11.1 0 0 0-3.51 21.63c.56.1.76-.24.76-.54v-2.08c-3.1.68-3.76-1.32-3.76-1.32-.5-1.3-1.24-1.65-1.24-1.65-1.01-.69.08-.68.08-.68 1.12.08 1.71 1.15 1.71 1.15 1 .1.98 2.02 3.32 1.47.1-.72.39-1.22.7-1.5-2.48-.28-5.1-1.24-5.1-5.5 0-1.22.44-2.21 1.15-2.99-.12-.28-.5-1.42.11-2.96 0 0 .94-.3 3.05 1.14a10.6 10.6 0 0 1 5.55 0c2.12-1.44 3.05-1.14 3.05-1.14.61 1.54.23 2.68.11 2.96.72.78 1.15 1.77 1.15 2.99 0 4.27-2.62 5.21-5.12 5.49.4.34.75 1.02.75 2.06v3.06c0 .3.2.65.77.54A11.1 11.1 0 0 0 12 .9Z"/></svg>
        </a>
      </nav>
      <div class="tool-panels">
        <div v-show="activeToolTab === 'file'" class="tool-panel">
          <div class="upload-zone" @drop="handleDrop" @dragover.prevent>
            <input ref="fileInput" class="hidden-input" type="file" @change="handleFileChange" />
            <div class="panel-feature-mark" aria-hidden="true"><el-icon class="upload-icon"><UploadFilled /></el-icon></div>
            <div class="eyebrow">STATIC FILE ANALYSIS</div>
            <div class="upload-title">上传样本，开始安全分析</div>
            <div class="upload-subtitle">选择或拖入 PE 文件，查看检测结果。</div>
            <div class="upload-actions">
              <el-button type="primary" :loading="loading" @click="selectFile">选择待检文件</el-button>
              <span>单文件不超过 {{ formatFileSize(maxUploadSize) }}</span>
            </div>
            <div v-if="loading" class="upload-progress" role="status"><span class="pulse-dot"></span>{{ detectionMessage }} · 已等待 {{ elapsedWait }}<span v-if="durationEstimate?.seconds != null"> · 历史平均检测 {{ Math.round(durationEstimate.seconds) }} 秒（含排队，不含上传）</span></div>
            <el-alert v-if="detectionFailure" type="error" :closable="false" show-icon title="分析失败 · Failed" role="alert">
              <p>{{ detectionFailure.detail }}</p>
              <p v-if="detectionFailure.code">错误码：{{ detectionFailure.code }}</p>
              <p>未取得最终联合判定。{{ detectionFailure.retryable === false ? '请勿重复上传此样本；如需复测，请联系管理员。' : '请先检查服务状态。' }}</p>
            </el-alert>
          </div>
        </div>
        <section v-show="activeToolTab === 'url'" class="tool-panel url-panel">
          <div class="url-panel-content">
            <div class="panel-feature-mark url-feature-mark" aria-hidden="true"><svg viewBox="0 0 48 48" fill="none"><path d="M19.5 28.5l-3 3a7 7 0 0 1-9.9-9.9l8-8a7 7 0 0 1 9.9 0"/><path d="M28.5 19.5l3-3a7 7 0 0 1 9.9 9.9l-8 8a7 7 0 0 1-9.9 0"/><path d="M17 31l14-14"/></svg></div>
            <h2>URL DGA 检测</h2>
            <p>分析 URL 主机名的 DGA 特征，不会访问网站或跟随跳转。</p>
            <form class="guest-url-search" @submit.prevent="detectPortalUrl(guestUrlQuery.trim())">
              <input v-model.trim="guestUrlQuery" type="text" maxlength="2048" autocomplete="url" aria-label="输入要检测的域名或URL" placeholder="请输入要检测的域名或 URL" />
              <button type="submit" :disabled="!guestUrlQuery.trim() || Boolean(portalUrlDetection?.loading)">{{ portalUrlDetection?.loading ? '检测中…' : '开始 URL 检测' }}</button>
            </form>
          </div>
        </section>
        <section v-show="activeToolTab === 'search'" class="tool-panel search-panel">
          <div class="search-panel-content">
            <div class="panel-feature-mark" aria-hidden="true"><el-icon><Search /></el-icon></div>
            <div class="eyebrow">SHA256 LOOKUP</div>
            <h2>精确查询样本库</h2>
            <p>输入文件 SHA256，查询已有样本记录与检测结果。</p>
            <form class="hash-search" @submit.prevent="searchSample">
              <el-icon aria-hidden="true"><Search /></el-icon>
              <input v-model.trim="hashQuery" type="search" maxlength="64" spellcheck="false" placeholder="输入64位SHA256查询" aria-label="SHA256精确查询" />
              <button type="submit" :disabled="searching || !hashQuery">{{ searching ? '查询中' : '查询' }}</button>
            </form>
          </div>
        </section>
      </div>

    </section>

    <section v-if="!portalUser" aria-label="情报库统计">
      <component :is="portalUser ? 'div' : ElCollapse" v-model="modelsOpen" :class="portalUser ? 'portal-home-analytics' : 'models-collapse'">
        <!-- The public SHA256 and URL lookup views go straight to library
             intelligence. Keep the model catalogue on the public FILE view. -->
        <el-collapse-item v-if="!portalUser && activeToolTab === 'file'" name="modelCatalog">
          <template #title>
            <div class="collapse-title"><span>检测引擎 · 33 模型介绍</span><small>模型目录</small></div>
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
        <component :is="portalUser ? 'section' : ElCollapseItem" :name="portalUser ? undefined : 'sampleLibrary'">
          <template v-if="!portalUser" #title>
            <div class="collapse-title"><span>{{ activeToolTab === 'url' ? 'URL 情报' : '样本库' }}</span><small>{{ activeToolTab === 'url' ? '域名规模与来源分布' : '恶意样本与白样本统计' }}</small></div>
          </template>
          <LibraryInsights :stats="stats" :mode="activeToolTab === 'url' ? 'domains' : 'samples'" :theme="portalTheme" @refresh="loadStats" />
        </component>
      </component>
    </section>

    <section v-if="activePortalPage === 'home' && portalAnalysisVisible && (portalUser || (activeToolTab === 'url' && portalUrlDetection))" class="portal-analysis-page">
      <div v-if="!uploadResult" class="portal-analysis-heading"><button class="back-button" type="button" @click="returnToWorkbench">返回工作台</button><h2>{{ portalUrlDetection ? 'URL DGA 检测' : portalSearchActive ? (portalRole === 'user' && portalDetectedQueryType.key === 'hash' ? '样本库查询' : '情报查询') : '样本检测' }}</h2></div>
      <div v-if="loading || portalSearchLoading || portalUrlDetection?.loading" class="portal-analysis-progress" role="status" aria-live="polite">
        <div class="scan-pair">
                  <div class="portal-logo-scanner" aria-hidden="true"><img src="/nkamg-logo.png" alt="" /><span class="portal-logo-scan-line"></span></div>
          <div v-if="loading" class="scan-time" aria-live="off">
            <div><b>{{ clockText((waitNow - waitStartedAt) / 1000) }}</b><span>已等待</span></div>
            <i>/</i>
            <div :title="durationEstimate?.sample_count ? '最近 ' + durationEstimate.sample_count + ' 次成功检测，含排队，不含上传' : '至少需要 5 次成功检测'">
              <b>{{ clockText(durationEstimate?.seconds) }}</b><span>{{ durationEstimate?.similar_size ? '相近大小历史平均' : '历史平均' }}</span>
            </div>
          </div>
        </div>
        <div class="portal-analysis-progress-copy"><strong>{{ portalUrlDetection?.loading ? '正在检测 URL 主机名' : portalSearchLoading ? (portalRole === 'user' && portalDetectedQueryType.key === 'hash' ? '正在查询样本库' : '正在查询情报') : '正在分析样本' }}</strong><p>{{ portalUrlDetection?.query || (portalSearchLoading ? portalSearchQuery : detectionMessage) }}</p></div>
      </div>
      <p v-if="portalUrlDetection?.error" class="portal-analysis-error" role="alert">{{ portalUrlDetection.error }}</p>
      <article v-if="portalUrlDetection?.result" class="portal-query-result">
        <div class="portal-query-result-heading"><div><span class="eyebrow">DGA 综合判定</span><h2>{{ portalUrlDetection.result.hostname }}</h2></div><el-tag :type="urlVerdictTypes[portalUrlDetection.result.verdict]">{{ urlVerdictLabels[portalUrlDetection.result.verdict] }}</el-tag></div>
        <div class="portal-query-value"><span>检测输入</span><code>{{ portalUrlDetection.query }}</code></div>
        <div class="url-result-overview">
          <section class="url-verdict-summary" :class="portalUrlDetection.result.verdict === 1 ? 'is-danger' : portalUrlDetection.result.verdict === 2 ? 'is-warning' : 'is-safe'">
            <div><span>URL 综合判定</span><strong>{{ urlVerdictLabels[portalUrlDetection.result.verdict] }}</strong></div>
            <div class="url-overall-score"><span>模型平均评分</span><b>{{ portalUrlModelSummary.averageScore == null ? '—' : `${portalUrlModelSummary.averageScore} 分` }}</b></div>
            <p>{{ portalUrlDetection.result.verdict === 1 ? '模型集合检测到明显的域名生成算法特征。' : portalUrlDetection.result.verdict === 2 ? '模型集合认为该域名存在可疑的 DGA 特征，建议结合样本和网络行为进一步核查。' : '模型集合未检测到明显的域名生成算法特征。' }}</p>
          </section>
          <section class="url-model-breakdown" aria-label="URL 模型分类统计">
            <header><span>模型分类</span><b>{{ portalUrlModelSummary.total }} 个模型</b></header>
            <div v-for="group in portalUrlModelSummary.groups" :key="group.key" class="url-model-breakdown-row" :class="`is-${group.tone}`">
              <span>{{ group.label }}</span><b>{{ group.count }}/{{ portalUrlModelSummary.total }}</b>
              <div class="url-model-breakdown-track" aria-hidden="true"><i :style="{ width: `${group.percent}%` }"></i></div>
            </div>
          </section>
        </div>
        <p class="portal-inline-note">模型平均评分按各模型返回分数计算，综合判定仍以模型集合结论为准。</p>
        <div class="url-model-grid">
          <article v-for="(row, index) in portalUrlDetection.result.models" :key="row.name || index" class="model-score-card" :class="{ 'is-high': modelScorePercent(row.score) >= 50 }" :style="modelScoreCardStyle(row.score)">
            <div class="model-score-card-head"><span class="model-score-index">{{ String(index + 1).padStart(2, '0') }}</span><h3>{{ row.name || `URL 模型 ${index + 1}` }}</h3><el-tag size="small" :type="urlVerdictTypes[row.verdict]">{{ urlVerdictLabels[row.verdict] || '未取得结果' }}</el-tag></div>
            <AnimatedModelScore :score="row.score" />
            <div class="model-score-meta"><span>置信度</span><span>P 值 {{ row.p_value ?? '—' }}</span></div>
          </article>
        </div>
      </article>
      <div v-if="detectionFailure" class="portal-analysis-error" role="alert"><h3>{{ detectionFailure.title || '本次检测未完成' }}</h3><p>{{ detectionFailure.detail }}</p></div>
      <p v-if="portalSearchMessage" class="portal-search-message" role="status">{{ portalSearchMessage }}</p>
      <article v-if="portalSearchResult" class="portal-query-result" aria-live="polite">
        <div class="portal-query-result-heading"><div><span class="eyebrow">UNIFIED SEARCH</span><h2>{{ portalSearchResult.type.label }}查询</h2></div><span class="portal-query-type">{{ portalSearchResult.type.label }}</span></div>
        <div class="portal-query-value"><span>查询内容</span><code>{{ portalSearchResult.query }}</code></div>
        <p class="portal-search-source">{{ portalSearchResult.source }} · 命中 {{ portalSearchResult.total }} 条</p>
        <p v-if="portalSearchResult.hits.length === 0" class="portal-search-empty">当前索引没有匹配记录。</p>
        <div v-for="hit in portalSearchResult.hits" :key="hit.sha256" class="portal-trace-hit-row">
          <a class="portal-trace-hit" :href="`/sample/${hit.sha256}`" @click.prevent="openSampleReport(hit.sha256)">
            <div><strong>{{ hit.names?.slice(0, 3).join(' / ') || hit.sha256 }}</strong><span>{{ hit.file_type || '文件类型未知' }} · {{ hit.file_size ? formatNumber(hit.file_size) + ' bytes' : '大小未知' }}</span></div>
            <code>{{ hit.sha256 }}</code>
            <span class="portal-trace-hit-vt">VT 恶意 {{ hit.vt_stats?.malicious ?? '—' }} · 可疑 {{ hit.vt_stats?.suspicious ?? '—' }}</span>
          </a>
          <button v-if="portalCanParticipateCommunity" class="portal-community-hit-link" type="button" @click="openSampleReport(hit.sha256, { tab: 'community' })">查看社区讨论 <span aria-hidden="true">→</span></button>
        </div>
        <p class="portal-demo-disclaimer">此查询只读本地 10 万样本 MySQL / OpenSearch 基准库，不写入样本库。</p>
      </article>
    </section>

    <section v-if="uploadResult" v-show="portalUser ? activePortalPage === 'home' && !portalAnalysisDismissed && !portalSearchActive : activeToolTab === (uploadResult.hash_search ? 'search' : 'file')" ref="resultSection" class="results" :class="{ 'portal-results': portalUser }">
      <div class="result-head">
        <div>
          <button class="back-button" type="button" @click="returnFromDetection">{{ reportBatchId ? '返回批次' : '返回工作台' }}</button>
          <span class="result-eyebrow">样本安全分析</span><h2>检测报告</h2>
          <div class="tags">
            <el-tag v-if="!uploadResult.hash_search || uploadResult.pe_info_source === 'local'" :type="uploadResult.is_pe ? 'success' : 'warning'">
              {{ uploadResult.is_pe ? 'PE结构：有效' : '检测失败：非 PE 文件' }}
            </el-tag>
            <el-tag v-if="uploadResult.hash_search" :type="uploadResult.database_hit ? 'danger' : 'info'">{{ uploadResult.database_hit ? '判断恶意' : uploadResult.record_found ? '已有检测结果' : '查询未命中 · 不代表安全' }}</el-tag>
            <el-tag v-if="uploadResult.awaiting_replication" type="warning">检测结果等待同步</el-tag>
            <el-tag v-if="!uploadResult.hash_search && uploadResult.database_hit" type="danger">判断恶意</el-tag>
            <el-tag v-if="!uploadResult.hash_search && uploadResult.is_pe && uploadResult.record_found" type="info">已有检测结果</el-tag>
            <el-tag v-else-if="uploadResult.is_pe && uploadResult.partial" type="info">待分析结果</el-tag>
            <el-tag v-if="!isModelReport && ensembleResult && ['Malicious', 'Benign'].includes(ensembleResult.result)" :type="ensembleResult.result === 'Malicious' ? 'danger' : 'success'">
              {{ uploadResult.database_hit ? `CoDefender：${ensembleLabel}` : ensembleLabel }}
            </el-tag>
          </div>
        </div>
        <div v-if="portalUser" class="result-head-file-summary" aria-label="检测样本基础信息">
          <div class="result-head-file-primary">
            <div><span>文件名</span><b>{{ uploadResult.filename || uploadResult.query_hash || '-' }}</b></div>
            <div><span>SHA256</span><b class="mono">{{ uploadResult.sha256 || uploadResult.query_hash || '-' }}</b></div>
          </div>
          <div class="result-head-file-secondary">
            <div v-if="uploadResult.file_size != null"><span>大小</span><b>{{ formatFileSize(uploadResult.file_size) }}</b></div>
            <div v-if="peInfo?.format || uploadResult.file_type"><span>格式</span><b>{{ peInfo?.format || uploadResult.file_type }}</b></div>
            <div v-if="uploadResult.detection_time"><span>检测时间</span><b>{{ uploadResult.detection_time }}</b></div>
          </div>
        </div>
        <div class="result-head-actions">
          <button class="redetect-button" type="button" :disabled="loading" @click="requestRedetection">重新检测</button>
          <input ref="redetectInput" type="file" hidden @change="selectRedetectionFile" />
          <el-radio-group v-model="showSection">
            <el-radio-button v-for="item in sectionOptions" :key="item.value" :label="item.value">
              {{ item.label }}
            </el-radio-button>
          </el-radio-group>
        </div>
      </div>

      <div v-if="isModelReport || storedReport" class="ensemble-verdict" :class="ensembleResult?.result === 'Malicious' ? 'is-malicious' : ensembleResult?.result === 'Benign' ? 'is-benign' : 'is-pending'" role="status">
        <div class="ensemble-overview">
        <div class="ensemble-verdict-main">
          <span class="ensemble-verdict-title">{{ storedReport ? 'CoDefender库内结果' : 'CoDefender结果' }}</span>
          <strong>{{ storedReport ? (ensembleLabel || (ensembleResult ? '未取得有效CoDefender结果' : 'CoDefender结果尚未补充')) : detectionFailure ? '分析失败 · 未取得CoDefender结果' : uploadResult.partial ? '等待CoDefender结果' : (ensembleLabel || '未取得有效结果') }}</strong>
          <span v-if="!storedReport && !uploadResult.partial && ensembleLabel === 'Malicious'" class="ensemble-verdict-note">引擎未返回恶意等级</span>
        </div>
        <div v-if="reportMetrics" class="ensemble-verdict-metrics">
          <span>综合评分 <b>{{ reportMetrics.probability == null ? "—" : getProbabilityPercent(reportMetrics.probability) + " 分" }}</b></span>
          <span :class="`model-verdict-count is-${verdictModelSummary.tone}`">{{ verdictModelSummary.label }} <b>{{ verdictModelSummary.count }}</b></span>
        </div>
        </div>
        <div v-if="reportMetrics && groupedModelSummaries.length" class="ensemble-feature-summary" aria-label="各类型恶意判定数 / 有效模型数及得分">
          <div v-for="group in groupedModelSummaries" :key="group.name" :class="{ 'is-high': group.percent >= 50 }" :title="group.name + ' · 恶意判定数 / 有效模型数'">
            <span>{{ featureShortNames[group.name] || group.name }}</span>
            <b>{{ group.malicious }}/{{ group.total }}</b>
            <strong>{{ group.percent == null ? '—' : group.percent + ' 分' }}</strong>
          </div>
        </div>
      </div>

      <div v-show="showSection === 'fileInfo'" class="panel">
        <div v-if="uploadResult.hash_search" class="database-hit" :class="`hash-result-${uploadResult.verdict.toLowerCase()}`">
          <strong>{{ uploadResult.database_hit ? '判断恶意' : uploadResult.record_found ? (uploadResult.reason || '已读取检测结果') : `查询未命中，不代表安全 · ${uploadResult.reason}` }}</strong>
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
        <div v-if="uploadResult.database_hit && !storedReport && !isModelReport" class="database-hit">判断恶意。模型结果尚未补充。</div>
        <div v-else-if="uploadResult.hash_search && !uploadResult.record_found && !storedReport && !isModelReport" class="database-hit">SHA256查询未命中，不代表安全。</div>
        <div v-else-if="uploadResult.hash_search && uploadResult.record_found && !storedReport && !isModelReport" class="database-hit">已有记录，模型结果尚未补充。</div>
        <div v-else-if="!storedReport && !uploadResult.is_pe" class="detection-warning">本文件不是 PE，未提交 33 模型检测。</div>
        <div v-else-if="ensembleResult?.source === 'signature'" class="database-hit">Malicious · 命中引擎签名库，已跳过 33 模型检测。</div>
        <div v-else-if="reportBatchId && !isModelReport" class="database-hit">本次任务仅保存了最终判定。逐模型结果不可用。</div>
        <template v-if="isModelReport">
        <div class="summary-row">
          <el-tag size="large" type="info">{{ storedReport ? '库内已保存结果' : detectionFailure ? '分析已中止 · 以下仅为部分结果' : uploadResult.partial ? '检测中 · 已返回部分结果' : '检测结束' }} · 共 {{ modelCount }} 个模型</el-tag>
          <el-tag v-if="storedReport && uploadResult.stored_model_report.missing_model_count" size="large" type="info">尚未补充 {{ uploadResult.stored_model_report.missing_model_count }} 项</el-tag>
          <el-tag size="large" type="danger">Malicious: {{ maliciousCount }}</el-tag>
          <el-tag size="large" type="success">Benign: {{ safeCount }}</el-tag>
          <el-tag v-if="incompleteCount" size="large" type="warning">未取得有效结果: {{ incompleteCount }}</el-tag>
        </div>
        <div v-if="storedReport && !modelRows.length" class="database-hit">逐模型结果尚未补充。</div>
        <div v-if="!storedReport || modelRows.length" class="model-results-view">
          <div class="model-results-toolbar"><span>33 个模型结果</span><button type="button" class="model-group-toggle" :class="{ 'is-active': groupModelsByFeature }" @click="groupModelsByFeature = !groupModelsByFeature"><span aria-hidden="true">✦</span>{{ groupModelsByFeature ? '恢复默认排列' : '按特征类型分组' }}</button></div>
          <div v-if="!groupModelsByFeature" class="model-score-grid">
            <article v-for="(row, index) in modelRows" :key="row.model" class="model-score-card" :class="{ 'is-high': row.probability != null && modelScorePercent(row.probability) >= 50 }" :style="modelScoreCardStyle(row.probability)">
              <div class="model-score-card-head"><span class="model-score-index">{{ String(index + 1).padStart(2, '0') }}</span><h3>{{ row.model }}</h3><el-tag size="small" :type="row.result === 'Malicious' ? 'danger' : row.result === 'Benign' ? 'success' : 'info'">{{ ['Malicious', 'Benign'].includes(row.result) ? row.result : (row.result || '—') }}</el-tag></div>
              <AnimatedModelScore :score="row.probability" />
              <p v-if="row.reason" class="model-score-reason">{{ row.reason }}</p>
            </article>
          </div>
          <TransitionGroup v-else name="model-group" tag="div" class="model-feature-groups">
            <section v-for="group in groupedModelRows" :key="group.name" class="model-feature-group">
              <header><div><span class="model-feature-kicker">FEATURE FAMILY</span><h3>{{ group.name }}</h3></div><b>{{ group.rows.length }}</b></header>
              <div class="model-score-grid">
                <article v-for="row in group.rows" :key="row.model" class="model-score-card" :class="{ 'is-high': row.probability != null && modelScorePercent(row.probability) >= 50 }" :style="modelScoreCardStyle(row.probability)">
                  <div class="model-score-card-head"><span class="model-score-index">{{ String(modelRows.indexOf(row) + 1).padStart(2, '0') }}</span><h3>{{ row.model }}</h3><el-tag size="small" :type="row.result === 'Malicious' ? 'danger' : row.result === 'Benign' ? 'success' : 'info'">{{ ['Malicious', 'Benign'].includes(row.result) ? row.result : (row.result || '—') }}</el-tag></div>
                  <AnimatedModelScore :score="row.probability" />
                  <p v-if="row.reason" class="model-score-reason">{{ row.reason }}</p>
                </article>
              </div>
            </section>
          </TransitionGroup>
        </div>
        </template>
        <div v-if="uploadResult.is_pe && !isModelReport && !storedReport && !uploadResult.hash_search && !uploadResult.database_hit && !reportBatchId && ensembleResult?.source !== 'signature'" class="model-wait" :class="{ 'is-failed': detectionFailure }" role="status" aria-live="polite">
          <span v-if="!detectionFailure && uploadResult.partial" class="model-wait-spinner" aria-hidden="true"></span>
          <div>
            <strong>{{ detectionFailure ? '检测未完成' : uploadResult.partial ? '正在准备模型检测结果' : '暂无模型结果' }}</strong>
            <p v-if="detectionFailure">{{ detectionFailure.detail }}</p>
            <p v-else-if="uploadResult.partial">{{ detectionMessage }}，模型结果返回后将逐步显示。</p>
          </div>
        </div>
      </div>
    </section>

    <PersonalAccount v-if="activePortalPage === 'personal' && portalSession" :key="portalSession.user.id" :session="portalSession" :role-label="portalRoleLabel" v-model:tab="personalTab" @open-sample="openSampleReport($event, { tab: 'community' })" @open-keys="openPortalKeys" @password-changed="finishPasswordChange" />

    <section v-if="activePortalPage === 'tasks'" class="portal-workspace-page portal-tasks-page">
      <div class="portal-page-heading"><div><span class="eyebrow">TASK CENTER</span><h2>任务中心</h2><p>检索个人检测任务与情报搜索记录。</p></div><button type="button" class="portal-account-button" @click="focusPortalSearch">新建查询</button></div>
      <form v-if="portalTaskTab !== 'batch'" class="portal-task-filters" @submit.prevent="applyTaskFilters">
        <label class="portal-task-keyword">文件 / 哈希 / 查询内容<input v-model="portalTaskFilters.q" type="search" maxlength="512" placeholder="输入 SHA256、文件名或查询内容" /></label>
        <label>提交日期<input v-model="portalTaskFilters.date_from" type="date" aria-label="开始日期" :max="portalTaskFilters.date_to || undefined" /></label>
        <label>至<input v-model="portalTaskFilters.date_to" type="date" aria-label="结束日期" :min="portalTaskFilters.date_from || undefined" /></label>
        <label>任务状态<select v-model="portalTaskFilters.status"><option value="">全部状态</option><option value="queued">排队中</option><option value="running">检测中</option><option value="completed">已完成</option><option value="failed">失败</option><option value="cancelled">已取消</option></select></label>
        <button type="submit" class="portal-primary-button">搜索</button><button type="button" class="portal-account-button" @click="resetTaskFilters">重置</button>
      </form>
      <article class="portal-content-card portal-task-table-card">
        <div class="portal-task-tabs" role="tablist" aria-label="任务类型"><button id="detection-task-tab" type="button" role="tab" :aria-selected="portalTaskTab === 'detection'" aria-controls="portal-task-panel" :class="{ 'is-active': portalTaskTab === 'detection' }" @click="portalTaskTab = 'detection'">样本检测</button><button id="search-task-tab" type="button" role="tab" :aria-selected="portalTaskTab === 'search'" aria-controls="portal-task-panel" :class="{ 'is-active': portalTaskTab === 'search' }" @click="portalTaskTab = 'search'">情报搜索</button><button v-if="portalCanBatch" id="batch-task-tab" type="button" role="tab" :aria-selected="portalTaskTab === 'batch'" aria-controls="portal-task-panel" :class="{ 'is-active': portalTaskTab === 'batch' }" @click="portalTaskTab = 'batch'">批量检测</button><button v-if="portalTaskTab !== 'batch'" type="button" class="portal-task-refresh" @click="applyTaskFilters">刷新</button></div>
        <div id="portal-task-panel" role="tabpanel" :aria-labelledby="portalTaskTab + '-task-tab'">
          <BatchDetection v-if="portalTaskTab === 'batch' && portalCanBatch" :key="portalSession.user.id"
            mode="history" :api="apiService" :base-url="apiBaseUrl" :csrf-token="portalSession.csrf_token"
            :max-size="maxUploadSize" :initial-batch="focusedBatch" :expand-initial="expandFocusedBatch"
            @open-report="openBatchDetectionReport" />
          <p v-else-if="!portalSession" class="portal-task-empty">登录后可查看本人任务记录。</p>
          <template v-else>
            <p v-if="currentTaskError" class="portal-auth-error" role="alert">{{ currentTaskError }}</p>
            <div class="portal-task-table-scroll" :aria-busy="currentTaskLoading">
              <table class="portal-task-table"><thead><tr><th scope="col">{{ portalTaskTab === 'detection' ? '文件名称 / SHA256' : '查询内容' }}</th><th scope="col">类型</th><th scope="col">状态</th><th scope="col">提交时间</th><th scope="col" class="portal-task-action">操作</th></tr></thead>
                <tbody><tr v-for="task in currentTaskRows" :key="task.task_id || task.id"><td class="portal-task-identity"><strong>{{ portalTaskTab === 'detection' ? task.filename : task.subject }}</strong><code v-if="task.sha256">{{ task.sha256 }}</code></td><td>{{ portalTaskTab === 'detection' ? '文件检测' : '情报搜索' }}</td><td><span class="portal-task-status" :class="`status-${task.status}`"><i></i>{{ detectionStatusLabel(task.status) }}</span><small v-if="portalTaskTab === 'detection' && notificationStatusLabel(task.notification_status)" class="portal-task-mail-status">{{ notificationStatusLabel(task.notification_status) }}</small></td><td class="portal-task-time">{{ formatTaskTime(task.created_at, portalTaskTab) }}</td><td class="portal-task-action"><button type="button" :disabled="loading" @click="portalTaskTab === 'detection' ? openDetectionTask(task) : reopenTaskSearch(task)">{{ portalTaskTab === 'detection' ? '查看报告' : '重新查询' }} <span aria-hidden="true">→</span></button></td></tr></tbody>
              </table>
              <p v-if="currentTaskLoading" class="portal-task-empty" role="status">正在读取任务…</p><p v-else-if="!currentTaskRows.length && !currentTaskError" class="portal-task-empty">{{ taskFiltersApplied ? '没有符合条件的任务，请调整筛选条件。' : '暂无任务，从首页开始一次查询或检测。' }}</p>
            </div>
            <div class="portal-task-footer"><span>按提交时间倒序 · 日期按北京时间筛选</span><button v-if="currentTaskNext" type="button" class="portal-account-button" :disabled="currentTaskLoading" @click="portalTaskTab === 'detection' ? loadPortalDetections(true) : loadPortalTasks(true)">加载更多</button></div>
          </template>
        </div>
      </article>
    </section>

    <section v-if="activePortalPage === 'community'" class="portal-workspace-page portal-community-page">
      <div class="portal-page-heading"><div><h2>样本社区</h2><p>围绕样本交流分析结论与威胁线索</p></div><button class="portal-account-button" type="button" @click="openPersonalPage('comments')">我的评论 →</button></div>
      <form class="community-lookup" @submit.prevent="openCommunityByHash">
        <label for="community-sha256">查找样本讨论</label>
        <div class="community-lookup-row"><span class="community-search-symbol" aria-hidden="true">⌕</span><input id="community-sha256" v-model="communityLookupHash" type="text" maxlength="64" spellcheck="false" autocomplete="off" placeholder="输入样本的 64 位 SHA256" :aria-invalid="!!communityLookupError" :aria-describedby="communityLookupError ? 'community-lookup-error' : undefined" />
          <button class="portal-primary-button" type="submit" :disabled="!isValidCommunityHash">查看讨论</button></div>
        <p v-if="communityLookupError" id="community-lookup-error" class="portal-auth-error" role="alert">{{ communityLookupError }}</p>
      </form>
      <article v-if="communitySampleSha" class="community-lookup-result">
        <div v-if="portalCanTrace" class="community-report-action"><button class="portal-link-button" type="button" @click="openSampleReport(communitySampleSha)">查看样本报告 →</button></div>
        <SampleCommunity :key="communitySampleSha" :sha256="communitySampleSha" :csrf-token="portalSession?.csrf_token || ''" />
      </article>
      <div v-else class="community-landing-empty"><span aria-hidden="true">◌</span><h3>从一个样本开始讨论</h3><p>输入 SHA256 查看评论，或从样本报告的“社区”栏目进入。</p></div>
    </section>

    <section v-if="activePortalPage === 'admin'" class="portal-workspace-page">
      <div class="portal-page-heading"><div><span class="eyebrow">ADMINISTRATION</span><h2>平台管理</h2><p>账号统计与用户列表来自当前账号数据库。</p></div><button type="button" class="portal-account-button" :disabled="portalAdminLoading" @click="loadPortalAdmin()">刷新</button></div>
      <p v-if="!portalSession" class="portal-inline-note">请使用真实管理员账号登录后查看。</p>
      <template v-else>
        <p v-if="portalAdminError" class="portal-auth-error" role="alert">{{ portalAdminError }}</p>
        <div class="portal-dashboard-metrics portal-admin-metrics" :aria-busy="portalAdminLoading"><article v-for="metric in portalAdminMetrics" :key="metric.key"><span>{{ metric.label }}</span><strong>{{ portalAdminOverview ? formatNumber(portalAdminOverview[metric.key]) : '—' }}</strong><small>{{ portalAdminLoading ? '正在读取' : portalAdminOverview ? '账号库实时统计' : '暂未取得数据' }}</small></article></div>
        <article class="portal-content-card portal-task-table-card">
          <div class="portal-card-heading"><h3>用户与角色</h3><small>注册总数包含启用和停用账号</small></div>
          <form class="portal-admin-search" @submit.prevent="loadPortalAdmin()"><input v-model="portalAdminSearch" type="search" maxlength="254" aria-label="搜索账号" placeholder="搜索邮箱或显示名称"/><button type="submit" class="portal-primary-button" :disabled="portalAdminLoading">搜索</button></form>
          <div class="portal-task-table-scroll" :aria-busy="portalAdminLoading"><table class="portal-task-table"><thead><tr><th>账号</th><th>角色</th><th>状态</th><th>注册时间</th><th class="portal-task-action">操作</th></tr></thead><tbody><tr v-for="account in portalAdminAccounts" :key="account.id"><td><strong>{{ account.display_name }}</strong><small class="portal-admin-email">{{ account.email }}</small></td><td>{{ portalRoleConfig[account.role]?.label || '未分配' }}</td><td>{{ account.status === 'active' ? '启用' : '停用' }}</td><td class="portal-task-time">{{ formatPortalKeyTime(account.created_at) }}</td><td class="portal-task-action"><button v-if="account.role !== 'admin'" type="button" @click="portalAdminEditing = account">管理账号 →</button><span v-else>管理员</span></td></tr></tbody></table><p v-if="portalAdminLoading" class="portal-task-empty" role="status">正在读取账号…</p><p v-else-if="!portalAdminAccounts.length && !portalAdminError" class="portal-task-empty">没有符合条件的账号。</p></div>
          <div class="portal-task-footer"><span>{{ portalAdminTotal === null ? '尚未取得账号数量' : `符合条件的账号共 ${portalAdminTotal} 个` }} · 第 {{ portalAdminPage }} 页</span><div><button type="button" class="portal-account-button" :disabled="portalAdminLoading || portalAdminPage <= 1" @click="loadPortalAdmin(portalAdminPage - 1)">上一页</button><button type="button" class="portal-account-button" :disabled="portalAdminLoading || portalAdminTotal === null || portalAdminPage * 30 >= portalAdminTotal" @click="loadPortalAdmin(portalAdminPage + 1)">下一页</button></div></div>
        </article>
        <AdminAccountEditor v-if="portalAdminEditing" :key="portalAdminEditing.id" :account="portalAdminEditing" :session="portalSession" @close="portalAdminEditing = null" @saved="loadPortalAdmin(portalAdminPage)" />
        <p class="portal-inline-note">社区审核、工单和运行状态汇总暂未接入。</p>
      </template>
    </section>

    <ApiReference v-if="activePortalPage === 'api-docs'"
      :usage="portalApiUsage" :usage-loading="portalApiUsageBusy" :usage-error="portalApiUsageError"
      @refresh-usage="loadPortalApiUsage" />

    <div v-if="portalAuthMode" class="portal-modal-backdrop">
      <section class="portal-auth-modal" role="dialog" aria-modal="true" :aria-labelledby="'portal-auth-title'">
        <button class="portal-modal-close" type="button" aria-label="关闭" @click="portalAuthMode = ''">×</button>
        <div class="eyebrow">NKAMG · AIDefender</div>
        <h2 id="portal-auth-title">{{ portalRegistrationComplete ? '注册成功' : portalAuthMode === 'register' ? '创建账号' : '登录' }}</h2>
        <template v-if="portalRegistrationComplete">
          <div class="portal-registration-success" role="status" aria-live="polite">
            <strong>账号已创建</strong>
            <p>请使用注册邮箱和设置的密码登录。</p>
          </div>
          <button class="portal-primary-button portal-auth-submit" type="button" @click="openPortalAuth('login')">前往登录</button>
        </template>
        <template v-else>
        <p>{{ portalAuthMode === 'register' ? '使用邮箱注册。' : '登录以访问个人记录和 API Key。' }}</p>
        <label v-if="portalAuthMode === 'register'">用户名<input v-model="portalAuthForm.name" autocomplete="username" placeholder="设置显示名称" /></label>
        <label>邮箱<input v-model="portalAuthForm.email" type="email" autocomplete="email" placeholder="name@example.com" /></label>
        <label>密码<input v-model="portalAuthForm.password" type="password" :autocomplete="portalAuthMode === 'register' ? 'new-password' : 'current-password'" placeholder="输入密码" /></label>
        <label v-if="portalAuthMode === 'register'">邮箱验证码<div class="portal-code-row"><input v-model="portalAuthForm.code" inputmode="numeric" maxlength="6" placeholder="输入邮件中的6位验证码" /><button type="button" :disabled="portalAuthBusy || portalCodeRemaining > 0" @click="requestPortalEmailCode">{{ portalCodeRemaining > 0 ? `${portalCodeRemaining}秒后重发` : '获取验证码' }}</button></div></label>
        <p v-if="portalAuthError" class="portal-auth-error" role="alert">{{ portalAuthError }}</p>
        <p v-if="portalAuthNotice" role="status">{{ portalAuthNotice }}</p>
        <button class="portal-primary-button portal-auth-submit" type="button" :disabled="portalAuthBusy" @click="submitPortalAuth">{{ portalAuthBusy ? '处理中…' : portalAuthMode === 'register' ? '注册' : '登录' }}</button>
        <p class="portal-auth-footnote">{{ portalAuthMode === 'register' ? '邮箱验证后创建真实账号并自动分配专属 Key。密码须为12至128个字符。注册后可使用邮箱和密码登录。' : '使用注册邮箱和密码登录。' }}</p>
        </template>
      </section>
    </div>

  </main>
</template>

<script setup>
import axios from 'axios'
import { computed, defineAsyncComponent, nextTick, onMounted, onUnmounted, reactive, ref, watch } from 'vue'
import { ElCollapse, ElCollapseItem, ElMessage } from 'element-plus'
import { ChatDotRound, Document, Key, List, Search, Setting, UploadFilled } from '@element-plus/icons-vue'
import PlatformMessages from './PlatformMessages.vue'
import { modelPapers } from './modelPapers'
import { summarizeUrlModels } from './urlModelSummary.js'
import { getClientId } from './clientIdentity'
import { readDroppedFiles } from './droppedFiles.js'
import AnimatedModelScore from './AnimatedModelScore.vue'
import SampleReportStatus from './SampleReportStatus.vue'
import SampleRelations from './SampleRelations.vue'
import SampleCommunity from './SampleCommunity.vue'
import PersonalAccount from './PersonalAccount.vue'
import ApiReference from './ApiReference.vue'
import AdminAccountEditor from './AdminAccountEditor.vue'
import AiAssistant from './AiAssistant.vue'
import BatchDetection from './BatchDetection.vue'
import AptSampleBrowser from './AptSampleBrowser.vue'
import { useSampleReport, vendorFindingsFromReport } from './sampleReport.js'
import { failedModelResults, serviceStatus } from './detectionFailure'
import { hashFile } from './hashFile.js'
import { submitWithPreflight } from './uploadPreflight.js'
import { mergeLocalFileInfo } from './localPeInfo.js'
import { installSecureTransport } from './secureTransport.js'
import { ensembleMetrics, hasStoredModelReport, hasVisibleModelReport, initialReportSection, verdictModelSummary as getVerdictModelSummary } from './storedModelReport.js'

const DetectionStats = defineAsyncComponent(() => import('./DetectionStats.vue'))
const LibraryInsights = defineAsyncComponent(() => import('./LibraryInsights.vue'))

const detectionStatsPanel = ref(null)
const activeToolTab = ref('file')
const portalDataMode = ref('samples')
const portalAdminEditing = ref(null)
const activePortalPage = ref('home')
const portalUser = ref(null)
const portalSession = ref(null)
const portalSessionNotice = ref('')
const portalRole = ref('anonymous')
const aiSampleSha = ref('')
const aiAssistantOpen = ref(false)
const portalCanSeeAi = computed(() => portalSession.value
  ? portalSession.value.user.capabilities?.includes('ai.chat') === true
  : ['user', 'advanced', 'admin'].includes(portalRole.value))
function openAiAssistant(sha = '') {
  aiSampleSha.value = sha
  aiAssistantOpen.value = true
}
const personalTab = ref('profile')
function openPersonalPage(tab) {
  personalTab.value = tab
  activePortalPage.value = 'personal'
  portalMenuOpen.value = false
}
const portalMenuOpen = ref(false)
const sidebarExpanded = ref(false)
const portalSearchQuery = ref('')
const portalSearchInput = ref(null)
const portalSearchResult = ref(null)
const portalSearchMessage = ref('')
const portalSearchLoading = ref(false)
const portalSearchActive = ref(false)
let portalSearchGeneration = 0
const portalUrlDetection = ref(null)
const guestUrlQuery = ref('')
let portalUrlController
const urlDgaModelCount = 10
const urlVerdictLabels = ['未检出 DGA 特征', '检出 DGA 特征', '疑似 DGA']
const urlVerdictTypes = ['success', 'danger', 'warning']
const portalUrlModelSummary = computed(() => summarizeUrlModels(portalUrlDetection.value?.result?.models))
const portalAnalysisDismissed = ref(false)
const portalAnalysisVisible = computed(() => !portalAnalysisDismissed.value && (loading.value || uploadResult.value || detectionFailure.value || portalSearchActive.value || portalUrlDetection.value))
const portalTaskTab = ref('detection')
const focusedBatch = ref('')
const expandFocusedBatch = ref(false)
const reportBatchId = ref('')
const portalCanBatch = computed(() => portalSession.value?.user.capabilities?.includes('detection.batch') === true)
watch(portalCanBatch, allowed => {
  if (!allowed && portalTaskTab.value === 'batch') portalTaskTab.value = 'detection'
})
watch(() => portalSession.value?.user.id, () => {
  focusedBatch.value = ''
  if (reportBatchId.value) resetResult()
  clearPortalUrlDetection()
})

function openBatchTasks(batchId, expand = false) {
  focusedBatch.value = batchId
  expandFocusedBatch.value = expand
  portalTaskTab.value = 'batch'
  activePortalPage.value = 'tasks'
}
const portalTaskFilters = reactive({ q: '', status: '', date_from: '', date_to: '' })
const appliedTaskFilters = ref({})
const taskFiltersApplied = computed(() => Object.values(appliedTaskFilters.value).some(Boolean))
const currentTaskRows = computed(() => portalTaskTab.value === 'detection' ? portalDetections.value : portalTasks.value)
const currentTaskLoading = computed(() => portalTaskTab.value === 'detection' ? portalDetectionLoading.value : portalTasksLoading.value)
const currentTaskError = computed(() => portalTaskTab.value === 'detection' ? portalDetectionError.value : portalTasksError.value)
const currentTaskNext = computed(() => portalTaskTab.value === 'detection' ? portalDetectionNext.value : portalTasksNext.value)
const portalTasks = ref([])
const portalTasksLoading = ref(false)
const portalTasksError = ref('')
const portalTasksNext = ref(null)
const portalDetections = ref([])
const portalDetectionLoading = ref(false)
const portalDetectionError = ref('')
const portalDetectionNext = ref(null)
let portalTasksGeneration = 0
const homeTaskRows = computed(() => [
  ...portalTasks.value.map(task => ({ ...task, kind: 'search' })),
  ...portalDetections.value.map(task => ({ ...task, kind: 'detection' }))
].sort((left, right) => taskTimestamp(right.created_at, right.kind) - taskTimestamp(left.created_at, left.kind)).slice(0, 6))
const { sampleDetail, sampleDetailLoading, sampleDetailMessage, loadSampleReport, loadReport, cancelSampleReport } = useSampleReport()
const activeSampleReportTab = ref('detection')
const communityOnlyMode = ref(false)
const communitySampleSha = ref('')
const communityLookupHash = ref('')
const communityLookupError = ref('')
const isValidCommunityHash = computed(() => /^[a-f\d]{64}$/i.test(communityLookupHash.value.trim()))
const sampleCommunityTotal = ref(null)
const sampleReportTabs = computed(() => [
  { key: 'detection', label: '检测结果' },
  { key: 'details', label: '文件详情' },
  { key: 'relations', label: '关联信息' },
  { key: 'behavior', label: '行为分析与原始报告' },
  { key: 'community', label: '社区' }
].filter(tab => tab.key !== 'behavior' || sampleDetail.value?.reports?.some(report => report.present && ['behavior', 'mitre'].includes(report.report_type))))
const fileReport = computed(() => sampleDetail.value?.reports?.find(report => report.report_type === 'file'))
const behaviorReport = computed(() => sampleDetail.value?.reports?.find(report => report.report_type === 'behavior'))
const fileAttributes = computed(() => fileReport.value?.raw_content?.data?.attributes || {})
const sampleReportStats = computed(() => fileAttributes.value.last_analysis_stats || sampleDetail.value?.sample?.vt_stats || {})
const reportTextList = (value) => Array.isArray(value)
  ? value.filter(item => typeof item === 'string' && item.trim()).join('、')
  : ''
const sandboxVerdicts = computed(() => Object.entries(fileAttributes.value.sandbox_verdicts || {})
  .filter(([, verdict]) => typeof verdict?.category === 'string' && verdict.category.trim())
  .map(([source, verdict]) => ({
    name: verdict.sandbox_name || source,
    category: verdict.category,
    classification: reportTextList(verdict.malware_classification),
    malwareNames: reportTextList(verdict.malware_names),
    confidence: Number.isFinite(verdict.confidence) ? verdict.confidence : null
  })))
const sampleAlertGroups = computed(() => {
  const attrs = fileAttributes.value
  const fields = [
    ['YARA', attrs.crowdsourced_yara_results, 'rule_name', 'source', null, 'description'],
    ['IDS', attrs.crowdsourced_ids_results, 'rule_msg', 'rule_source', 'alert_severity', 'rule_category'],
    ['Sigma', attrs.sigma_analysis_results, 'rule_title', 'rule_source', 'rule_level', 'rule_description']
  ]
  return fields.map(([label, entries, title, source, severity, description]) => ({
    label,
    alerts: Array.isArray(entries) ? entries.map(entry => ({
      title: entry?.[title] || entry?.rule_id,
      source: entry?.[source],
      severity: severity ? entry?.[severity] : undefined,
      description: entry?.[description]
    })).filter(alert => typeof alert.title === 'string' && alert.title.trim()) : []
  })).filter(group => group.alerts.length)
})
const samplePropertySections = computed(() => {
  const sample = sampleDetail.value?.sample || {}
  const attrs = fileAttributes.value
  const pe = attrs.pe_info || {}
  const signature = attrs.signature_info || {}
  const threat = attrs.popular_threat_classification || {}
  const threatLabels = entries => Array.isArray(entries)
    ? [...new Set(entries.map(entry => entry?.value).filter(value => typeof value === 'string' && value.trim()))].join('、')
    : ''
  const sections = [
    {
      title: '文件指纹',
      items: [
        { label: 'SHA256', value: sample.sha256 },
        { label: 'MD5', value: sample.hashes?.md5 || attrs.md5 },
        { label: 'SHA1', value: sample.hashes?.sha1 || attrs.sha1 },
        { label: 'Imphash', value: sample.hashes?.imphash || pe.imphash },
        { label: 'SSDEEP', value: attrs.ssdeep },
        { label: 'TLSH', value: attrs.tlsh },
        { label: 'Vhash', value: attrs.vhash },
        { label: 'Authentihash', value: attrs.authentihash }
      ]
    },
    {
      title: '文件属性',
      items: [
        { label: '文件类型', value: sample.file_type || attrs.type_description },
        { label: '文件大小', value: sample.file_size != null ? `${formatNumber(sample.file_size)} bytes` : '' },
        { label: 'Magic', value: attrs.magic },
        { label: '类型标签', value: attrs.type_tag },
        { label: '加壳识别', value: attrs.packers && typeof attrs.packers === 'object'
          ? Object.entries(attrs.packers).filter(([, value]) => typeof value === 'string' && value.trim())
            .map(([source, value]) => `${value}（${source}）`).join('、')
          : '' },
        { label: 'Detect It Easy', value: Array.isArray(attrs.detectiteasy?.values)
          ? attrs.detectiteasy.values.filter(item => item?.name).map(item => [item.name, item.version, item.info].filter(Boolean).join(' ')).join('、')
          : '' },
        { label: 'TrID', value: Array.isArray(attrs.trid)
          ? attrs.trid.filter(item => item?.file_type).map(item => Number.isFinite(item.probability)
            ? `${item.file_type}（${item.probability}%）` : item.file_type).join('、')
          : '' }
      ]
    },
    {
      title: '威胁分类（VirusTotal 归档）',
      items: [
        { label: '建议威胁标签', value: threat.suggested_threat_label },
        { label: '常见威胁类别', value: threatLabels(threat.popular_threat_category) },
        { label: '常见威胁名称', value: threatLabels(threat.popular_threat_name) }
      ]
    },
    {
      title: '时间记录',
      items: [
        { label: '首次提交', value: sample.first_submission || formatReportTimestamp(attrs.first_submission_date) },
        { label: '首次野外发现', value: formatReportTimestamp(attrs.first_seen_itw_date) },
        { label: '最后提交', value: formatReportTimestamp(attrs.last_submission_date) },
        { label: '提交次数', value: Number.isFinite(attrs.times_submitted) ? formatNumber(attrs.times_submitted) : '' },
        { label: '最后分析', value: formatReportTimestamp(attrs.last_analysis_date) },
        { label: '报告最后更新时间', value: formatReportTimestamp(attrs.last_modification_date) }
      ]
    },
    {
      title: '签名与版本',
      items: [
        { label: '签名验证', value: signature.verified },
        { label: '产品名称', value: signature.product },
        { label: '文件描述', value: signature.description },
        { label: '文件版本', value: signature['file version'] },
        { label: '原始名称', value: signature['original name'] },
        { label: '内部名称', value: signature['internal name'] },
        { label: '版权', value: signature.copyright },
        { label: '签名者', value: signature.signers },
        { label: '签名时间', value: signature['signing date'] }
      ]
    },
    {
      title: 'PE 信息',
      items: [
        { label: '目标架构', value: pe.machine_type },
        { label: '编译时间', value: formatReportTimestamp(pe.timestamp) },
        { label: '入口点', value: pe.entry_point },
        { label: '节数量', value: pe.sections?.length }
      ]
    }
  ]
  return sections.map(section => ({
    ...section,
    items: section.items.filter(item => item.value != null && item.value !== '')
  })).filter(section => section.items.length)
})
const sampleNames = computed(() => {
  const names = [...(sampleDetail.value?.sample?.names || []), ...(fileAttributes.value.names || [])]
  return [...new Set(names.filter(name => typeof name === 'string' && name.trim()))]
})
const peSections = computed(() => Array.isArray(fileAttributes.value.pe_info?.sections)
  ? fileAttributes.value.pe_info.sections
  : [])
const peImports = computed(() => Array.isArray(fileAttributes.value.pe_info?.import_list)
  ? fileAttributes.value.pe_info.import_list
  : [])
const peResources = computed(() => Array.isArray(fileAttributes.value.pe_info?.resource_details)
  ? fileAttributes.value.pe_info.resource_details
  : [])
const peResourceTypes = computed(() => Object.entries(fileAttributes.value.pe_info?.resource_types || {})
  .map(([type, count]) => ({ type, count })))
const vendorTotal = computed(() => {
  if (vendorFindings.value.length) return vendorFindings.value.length
  const fullStats = fileAttributes.value.last_analysis_stats
  if (!fullStats) return '—'
  return Object.values(fullStats).reduce((total, count) => total + (Number(count) || 0), 0) || '—'
})
const vendorFindings = computed(() => vendorFindingsFromReport(fileAttributes.value.last_analysis_results))
const vendorRingStyle = computed(() => {
  const total = Number(vendorTotal.value)
  const malicious = Number(sampleReportStats.value.malicious ?? NaN)
  const clean = (Number(sampleReportStats.value.undetected) || 0) + (Number(sampleReportStats.value.harmless) || 0)
  if (!total || !Number.isFinite(malicious)) return { background: 'var(--sample-ring-track, #34435e)', color: 'var(--sample-ring-muted, #99abc9)' }
  if (malicious > 0) {
    const red = Math.min(malicious / total * 100, 100)
    return { background: `conic-gradient(var(--sample-ring-danger, #ff6677) 0% ${red}%, var(--sample-ring-track, #34435e) ${red}% 100%)`, color: 'var(--sample-ring-danger, #ff6677)' }
  }
  if (clean > 0) return { background: 'var(--sample-ring-safe, #61c6a9)', color: 'var(--sample-ring-safe, #61c6a9)' }
  return { background: 'var(--sample-ring-track, #34435e)', color: 'var(--sample-ring-muted, #99abc9)' }
})
watch(() => sampleDetail.value?.sample?.sha256, async (sha256, previous, onCleanup) => {
  sampleCommunityTotal.value = null
  if (!sha256) return
  const controller = new AbortController()
  onCleanup(() => controller.abort())
  try {
    const response = await fetch(`/auth/community/${sha256}?limit=1`, { signal: controller.signal, cache: 'no-store' })
    const data = await response.json()
    if (response.ok && !controller.signal.aborted) sampleCommunityTotal.value = data.total
  } catch { /* The discussion panel provides its own retry and error feedback. */ }
})

watch([activeSampleReportTab, sampleDetailLoading], () => {
  if (!sampleDetailLoading.value && ['behavior', 'relations'].includes(activeSampleReportTab.value)) void loadReport('behavior')
})
watch(activePortalPage, page => {
  if (page !== 'sample-report') cancelSampleReport()
})

const searchBuilderOpen = ref(false)
const portalFilters = ref({ time: '任意时间', verdict: '全部判定', source: '全部来源' })
const portalAuthMode = ref('')
const portalRegistrationComplete = ref(false)
const portalAuthError = ref('')
const portalAuthNotice = ref('')
const portalAuthBusy = ref(false)
const portalChallenge = ref(null)
const portalCodeRemaining = ref(0)
let portalCodeTimer
const portalOwnKey = ref(null)
const portalOwnKeyPlaintext = ref('')
const portalOwnKeyBusy = ref(false)
const portalOwnKeyError = ref('')
const portalOwnKeyNotice = ref('')
const portalApiUsage = ref(null)
const portalApiUsageBusy = ref(false)
const portalApiUsageError = ref('')
const hoveredPortalUsageDate = ref('')
const portalUsageHistory = computed(() => portalApiUsage.value?.history || [])
const portalChartPeak = computed(() => Math.max(1, ...portalUsageHistory.value.map(day => day.used)))
const portalChartDay = computed(() => portalUsageHistory.value.find(day => day.date === hoveredPortalUsageDate.value) || portalUsageHistory.value.at(-1))
const portalChartPoints = computed(() => {
  const left = 52
  const right = 946
  const top = 24
  const bottom = 190
  const history = portalUsageHistory.value
  return history.map((day, index) => ({
    ...day,
    x: left + index * (right - left) / Math.max(1, history.length - 1),
    y: bottom - day.used / portalChartPeak.value * (bottom - top)
  }))
})
const portalUsagePolyline = computed(() => portalChartPoints.value
  .map(point => `${point.x},${point.y}`).join(' '))
const portalChartTicks = computed(() => [
  { value: 'top', y: 24 },
  { value: 'middle', y: 107 },
  { value: 'bottom', y: 190 }
])
const portalQuotaMetrics = computed(() => {
  const { daily, minute, lifetime } = portalApiUsage.value.periods
  return [
    { ...daily, label: '今日用量', note: '北京时间 00:00 重置' },
    { ...minute, label: '近 60 秒用量', note: '滑动计量' },
    { ...lifetime, label: '累计用量', note: '历史接收总数' },
  ]
})
let portalApiUsageController
let portalOwnKeyController
let portalOwnKeyTimer
const portalAuthForm = ref({ name: '', email: '', password: '', code: '' })
const portalAdminOverview = ref(null)
const portalAdminAccounts = ref([])
const portalAdminTotal = ref(null)
const portalAdminPage = ref(1)
const portalAdminSearch = ref('')
const portalAdminAppliedSearch = ref('')
const portalAdminLoading = ref(false)
const portalAdminError = ref('')
let portalAdminController
const portalAdminMetrics = [
  { key: 'total', label: '注册用户' },
  { key: 'admin', label: '管理员' },
  { key: 'advanced', label: '高级用户' },
  { key: 'user', label: '普通用户' },
  { key: 'disabled', label: '停用账号' }
]
const portalRoleConfig = {
  user: { label: '普通用户' },
  advanced: { label: '高级用户' },
  admin: { label: '管理员' }
}
const portalRoleLabel = computed(() => portalRole.value === 'anonymous' ? '未登录访客' : portalRoleConfig[portalRole.value].label)
const portalCanTrace = computed(() => portalSession.value?.user.capabilities?.includes('trace.public') === true)
const portalCanParticipateCommunity = computed(() => portalSession.value?.user.capabilities?.includes('community.participate') === true)
const portalDetectedQueryType = computed(() => {
  const detectedType = classifyPortalQuery(portalSearchQuery.value)
  if (!portalCanTrace.value && detectedType.key === 'domain') return { key: 'url', label: '域名' }
  const ordinaryUserTypes = ['file', 'url']
  const ordinaryUserHash = detectedType.key === 'hash' && detectedType.label === 'SHA256'
  if (!portalCanTrace.value && !ordinaryUserTypes.includes(detectedType.key) && !ordinaryUserHash) {
    return { key: 'restricted', label: '当前账号不可用' }
  }
  return detectedType
})
const behaviorEvidenceSections = computed(() => {
  const behavior = sampleDetail.value?.raw_behavior || sampleDetail.value?.sample?.behavior || {}
  const processTree = flattenProcessTree(behavior.processes_tree || [])
  const sections = [
    { label: '进程树', events: processTree },
    { label: '创建进程', events: behavior.processes_created || behavior.process_names || [] },
    { label: '命令执行', events: behavior.command_executions || behavior.commands || [] },
    { label: '文件写入', events: behavior.files_written || [] },
    { label: '文件打开', events: behavior.files_opened || [] },
    { label: '文件释放', events: behavior.files_dropped || [] },
    { label: '文件删除', events: behavior.files_deleted || [] },
    { label: '文件系统记录', events: behavior.file_paths || [] },
    { label: '注册表访问', events: behavior.registry_keys_opened || behavior.registry_keys || [] },
    { label: '终止进程', events: behavior.processes_terminated },
    { label: '加载模块', events: behavior.modules_loaded },
    { label: '创建互斥量', events: behavior.mutexes_created },
    { label: '重点调用', events: behavior.calls_highlighted },
    { label: '沙箱判定', events: behavior.verdicts },
    { label: 'DNS 查询', events: behavior.dns_lookups || behavior.domains || [] },
    { label: '网络连接', events: behavior.ip_traffic || behavior.ips || [] },
    { label: '行为特征', events: behavior.signature_matches || behavior.signatures || [] },
    { label: 'ATT&CK 技术记录', events: behavior.mitre_attack_techniques || behavior.attack_techniques || [] }
  ]
  return sections.filter(section => Array.isArray(section.events) && section.events.length)
})

const sampleAttackSources = computed(() => {
  const report = sampleDetail.value?.reports?.find(item => item.report_type === 'mitre' && item.load_state === 'loaded')
  const tree = report?.raw_content?.data ?? report?.raw_content
  if (!tree || typeof tree !== 'object' || Array.isArray(tree)) return []
  return Object.entries(tree)
    .filter(([, source]) => Array.isArray(source?.tactics))
    .map(([name, source]) => ({
      name,
      tactics: source.tactics.filter(tactic => typeof tactic?.id === 'string' && /^TA\d{4}$/.test(tactic.id)).map(tactic => ({
        id: tactic.id,
        name: typeof tactic.name === 'string' ? tactic.name : '',
        techniques: Array.isArray(tactic.techniques)
          ? tactic.techniques.filter(technique => typeof technique?.id === 'string' && /^T\d{4}(?:\.\d{3})?$/.test(technique.id)).map(technique => ({
            id: technique.id, name: typeof technique.name === 'string' ? technique.name : ''
          }))
          : []
      }))
    }))
    .filter(source => source.tactics.length)
})

function openPortalAuth(mode) {
  portalAuthMode.value = mode
  portalRegistrationComplete.value = false
  portalAuthError.value = ''
  portalAuthNotice.value = ''
}

async function portalAuthRequest(path, body, { method = 'POST', signal } = {}) {
  const response = await fetch(path, {
    method,
    signal,
    headers: { 'Content-Type': 'application/json', ...(portalSession.value ? { 'X-CSRF-Token': portalSession.value.csrf_token } : {}) },
    body: JSON.stringify(body)
  })
  const result = await response.json().catch(() => ({}))
  if (!response.ok) {
    const fieldMessages = {
      email: '请输入有效邮箱地址。',
      display_name: '用户名须为 1 至 100 个字符。',
      password: '密码须为 12 至 128 个字符。',
      code: '请输入邮件中的 6 位数字验证码。',
      challenge_id: '验证码状态无效，请重新获取。'
    }
    const invalidField = Array.isArray(result.detail) && path === '/auth/register'
      ? result.detail.find(item => fieldMessages[item.loc?.[1]])?.loc?.[1]
      : null
    const error = new Error(typeof result.detail === 'string' ? result.detail :
      fieldMessages[invalidField] || '请求失败，请检查填写的信息后重试。')
    error.status = response.status
    throw error
  }
  return result
}

watch(() => portalAuthForm.value.email, () => {
  portalChallenge.value = null
  portalAuthForm.value.code = ''
  portalAuthNotice.value = ''
})

async function requestPortalEmailCode() {
  if (portalAuthBusy.value) return
  portalAuthBusy.value = true
  portalAuthError.value = ''
  portalAuthNotice.value = ''
  const email = portalAuthForm.value.email.trim()
  try {
    const result = await portalAuthRequest('/auth/email-code', { email })
    if (portalAuthForm.value.email.trim() !== email) return
    portalChallenge.value = { id: result.challenge_id, email }
    portalAuthNotice.value = '验证码已发送，10分钟内有效，请查看邮箱及垃圾箱。'
    portalCodeRemaining.value = result.resend_after
    clearInterval(portalCodeTimer)
    portalCodeTimer = setInterval(() => {
      portalCodeRemaining.value = Math.max(0, portalCodeRemaining.value - 1)
      if (portalCodeRemaining.value === 0) clearInterval(portalCodeTimer)
    }, 1000)
  } catch (error) {
    portalAuthError.value = error.message || '验证码发送失败，请稍后重试。'
  } finally {
    portalAuthBusy.value = false
  }
}

async function submitPortalAuth() {
  if (portalAuthBusy.value) return
  if (portalAuthMode.value === 'login') {
    portalAuthBusy.value = true
    portalAuthError.value = ''
    try {
      const result = await portalAuthRequest('/auth/login', {
        email: portalAuthForm.value.email.trim(), password: portalAuthForm.value.password
      })
      applyPortalSession(result)
      resetResult()
      void restoreDetectionTask()
      portalAuthForm.value.password = ''
    } catch (error) {
      portalAuthError.value = error.message || '登录失败，请稍后重试。'
    } finally {
      portalAuthBusy.value = false
    }
    return
  }
  if (!portalChallenge.value || portalChallenge.value.email !== portalAuthForm.value.email.trim()) {
    portalAuthError.value = '请先为当前邮箱获取验证码。'
    return
  }
  const name = portalAuthForm.value.name.trim()
  if (!name || [...name].length > 100) {
    portalAuthError.value = '用户名须为 1 至 100 个字符。'
    return
  }
  const passwordLength = [...portalAuthForm.value.password].length
  if (passwordLength < 12 || passwordLength > 128) {
    portalAuthError.value = '密码须为 12 至 128 个字符。'
    return
  }
  if (!/^[0-9]{6}$/.test(portalAuthForm.value.code)) {
    portalAuthError.value = '请输入邮件中的 6 位数字验证码。'
    return
  }
  portalAuthBusy.value = true
  portalAuthError.value = ''
  portalAuthNotice.value = ''
  const controller = new AbortController()
  const timeout = setTimeout(() => controller.abort(), 30000)
  try {
    await portalAuthRequest('/auth/register', {
      email: portalAuthForm.value.email.trim(),
      display_name: name,
      password: portalAuthForm.value.password,
      code: portalAuthForm.value.code,
      challenge_id: portalChallenge.value.id
    }, { signal: controller.signal })
    portalAuthForm.value.password = ''
    portalAuthForm.value.code = ''
    portalChallenge.value = null
    portalRegistrationComplete.value = true
  } catch (error) {
    portalAuthError.value = error.status ? error.message : '注册结果暂未确认，请先尝试登录或联系管理员核实。'
  } finally {
    clearTimeout(timeout)
    portalAuthBusy.value = false
  }
}

function enterPortalRole(role) {
  portalSearchGeneration += 1
  portalSearchLoading.value = false
  portalSearchActive.value = false
  if (portalSession.value && role !== 'anonymous') return
  portalRole.value = role
  portalUser.value = role === 'anonymous' ? null : { name: '' }
  activeToolTab.value = 'file'
  portalAuthMode.value = ''
  portalMenuOpen.value = false
  activePortalPage.value = 'home'
  portalSearchResult.value = null
  cancelSampleReport()
  sampleDetail.value = null
  portalSearchMessage.value = ''
  searchBuilderOpen.value = false
  sidebarExpanded.value = false
  if (portalUser.value) handleSampleReportPopState()
}

function applyPortalSession(result) {
  portalSession.value = null
  enterPortalRole(result.user.role)
  portalSession.value = result
  portalUser.value = { ...result.user, name: result.user.display_name }
  portalSessionNotice.value = ''
  handleSampleReportPopState()
}

async function restorePortalSession() {
  try {
    const response = await fetch('/auth/me', { cache: 'no-store' })
    if (response.ok) applyPortalSession(await response.json())
    else if (response.status === 401 && portalSession.value) {
      portalSession.value = null
      enterPortalRole('anonymous')
    }
  } catch { /* The visitor workbench remains available during connection failure. */ }
}

async function leavePortalDemo() {
  clearPortalOwnKey()
  clearPortalApiUsage()
  if (portalSession.value) {
    try {
      await portalAuthRequest('/auth/logout', {})
    } catch (error) {
      portalSessionNotice.value = error.message || '退出失败，请重试。'
      return
    }
    portalSession.value = null
  }
  resetResult()
  enterPortalRole('anonymous')
}


function openPortalKeys() {
  activePortalPage.value = 'api-keys'
  portalMenuOpen.value = false
}

function finishPasswordChange(session) {
  if (portalSession.value !== session) return
  clearPortalOwnKey()
  clearPortalApiUsage()
  portalSession.value = null
  resetResult()
  enterPortalRole('anonymous')
  portalSessionNotice.value = '密码已修改，请使用新密码重新登录。'
}

function clearPortalApiUsage() {
  portalApiUsageController?.abort()
  portalApiUsage.value = null
  hoveredPortalUsageDate.value = ''
  portalApiUsageError.value = ''
  portalApiUsageBusy.value = false
}

function clearPortalOwnKey() {
  portalOwnKeyController?.abort()
  clearTimeout(portalOwnKeyTimer)
  portalOwnKeyPlaintext.value = ''
  portalOwnKey.value = null
  portalOwnKeyBusy.value = false
  portalOwnKeyError.value = ''
  portalOwnKeyNotice.value = ''
}



function clearPortalAdmin() {
  portalAdminEditing.value = null
  portalAdminController?.abort()
  portalAdminOverview.value = null
  portalAdminAccounts.value = []
  portalAdminTotal.value = null
  portalAdminPage.value = 1
  portalAdminSearch.value = ''
  portalAdminAppliedSearch.value = ''
  portalAdminLoading.value = false
  portalAdminError.value = ''
}

async function loadPortalAdmin(page = 1) {
  portalAdminController?.abort()
  const controller = new AbortController()
  portalAdminController = controller
  const session = portalSession.value
  if (!session || session.user.role !== 'admin') return
  if (page === 1) portalAdminAppliedSearch.value = portalAdminSearch.value.trim()
  portalAdminLoading.value = true
  portalAdminError.value = ''
  portalAdminOverview.value = null
  portalAdminAccounts.value = []
  portalAdminTotal.value = null
  try {
    const query = new URLSearchParams({ page: String(page), page_size: '30', search: portalAdminAppliedSearch.value })
    const responses = await Promise.all([
      fetch('/auth/admin/overview', { cache: 'no-store', signal: controller.signal }),
      fetch(`/auth/admin/users?${query}`, { cache: 'no-store', signal: controller.signal })
    ])
    const values = await Promise.all(responses.map(async response => {
      const body = await response.json().catch(() => ({}))
      if (!response.ok) throw new Error(typeof body.detail === 'string' ? body.detail : '账号数据读取失败，请稍后重试。')
      return body
    }))
    if (controller.signal.aborted || portalSession.value !== session) return
    portalAdminOverview.value = values[0].accounts
    portalAdminAccounts.value = values[1].items
    portalAdminTotal.value = values[1].total
    portalAdminPage.value = page
  } catch (error) {
    if (!controller.signal.aborted && portalSession.value === session) portalAdminError.value = error.message || '账号数据暂时无法读取。'
  } finally {
    if (portalAdminController === controller) portalAdminLoading.value = false
  }
}

function resetTaskLists() {
  portalTasksGeneration += 1
  portalTasks.value = []
  portalTasksNext.value = null
  portalTasksError.value = ''
  portalTasksLoading.value = false
  portalDetections.value = []
  portalDetectionNext.value = null
  portalDetectionError.value = ''
  portalDetectionLoading.value = false
}

function refreshHomeTasks() {
  resetTaskLists()
  void loadPortalTasks()
  void loadPortalDetections()
}

function applyTaskFilters() {
  if (portalTaskFilters.date_from && portalTaskFilters.date_to && portalTaskFilters.date_from > portalTaskFilters.date_to) {
    ElMessage.warning('开始日期应早于或等于结束日期')
    return
  }
  appliedTaskFilters.value = Object.fromEntries(Object.entries(portalTaskFilters).filter(([, value]) => value).map(([key, value]) => [key, value.trim()]))
  resetTaskLists()
  void loadPortalDetections()
  void loadPortalTasks()
}

function resetTaskFilters() {
  Object.assign(portalTaskFilters, { q: '', status: '', date_from: '', date_to: '' })
  applyTaskFilters()
}

function reopenTaskSearch(task) {
  portalSearchQuery.value = task.subject
  void submitPortalSearch({ lookupUrl: true })
}

function detectionStatusLabel(status) {
  return ({ queued: '排队中', running: '检测中', completed: '已完成', failed: '失败', cancelled: '已取消' })[status] || status
}

function notificationStatusLabel(status) {
  return ({
    pending: '邮件待发送',
    sending: '邮件发送中',
    sent: '邮件已提交',
    failed: '邮件发送失败',
    skipped: '邮件已跳过'
  })[status] || ''
}

async function loadPortalDetections(append = false) {
  const generation = portalTasksGeneration
  if (!portalSession.value || portalDetectionLoading.value) return
  portalDetectionLoading.value = true
  portalDetectionError.value = ''
  try {
    const { data } = await apiService.post(`${apiBaseUrl.value}/detect/account/tasks/list`, {
      limit: activePortalPage.value === 'home' ? 6 : 50,
      before_id: append ? portalDetectionNext.value : null,
      ...(activePortalPage.value === 'home' ? {} : appliedTaskFilters.value)
    }, { timeout: 10000 })
    if (generation !== portalTasksGeneration) return
    portalDetections.value = append ? [...portalDetections.value, ...data.tasks] : data.tasks
    portalDetectionNext.value = data.next_before_id
  } catch (error) {
    if (generation === portalTasksGeneration) portalDetectionError.value = error.response?.data?.detail || '检测任务暂时无法读取'
  } finally {
    if (generation === portalTasksGeneration) portalDetectionLoading.value = false
  }
}

async function openDetectionTask(task) {
  const context = detectionContext()
  try {
    const { data } = await apiService.post(`${apiBaseUrl.value}/detect/account/tasks/query`, { task_id: task.task_id }, { timeout: 10000 })
    if (!detectionContextIsCurrent(context)) return
    clearPortalUrlDetection()
    activePortalPage.value = 'home'
    resetResult()
    portalSearchActive.value = false
    portalAnalysisDismissed.value = false
    if (data.status === 'completed') setDetectionResult(data.result || {})
    else if (['failed', 'cancelled'].includes(data.status)) showDetectionFailure(data)
    else {
      portalAnalysisDismissed.value = false
      loading.value = true
      void pollDetectionTask(task.task_id, context)
    }
  } catch (error) {
    if (detectionContextIsCurrent(context)) ElMessage.error(error.response?.data?.detail || '检测任务暂时无法读取')
  }
}

async function loadPortalTasks(append = false) {
  const generation = portalTasksGeneration
  const session = portalSession.value
  if (!session || portalTasksLoading.value) return
  portalTasksLoading.value = true
  portalTasksError.value = ''
  try {
    const params = new URLSearchParams(activePortalPage.value === 'home'
      ? { limit: '6' } : { limit: '50', ...appliedTaskFilters.value })
    if (append && portalTasksNext.value) params.set('before_id', String(portalTasksNext.value))
    const response = await fetch(`/auth/tasks?${params}`, { cache: 'no-store' })
    const data = await response.json().catch(() => ({}))
    if (!response.ok) throw new Error(data.detail || '任务记录暂时无法读取')
    if (generation !== portalTasksGeneration) return
    portalTasks.value = append ? [...portalTasks.value, ...data.tasks] : data.tasks
    portalTasksNext.value = data.next_before_id
  } catch (error) {
    if (generation === portalTasksGeneration) portalTasksError.value = error.message || '任务记录暂时无法读取'
  } finally {
    if (generation === portalTasksGeneration) portalTasksLoading.value = false
  }
}

function handlePortalKeyError(error) {
  if (error.status === 401) {
    portalSession.value = null
    enterPortalRole('anonymous')
    portalSessionNotice.value = '登录已失效，请重新登录。'
  } else {
    portalOwnKeyError.value = error.message || 'Key 信息暂时无法读取。'
  }
}

async function loadPortalOwnKey() {
  clearPortalOwnKey()
  const controller = new AbortController()
  portalOwnKeyController = controller
  portalOwnKeyBusy.value = true
  try {
    const result = await portalAuthRequest('/auth/api-key', undefined, { method: 'GET', signal: controller.signal })
    if (controller.signal.aborted) return
    portalOwnKey.value = result.key
    portalSession.value.user = result.user
    portalRole.value = result.user.role
  } catch (error) {
    if (!controller.signal.aborted) handlePortalKeyError(error)
  } finally {
    if (!controller.signal.aborted) portalOwnKeyBusy.value = false
  }
}

function quotaText(value) {
  return value === null ? '无限' : formatNumber(value)
}

async function loadPortalApiUsage() {
  portalApiUsageController?.abort()
  const controller = new AbortController()
  portalApiUsageController = controller
  portalApiUsageBusy.value = true
  portalApiUsageError.value = ''
  try {
    const { data } = await apiService.post(`${apiBaseUrl.value}/detect/account/api-usage`, {}, {
      signal: controller.signal,
      timeout: 10000,
      headers: { 'X-CSRF-Token': portalSession.value?.csrf_token || '' }
    })
    if (!controller.signal.aborted) portalApiUsage.value = data
  } catch (error) {
    if (!controller.signal.aborted) {
      portalApiUsageError.value = error.response?.status === 404
        ? '当前服务尚未加载用量接口。服务更新后可刷新重试。'
        : '暂时无法读取 API 用量，请刷新重试。'
    }
  } finally {
    if (!controller.signal.aborted) portalApiUsageBusy.value = false
  }
}

async function togglePortalOwnKey() {
  portalOwnKeyNotice.value = ''
  portalOwnKeyError.value = ''
  if (portalOwnKeyPlaintext.value) {
    clearTimeout(portalOwnKeyTimer)
    portalOwnKeyPlaintext.value = ''
    return
  }
  const controller = portalOwnKeyController
  if (!controller || controller.signal.aborted || portalOwnKeyBusy.value) return
  portalOwnKeyBusy.value = true
  try {
    const result = await portalAuthRequest('/auth/api-key/reveal', {}, { signal: controller.signal })
    if (controller.signal.aborted) return
    portalOwnKeyPlaintext.value = result.key
    portalOwnKeyTimer = setTimeout(() => { portalOwnKeyPlaintext.value = '' }, 60000)
  } catch (error) {
    if (!controller.signal.aborted) handlePortalKeyError(error)
  } finally {
    if (!controller.signal.aborted) portalOwnKeyBusy.value = false
  }
}

async function copyPortalOwnKey() {
  if (!portalOwnKeyPlaintext.value) return
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(portalOwnKeyPlaintext.value)
    } else {
      const input = document.createElement('textarea')
      input.value = portalOwnKeyPlaintext.value
      document.body.appendChild(input)
      try {
        input.select()
        if (!document.execCommand('copy')) throw new Error('copy failed')
      } finally {
        input.remove()
      }
    }
    if (portalOwnKeyPlaintext.value) portalOwnKeyNotice.value = 'Key 已复制。'
  } catch {
    portalOwnKeyError.value = '复制失败，请手动选择并复制 Key。'
  }
}

function formatTaskTime(value, type) {
  if (!value) return '—'
  return new Date(taskTimestamp(value, type)).toLocaleString('zh-CN', { hour12: false, timeZone: 'Asia/Shanghai' })
}

function taskTimestamp(value, type) {
  if (!value) return 0
  const timestamp = /(?:Z|[+-]\d{2}:\d{2})$/i.test(value)
    ? value : `${value}${type === 'search' ? 'Z' : '+08:00'}`
  return new Date(timestamp).getTime() || 0
}

function formatPortalKeyTime(value) {
  return new Date(`${value}Z`).toLocaleString('zh-CN', { hour12: false })
}

async function openSampleReport(sha256, { updateHistory = true, tab = null } = {}) {
  if (!/^[a-f\d]{64}$/i.test(sha256)) return
  const requestedTab = tab || new URLSearchParams(window.location.search).get('tab')
  const communityLink = requestedTab === 'community'
  const canParticipate = portalSession.value?.user.capabilities?.includes('community.participate') === true
  communityOnlyMode.value = !portalCanTrace.value && communityLink && canParticipate
  if (!portalCanTrace.value && !communityOnlyMode.value) {
    portalSearchMessage.value = '完整溯源报告需要账号具备公共溯源权限。'
    return
  }
  if (updateHistory) {
    const path = communityLink ? `/sample/${sha256}?tab=community` : `/sample/${sha256}`
    window.history.pushState({ sampleReport: sha256 }, '', path)
  }
  activePortalPage.value = 'sample-report'
  activeSampleReportTab.value = communityLink
    ? 'community' : 'detection'
  const normalizedSha = sha256.toLowerCase()
  communitySampleSha.value = normalizedSha
  communityLookupHash.value = normalizedSha
  if (communityOnlyMode.value) {
    cancelSampleReport()
    sampleDetail.value = null
    return
  }
  const hit = portalSearchResult.value?.hits?.find(item => item.sha256 === normalizedSha)
  await loadSampleReport(normalizedSha, hit)
}

function openCommunityByHash() {
  communityLookupError.value = ''
  if (!portalSession.value) {
    communityLookupError.value = '请先登录后查看样本讨论。'
    return
  }
  if (!portalSession.value.user.capabilities?.includes('community.participate')) {
    communityLookupError.value = '当前账号没有参与社区讨论的权限。'
    return
  }
  if (!isValidCommunityHash.value) {
    communityLookupError.value = '请输入完整的 64 位 SHA256。'
    return
  }
  const sha256 = communityLookupHash.value.trim().toLowerCase()
  communityLookupHash.value = sha256
  communitySampleSha.value = sha256
}

function selectSampleReportTab(tab) {
  activeSampleReportTab.value = tab
  const url = new URL(window.location.href)
  if (tab === 'community') url.searchParams.set('tab', 'community')
  else url.searchParams.delete('tab')
  window.history.replaceState(window.history.state, '', url)
}

function returnToSearch() {
  cancelSampleReport()
  if (window.history.state?.sampleReport) {
    window.history.back()
  } else {
    window.history.pushState({}, '', '/')
    activePortalPage.value = 'home'
  }
}

function handleSampleReportPopState() {
  const match = window.location.pathname.match(/^\/sample\/([a-f\d]{64})$/i)
  if (match && portalUser.value) {
    void openSampleReport(match[1], { updateHistory: false })
    return
  }
  if (activePortalPage.value === 'sample-report') activePortalPage.value = 'home'
}

function formatReportTimestamp(value) {
  if (!Number.isFinite(value)) return ''
  const date = new Date(value * 1000)
  return Number.isNaN(date.getTime()) ? '' : date.toISOString().replace('T', ' ').replace('.000Z', ' UTC')
}

function formatReport(value) {
  return JSON.stringify(value, null, 2)
}

function flattenProcessTree(nodes, depth = 0) {
  if (!Array.isArray(nodes)) return []
  return nodes.flatMap(node => {
    if (!node || typeof node !== 'object') return [String(node)]
    const process = `${'　'.repeat(depth)}${node.name || '未知进程'}${node.process_id ? ` (PID ${node.process_id})` : ''}`
    return [process, ...flattenProcessTree(node.children || [], depth + 1)]
  })
}

function behaviorEvidenceLabel(event) {
  if (typeof event === 'string') return event
  if (!event || typeof event !== 'object') return String(event ?? '')
  const preferred = event.command || event.command_line || event.path || event.file_path || event.hostname || event.name || event.description
  if (preferred) return String(preferred)
  return JSON.stringify(event)
}

function reportTypeLabel(type) {
  return ({ file: '基础报告', behavior: '行为报告', mitre: 'ATT&CK 报告' })[type] || type
}

async function submitPortalSearch({ lookupUrl = false } = {}) {
  const query = portalSearchQuery.value.trim()
  const searchSession = portalSession.value
  if (!query) {
    portalSearchMessage.value = portalRole.value === 'user'
      ? '请输入样本文件、URL 或 SHA256。'
      : '输入 SHA256、URL、域名、IP 或威胁线索开始搜索。'
    return
  }

  if (portalDetectedQueryType.value.key === 'restricted') {
    portalSearchResult.value = null
    portalSearchMessage.value = '普通用户可查询样本文件、URL 和 SHA256。此类搜索需要更高权限。'
    return
  }

  const type = portalDetectedQueryType.value
  const sampleDatabaseHashQuery = portalRole.value === 'user'
    && type.key === 'hash' && type.label === 'SHA256'
  if (loading.value) return
  if (type.key === 'url' && !lookupUrl) {
    await detectPortalUrl(query)
    return
  }
  clearPortalUrlDetection()
  resetResult()
  portalAnalysisDismissed.value = false
  portalSearchActive.value = true
  portalSearchResult.value = null
  const searchGeneration = ++portalSearchGeneration
  activePortalPage.value = 'home'
  portalSearchMessage.value = ''
  searchBuilderOpen.value = false
  portalSearchLoading.value = true
  try {
    let data
    if (sampleDatabaseHashQuery) {
      const response = await apiService.post(`${apiBaseUrl.value}/sample-search`,
        { value: query.toLowerCase() }, {
          timeout: 15000,
          headers: { 'X-CSRF-Token': searchSession?.csrf_token || '' }
        })
      data = response.data
    } else {
      const params = new URLSearchParams({ type: type.key, q: query })
      const response = await fetch(`/local-api/trace-search?${params.toString()}`)
      data = await response.json().catch(() => ({}))
      if (!response.ok) throw new Error(data.detail || '本地搜索服务暂不可用')
    }
    if (searchGeneration !== portalSearchGeneration || portalSession.value !== searchSession) return
    if (sampleDatabaseHashQuery) {
      portalSearchResult.value = null
      portalSearchActive.value = false
      setDetectionResult(data)
    } else {
      portalSearchResult.value = { query, type, ...data }
    }
    if (searchSession && portalSession.value === searchSession) {
      try {
        const bytes = crypto.getRandomValues(new Uint8Array(16))
        const requestId = Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('')
        const historyResponse = await fetch('/auth/tasks/search', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': searchSession.csrf_token },
          body: JSON.stringify({ request_id: requestId, query })
        })
        if (!historyResponse.ok) throw new Error('保存失败')
      } catch {
        if (searchGeneration === portalSearchGeneration) portalSearchMessage.value = '查询已完成，任务记录保存失败。'
      }
    }
  } catch (error) {
    if (searchGeneration !== portalSearchGeneration) return
    portalSearchResult.value = null
    portalSearchMessage.value = error.response?.data?.detail || error.message || '本地搜索服务暂不可用'
  } finally {
    if (searchGeneration === portalSearchGeneration) portalSearchLoading.value = false
  }
}

function clearPortalUrlDetection() {
  portalUrlController?.abort()
  portalUrlController = undefined
  portalUrlDetection.value = null
}

async function detectPortalUrl(query) {
  if (loading.value || !query) return
  returnToWorkbench()
  portalAnalysisDismissed.value = false
  if (!portalUser.value) nextTick(() => document.querySelector('.portal-analysis-page')?.scrollIntoView({ block: 'start' }))
  searchBuilderOpen.value = false
  const controller = new AbortController()
  portalUrlController = controller
  modelsOpen.value = []
  portalUrlDetection.value = { query, loading: true }
  try {
    const { data } = await apiService.post(`${apiBaseUrl.value}/dga/predict`, { input: query }, {
      timeout: 120000, signal: controller.signal,
      headers: { 'X-CSRF-Token': portalSession.value?.csrf_token || '' }
    })
    if (portalUrlController !== controller) return
    if (!urlVerdictLabels[data?.verdict] || !Array.isArray(data.models) || data.models.length !== urlDgaModelCount) {
      throw new Error('DGA 检测结果不完整，请稍后重试。')
    }
    portalUrlDetection.value = { query, result: data }
  } catch (error) {
    if (portalUrlController !== controller) return
    const detail = error.response?.data?.detail
    portalUrlDetection.value = { query, error: typeof detail === 'string' ? detail
      : error.response ? 'DGA 检测服务暂不可用，请稍后重试。' : error.message || 'DGA 检测未完成。' }
  }
}

function clearPortalSearchResult() {
  portalSearchResult.value = null
  portalSearchMessage.value = ''
}

function classifyPortalQuery(query) {
  const value = query.trim()
  const hash = value.match(/^(?:(md5|sha1|sha256)\s*:\s*)?([a-f\d]+)$/i)
  if (hash && [32, 40, 64].includes(hash[2].length)) {
    const algorithms = { 32: 'MD5', 40: 'SHA1', 64: 'SHA256' }
    return { key: 'hash', label: hash[1]?.toUpperCase() || algorithms[hash[2].length] }
  }

  if (/^(?:https?:\/\/|ftp:\/\/|www\.)/i.test(value) || /\.[a-z]{2,}(?:[/?#].*|:\d+(?:[/?#].*)?)$/i.test(value)) {
    return { key: 'url', label: 'URL' }
  }

  const ipv4 = value.match(/^(\d{1,3})(?:\.(\d{1,3})){3}$/)
  if (ipv4 && value.split('.').every(part => Number(part) <= 255)) {
    return { key: 'ip', label: 'IP 地址' }
  }

  if (/\.(?:exe|dll|sys|scr|msi|docx?|xlsx?|pdf|zip|7z|rar)$/i.test(value)) {
    return { key: 'file', label: '文件名' }
  }

  if (/^(?:[a-z\d](?:[a-z\d-]*[a-z\d])?\.)+[a-z]{2,}$/i.test(value)) {
    return { key: 'domain', label: '域名' }
  }

  if (/^CVE-\d{4}-\d{4,}$/i.test(value)) {
    return { key: 'cve', label: 'CVE' }
  }

  if (/^T\d{4}(?:\.\d{3})?$/i.test(value)) {
    return { key: 'attack', label: 'ATT&CK 技术' }
  }

  return { key: 'intel', label: '威胁情报关键词' }
}

async function focusPortalSearch() {
  returnToWorkbench()
  activePortalPage.value = 'home'
  await nextTick()
  portalSearchInput.value?.focus()
}

const searchUploadMenu = ref(null)
const searchBatchUpload = ref(null)
const searchDragDepth = ref(0)
const readingSearchDrop = ref(false)

async function dropSearchFiles(event) {
  searchDragDepth.value = 0
  if (loading.value || readingSearchDrop.value) return
  const session = portalSession.value
  readingSearchDrop.value = true
  try {
    const { files, hasDirectory } = await readDroppedFiles(event.dataTransfer, {
      allowDirectories: portalCanBatch.value, maxFiles: portalCanBatch.value ? 100 : 1
    })
    if (portalSession.value !== session) return
    closeSearchUploadMenu()
    if (portalCanBatch.value) searchBatchUpload.value?.acceptFiles(files, hasDirectory)
    else void uploadFile(files[0])
  } catch (error) {
    ElMessage.warning(error.message || '无法读取拖入的文件，请重新选择。')
  } finally { readingSearchDrop.value = false }
}

function closeSearchUploadMenu(restoreFocus = false) {
  const menu = searchUploadMenu.value
  if (!menu?.open) return
  menu.open = false
  if (restoreFocus) menu.querySelector('summary')?.focus()
}

function leaveSearchUploadMenu(event) {
  if (!event.currentTarget.contains(event.relatedTarget)) closeSearchUploadMenu()
}

function chooseSearchUpload(kind) {
  closeSearchUploadMenu(true)
  if (!loading.value) searchBatchUpload.value?.openPicker(kind)
}

async function selectSearchFile() {
  portalSearchResult.value = null
  portalSearchMessage.value = ''
  activeToolTab.value = 'file'
  await nextTick()
  if (!loading.value) fileInput.value?.click()
}

let identityStorage
try { identityStorage = window.localStorage } catch { /* Use page memory. */ }
const apiService = axios.create({
  timeout: 600000,
  headers: { 'X-Client-ID': getClientId(identityStorage, window.crypto) }
})

const showSection = ref('fileInfo')
const portalTheme = ref(localStorage.getItem('nkamg-portal-theme') === 'light' ? 'light' : 'dark')
function togglePortalTheme() {
  portalTheme.value = portalTheme.value === 'dark' ? 'light' : 'dark'
  localStorage.setItem('nkamg-portal-theme', portalTheme.value)
}
const modelsOpen = ref(['modelCatalog', 'sampleLibrary'])
const loading = ref(false)
const lastDetectionFile = ref(null)
let lastFileDigest = ''
const redetectInput = ref(null)
const redetectExpectedSha = ref('')
const durationEstimate = ref(null)
const waitStartedAt = ref(0)
const waitNow = ref(Date.now())
function clockText(seconds) {
  if (seconds == null) return '—'
  const n = Math.max(0, Math.floor(seconds))
  return [Math.floor(n / 60), n % 60].map(v => String(v).padStart(2, '0')).join(':')
}
let waitClock
const elapsedWait = computed(() => {
  const seconds = Math.max(0, Math.floor((waitNow.value - waitStartedAt.value) / 1000))
  return seconds < 60 ? `${seconds} 秒` : `${Math.floor(seconds / 60)} 分 ${seconds % 60} 秒`
})
watch(loading, value => {
  clearInterval(waitClock)
  if (value) {
    waitStartedAt.value = Date.now()
    waitNow.value = Date.now()
    waitClock = setInterval(() => { waitNow.value = Date.now() }, 1000)
  }
}, { flush: 'sync' })
async function requestRedetection() {
  if (loading.value) return
  if (!window.confirm('重新检测将提交当前模型分析并计入检测用量，完成后更新数据库中的模型结果。是否继续？')) return
  redetectExpectedSha.value = uploadResult.value?.sha256 || uploadResult.value?.query_hash || ''
  const file = lastDetectionFile.value
  if (file && redetectExpectedSha.value && lastFileDigest === redetectExpectedSha.value.toLowerCase()) {
    await uploadFile(file, { forceModels: true })
  } else {
    ElMessage.info('请选择此报告对应的原始样本，系统会校验 SHA256 后重新检测')
    redetectInput.value?.click()
  }
}
async function selectRedetectionFile(event) {
  const file = event.target.files?.[0]
  event.target.value = ''
  if (!file || loading.value) return
  if (file.size > maxUploadSize.value) { ElMessage.warning('文件超过上传大小限制'); return }
  try {
    const sha = await hashFile(file)
    if (redetectExpectedSha.value && sha !== redetectExpectedSha.value.toLowerCase()) {
      ElMessage.error('所选文件与当前报告的 SHA256 不一致'); return
    }
    await uploadFile(file, { forceModels: true })
  } catch (error) { ElMessage.error(error.message || '无法读取样本') }
}

const maxUploadSize = ref(100 * 1024 * 1024)
const detectionMessage = ref('正在检测，可刷新页面继续等待')
const detectionFailure = ref(null)
const detectionAbort = new AbortController()
const TASK_KEY = 'aidefender_detection_task'
const TASK_PHASE_KEY = 'aidefender_detection_phase'
function detectionContext() {
  const session = portalSession.value
  return { userId: session?.user.id ?? null, csrfToken: session?.csrf_token || '' }
}
function detectionStorageKey(key, context) {
  return context.userId == null ? key : `${key}_user_${context.userId}`
}
function detectionContextIsCurrent(context) {
  return (portalSession.value?.user.id ?? null) === context.userId
}
function detectionQueryPath(context) {
  return context.userId == null ? '/detect/tasks/query' : '/detect/account/tasks/query'
}
const uploadResult = ref(null)
const localFileInfo = ref(null)
const apiBaseUrl = ref('/api-backend')
installSecureTransport(apiService, apiBaseUrl.value)
const modelService = ref({ connected: false, ready: false, model_count: 0 })
const checkingModels = ref(true)
const stats = ref({ available: false, reason: '正在读取样本库统计…' })
const statsLoading = ref(false)
let modelHealthTimer
const fileInput = ref(null)
const resultSection = ref(null)
const hashQuery = ref('')
const searching = ref(false)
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
const sectionOptions = [
  { label: '基础信息', value: 'fileInfo' },
  { label: '模型检测', value: 'modelDetection' }
]

const peInfo = computed(() => uploadResult.value?.pe_info || {})

const modelResults = computed(() => {
  const results = uploadResult.value?.exe_result || uploadResult.value?.results || {}
  return Object.fromEntries(Object.entries(results).filter(([model]) => model !== '集成结果' && model !== 'error'))
})

const ensembleResult = computed(() => {
  const results = uploadResult.value?.exe_result || uploadResult.value?.results || {}
  return results['集成结果'] || null
})

const isModelReport = computed(() => hasVisibleModelReport(uploadResult.value))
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
const reportMetrics = computed(() => ensembleMetrics(
  ensembleResult.value, uploadResult.value?.stored_model_report, modelRows.value
))
const verdictModelSummary = computed(() => getVerdictModelSummary(
  ensembleLabel.value, ensembleResult.value, uploadResult.value?.stored_model_report, modelRows.value
))
const groupModelsByFeature = ref(false)
const modelFeatureOrder = ['Raw Byte', 'Byte Statistics', 'PE Structure', 'Imports', 'Strings', 'Opcode', 'Function Embedding', 'Control-Flow Graph', 'Image Features', 'Hash & Metadata']
const modelFeatureMap = {
  MalConv: 'Raw Byte', MalConv2: 'Raw Byte', ByteTransformer: 'Raw Byte',
  SaxeBerlinDNN: 'Byte Statistics', EmberDNN: 'Byte Statistics', NatarajKNN: 'Byte Statistics',
  DrebinSVM: 'PE Structure', DL4MD: 'PE Structure', PEMinerRF: 'PE Structure',
  DrebinImport: 'Imports', ALOHANet: 'Imports', EmberGBDT_Import: 'Imports',
  RaffFeatureNet: 'Strings', DrebinString: 'Strings',
  OpcodeLSTM: 'Opcode', OpcodeTransformer: 'Opcode', OpcodeStatNet: 'Opcode',
  AsmEmbedNet: 'Function Embedding',
  MalGraph: 'Control-Flow Graph', CFGGAT: 'Control-Flow Graph', CFGGCN: 'Control-Flow Graph', CFGDGCNN: 'Control-Flow Graph', CallGraphGNN: 'Control-Flow Graph', GraphStatNet: 'Control-Flow Graph',
  GrayscaleCNN: 'Image Features', InceptionV3: 'Image Features', IMCFN: 'Image Features', ColorCNN: 'Image Features', MarkovCNN: 'Image Features', EntropyMapCNN: 'Image Features',
  HashEmbedNet: 'Hash & Metadata', MetadataNet: 'Hash & Metadata', ResourceNet: 'Hash & Metadata'
}
const groupedModelRows = computed(() => modelFeatureOrder.map(name => ({ name, rows: modelRows.value.filter(row => (modelFeatureMap[row.model] || 'Hash & Metadata') === name) })).filter(group => group.rows.length))
const featureShortNames = {
  'Raw Byte': 'Raw Byte', 'Byte Statistics': '字节统计', 'PE Structure': 'PE 结构',
  Imports: '导入表', Strings: '字符串', Opcode: '操作码', 'Function Embedding': '函数嵌入',
  'Control-Flow Graph': '控制流图', 'Image Features': '图像特征', 'Hash & Metadata': '哈希元数据'
}
const groupedModelSummaries = computed(() => groupedModelRows.value.map(group => {
  const validRows = group.rows.filter(row => ['Malicious', 'Benign'].includes(row.result))
  const malicious = validRows.filter(row => row.result === 'Malicious').length
  return { name: group.name, total: validRows.length, malicious, percent: validRows.length ? Math.round((malicious / validRows.length) * 1000) / 10 : null }
}))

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

watch([activePortalPage, portalSession, portalAnalysisVisible], ([page, session, analysisVisible]) => {
  clearPortalOwnKey()
  clearPortalApiUsage()
  clearPortalAdmin()
  if (page === 'admin' && session) void loadPortalAdmin()
  if (page === 'api-keys' && session) {
    void loadPortalOwnKey()
  }
  if (['api-keys', 'api-docs'].includes(page) && session) void loadPortalApiUsage()
  resetTaskLists()
  if (session && (page === 'tasks' || (page === 'home' && !analysisVisible))) {
    void loadPortalTasks()
    void loadPortalDetections()
  }
})

onMounted(async () => {
  await restorePortalSession()
  window.addEventListener('pagehide', notifyPageLeave)
  window.addEventListener('popstate', handleSampleReportPopState)
  loading.value = Boolean(localStorage.getItem(detectionStorageKey(TASK_KEY, detectionContext())))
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
  clearInterval(waitClock)
  portalAdminController?.abort()
  clearPortalOwnKey()
  clearPortalApiUsage()
  clearInterval(portalCodeTimer)
  cancelSampleReport()
  notifyPageLeave()
  window.removeEventListener('pagehide', notifyPageLeave)
  window.removeEventListener('popstate', handleSampleReportPopState)
  detectionAbort.abort()
  window.clearInterval(modelHealthTimer)
})

function notifyPageLeave() {
  clearPortalOwnKey()
  clearPortalApiUsage()
  if (portalSession.value) return
  const taskId = localStorage.getItem(TASK_KEY)
  if (loading.value && taskId && window.nkamgSecureFetch) {
    window.nkamgSecureFetch(`${apiBaseUrl.value}/detect/tasks/leave`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...(portalSession.value ? { 'X-CSRF-Token': portalSession.value.csrf_token } : {}) },
      body: JSON.stringify({ task_id: taskId }),
      keepalive: true
    }).catch(() => {})
  }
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
  if (statsLoading.value) return
  statsLoading.value = true
  stats.value = { available: false, reason: '正在读取样本库统计…' }
  try {
    const { data } = await apiService.get(`${apiBaseUrl.value}/public/stats`, { timeout: 15000 })
    stats.value = data?.available === true ? data : { available: false, reason: '样本库统计暂不可用' }
  } catch {
    stats.value = { available: false, reason: '暂时无法读取样本库统计' }
  } finally {
    statsLoading.value = false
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

function returnToWorkbench() {
  clearPortalUrlDetection()
  portalSearchGeneration += 1
  portalSearchLoading.value = false
  portalSearchActive.value = false
  portalSearchResult.value = null
  portalSearchMessage.value = ''
  portalAnalysisDismissed.value = true
  if (!loading.value) resetResult()
  activePortalPage.value = 'home'
}

function returnFromDetection() {
  const batchId = reportBatchId.value
  returnToWorkbench()
  if (batchId) openBatchTasks(batchId, true)
}

function openBatchDetectionReport({ batchId, item }) {
  if (loading.value || !portalCanBatch.value || !item.result) return
  returnToWorkbench()
  reportBatchId.value = batchId
  portalAnalysisDismissed.value = false
  const result = item.result
  const verdict = result.is_malicious ? 'Malicious' : 'Benign'
  setDetectionResult({
    filename: item.relative_path,
    sha256: item.sha256,
    file_size: item.file_size,
    file_type: 'PE',
    is_pe: true,
    pe_structure_checked: false,
    detection_time: item.updated_at,
    exe_result: result.exe_result || { '集成结果': { result: verdict } }
  })
  showSection.value = 'modelDetection'
}

function resetResult() {
  lastDetectionFile.value = null
  reportBatchId.value = ''
  localFileInfo.value = null
  detectionFailure.value = null
  uploadResult.value = null
  showSection.value = 'fileInfo'
  modelsOpen.value = ['modelCatalog', 'sampleLibrary']
  void detectionStatsPanel.value?.refresh()
}

async function searchSample() {
  lastDetectionFile.value = null
  localFileInfo.value = null
  if (!/^[0-9a-fA-F]{64}$/.test(hashQuery.value)) {
    ElMessage.warning('请输入64位十六进制SHA256')
    return
  }
  searching.value = true
  modelsOpen.value = []
  try {
    const response = await apiService.post(`${apiBaseUrl.value}/sample-search`, { value: hashQuery.value.toLowerCase() }, {
      timeout: 15000,
      headers: { 'X-CSRF-Token': portalSession.value?.csrf_token || '' }
    })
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

async function uploadFile(file, options = {}) {
  if (loading.value) return
  if (file.size > maxUploadSize.value) {
    ElMessage.warning(`文件超过大小限制：${formatFileSize(maxUploadSize.value)}`)
    return
  }
  returnToWorkbench()
  portalAnalysisDismissed.value = false
  resetResult()
  modelsOpen.value = []
  lastFileDigest = ''
  lastDetectionFile.value = file
  durationEstimate.value = null
  loading.value = true
  const randomBytes = new Uint8Array(16)
  window.crypto.getRandomValues(randomBytes)
  const requestId = Array.from(randomBytes, byte => byte.toString(16).padStart(2, '0')).join('')
  const context = detectionContext()
  const taskKey = detectionStorageKey(TASK_KEY, context)
  const phaseKey = detectionStorageKey(TASK_PHASE_KEY, context)
  // Save the request ID before uploading: refreshing after server acceptance
  // but before the POST response arrives can still recover the existing task.
  localStorage.setItem(taskKey, requestId)
  localStorage.setItem(phaseKey, 'preparing')
  try {
    const response = await submitWithPreflight({ file, api: apiService, baseUrl: apiBaseUrl.value,
      requestId, hashFile: async (...args) => {
        const digest = await hashFile(...args)
        if (options.forceModels && digest !== redetectExpectedSha.value.toLowerCase()) throw new Error('文件与当前报告不匹配')
        if (lastDetectionFile.value === file) lastFileDigest = digest
        return digest
      }, signal: detectionAbort.signal, forceModels: options.forceModels === true,
      onEstimate: estimate => { durationEstimate.value = estimate },
      csrfToken: context.csrfToken, isCurrent: () => detectionContextIsCurrent(context),
      onFileInfo: info => { localFileInfo.value = info },
      onPhase: (phase, percent) => {
        localStorage.setItem(phaseKey, phase)
        detectionMessage.value = phase === 'preparing' ? `正在读取文件${percent == null ? '' : ` · ${percent}%`}`
          : phase === 'preflight' ? '正在查询样本库…'
            : '正在上传并准备检测…'
      }
    })
    if (!detectionContextIsCurrent(context)) return
    if (response.data?.task_id) {
      localStorage.setItem(taskKey, response.data.task_id)
      localStorage.setItem(phaseKey, 'accepted')
      await pollDetectionTask(response.data.task_id, context)
    } else {
      clearSavedTask(context)
      setDetectionResult(response.data)
      ElMessage.success('检测完成')
    }
  } catch (error) {
    if (detectionAbort.signal.aborted) return
    if (!detectionContextIsCurrent(context)) return
    if (!error.response && localStorage.getItem(phaseKey) === 'uploading') {
      // A network failure does not prove the server rejected the upload.
      await pollDetectionTask(requestId, context)
      return
    }
    clearSavedTask(context)
    showDetectionFailure({ error: error.response?.data?.detail || error.message,
      error_code: error.response?.data?.error_code, retryable: error.response?.data?.retryable })
  } finally {
    loading.value = false
    void detectionStatsPanel.value?.refresh()
  }
}

async function restoreDetectionTask() {
  const context = detectionContext()
  const taskId = localStorage.getItem(detectionStorageKey(TASK_KEY, context))
  if (!taskId) return
  try {
    const { data } = await apiService.post(`${apiBaseUrl.value}${detectionQueryPath(context)}`, { task_id: taskId }, { timeout: 10000 })
    if (!detectionContextIsCurrent(context)) return
    if (['failed', 'cancelled'].includes(data?.status)) {
      clearSavedTask(context)
      loading.value = false
      return
    }
    if (data?.status === 'completed') {
      clearSavedTask(context)
      loading.value = false
      // A page refresh can restore a task after the server has already
      // completed it. Keep the completed report visible instead of only
      // clearing the local task marker and leaving the workbench blank.
      const result = data.result || data.data?.result || data.report || data.data
      if (result && typeof result === 'object') setDetectionResult(result)
      return
    }
  } catch (error) {
    if (!detectionContextIsCurrent(context)) return
    if (error.response?.status === 404 && localStorage.getItem(detectionStorageKey(TASK_PHASE_KEY, context)) !== 'uploading') {
      clearSavedTask(context)
      loading.value = false
      resetResult()
      return
    }
  }
  await pollDetectionTask(taskId, context)
}

function clearSavedTask(context) {
  localStorage.removeItem(detectionStorageKey(TASK_KEY, context))
  localStorage.removeItem(detectionStorageKey(TASK_PHASE_KEY, context))
}

async function pollDetectionTask(taskId, context) {
  loading.value = true
  let missingCount = 0
  let connectionErrors = 0
  try {
    while (!detectionAbort.signal.aborted && detectionContextIsCurrent(context)) {
      let response
      try {
        response = await apiService.post(`${apiBaseUrl.value}${detectionQueryPath(context)}`, { task_id: taskId }, {
          timeout: 15000, signal: detectionAbort.signal
        })
        missingCount = 0
        connectionErrors = 0
      } catch (error) {
        if (detectionAbort.signal.aborted || !detectionContextIsCurrent(context)) return
        if (error.response?.status === 404) {
          const uploading = localStorage.getItem(detectionStorageKey(TASK_PHASE_KEY, context)) === 'uploading'
          if (!uploading || ++missingCount >= 12) {
            clearSavedTask(context)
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
      if (!detectionContextIsCurrent(context)) return
      const task = response.data || {}
      if (task.status === 'completed') {
        setDetectionResult(task.result || {})
        clearSavedTask(context)
        ElMessage.success('检测完成')
        return
      }
      if (task.status === 'failed' || task.status === 'cancelled') {
        showDetectionFailure(task)
        return
      }
      localStorage.setItem(detectionStorageKey(TASK_PHASE_KEY, context), 'accepted')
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

function modelScorePercent(score) {
  const value = Number(score)
  if (!Number.isFinite(value)) return 0
  return Math.max(0, Math.min(100, value <= 1 ? value * 100 : value))
}

function formatModelScore(score) {
  const value = modelScorePercent(score)
  return `${Math.round(value * 100) / 100}`
}

function modelScoreColor(score) {
  const value = modelScorePercent(score)
  if (value >= 50) return '#ef5660'
  const hue = Math.round(145 - (value / 50) * 105)
  return `hsl(${hue} 62% 46%)`
}

function modelCompletionStyle(result) {
  const total = Number(result?.total_models) || 0
  const ok = Math.max(0, Math.min(total, Number(result?.ok_models) || 0))
  const percent = total ? (ok / total) * 100 : 0
  return { '--completion-percent': `${percent}%` }
}

function modelScoreCardStyle(score) {
  const value = modelScorePercent(score)
  if (!Number.isFinite(Number(score))) return {}
  if (value >= 50) {
    // 所有 50 分以上使用同一档浅红色，100 分不再继续加深卡片背景。
    return { backgroundColor: 'rgba(239, 86, 96, .075)', borderColor: 'rgba(224, 91, 101, .34)' }
  }
  // 低于 50 分的卡片跟随主题，黄色只用于分数和进度条。
  return {}
}
</script>



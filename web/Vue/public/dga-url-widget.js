(() => {
  if (window.__nkamgDgaUrlWidget) return
  window.__nkamgDgaUrlWidget = true
  let dgaSubmitted = false

  const syncCatalogVisibility = () => {
    const urlTab = document.querySelector('#tool-tab-url')
    const catalog = document.querySelector('.models-collapse')
    if (!urlTab || !catalog) return false
    const isUrlSelected = urlTab.getAttribute('aria-selected') === 'true'
    if (isUrlSelected && dgaSubmitted) {
      catalog.style.setProperty('display', 'none', 'important')
    } else {
      catalog.style.removeProperty('display')
    }
    return true
  }

  const attach = () => {
    syncCatalogVisibility()
    document.querySelector('#tool-tab-url .tab-status')?.remove()
    let panel = document.querySelector('.url-panel-content')
    if (panel?.dataset.dgaReady === 'true') return true

    if (panel) {
      const description = panel.querySelector('p')
      if (!description) return false
      panel.dataset.dgaReady = 'true'
      description.textContent = '分析 URL 主机名的 DGA 特征，不会访问网站或跟随跳转。'
      panel.querySelector('.development-note')?.remove()
    } else {
      const uploadPanel = document.querySelector('.upload-zone')
      if (!uploadPanel) return false
      panel = document.createElement('section')
      panel.className = 'dga-url-widget-panel'
      panel.setAttribute('aria-label', 'URL DGA 检测')
      panel.innerHTML = '<h2>URL DGA 检测</h2><p>分析 URL 主机名的 DGA 特征，不会访问网站或跟随跳转。</p>'
      uploadPanel.insertAdjacentElement('afterend', panel)
      panel.dataset.dgaReady = 'true'
    }

    const form = document.createElement('form')
    form.className = 'dga-url-widget-form'
    const input = document.createElement('input')
    input.type = 'text'
    input.maxLength = 2048
    input.autocomplete = 'url'
    input.placeholder = '请输入要检测的域名或 URL'
    input.setAttribute('aria-label', '输入要检测的域名或URL')
    const button = document.createElement('button')
    button.type = 'submit'
    button.className = 'dga-url-widget-button'
    button.textContent = '开始检测'
    form.append(input, button)

    const status = document.createElement('div')
    status.className = 'dga-url-widget-status'
    status.setAttribute('role', 'status')
    status.setAttribute('aria-live', 'polite')
    const output = document.createElement('div')
    output.className = 'dga-url-widget-output'
    panel.append(form, status, output)

    const urlTab = document.querySelector('#tool-tab-url')
    const tabs = [...document.querySelectorAll('#tool-tab-file, #tool-tab-url, #tool-tab-search')]
    for (const tab of tabs) {
      tab.addEventListener('click', () => {
        if (tab.id !== 'tool-tab-url') dgaSubmitted = false
        window.requestAnimationFrame(syncCatalogVisibility)
      })
    }
    if (urlTab) {
      const observer = new MutationObserver(syncCatalogVisibility)
      observer.observe(urlTab, { attributes: true, attributeFilter: ['aria-selected'] })
    }

    form.addEventListener('submit', async event => {
      event.preventDefault()
      if (button.disabled) return
      const value = input.value.trim()
      if (!value || value.length > 2048) {
        status.textContent = '请输入不超过2048个字符的域名或URL。'
        status.className = 'dga-url-widget-status is-error'
        return
      }

      button.disabled = true
      input.disabled = true
      dgaSubmitted = true
      syncCatalogVisibility()
      output.replaceChildren()
      let seconds = 0
      status.textContent = '请求已提交，正在排队或检测；请保持当前页面打开（0 秒）'
      status.className = 'dga-url-widget-status is-waiting'
      const timer = window.setInterval(() => {
        seconds += 1
        status.textContent = `请求已提交，正在排队或检测；请保持当前页面打开（${seconds} 秒）`
      }, 1000)
      const controller = new AbortController()
      const timeout = window.setTimeout(() => controller.abort(), 120000)

      try {
        if (typeof window.nkamgSecureFetch !== 'function') throw new Error('加密传输客户端尚未初始化')
        // URL DGA is a public tool. The account probe is only used to attach
        // CSRF to an authenticated request. A temporary auth-service failure
        // must not block a guest request when the DGA endpoint is available.
        let sessionResponse = null
        let session = {}
        try {
          sessionResponse = await fetch('/auth/me', { credentials: 'same-origin', cache: 'no-store', signal: controller.signal })
          session = await sessionResponse.json().catch(() => ({}))
        } catch (error) {
          if (error.name === 'AbortError') throw error
        }
        const headers = { 'Content-Type': 'application/json' }
        if (sessionResponse?.ok && session.csrf_token) headers['X-CSRF-Token'] = session.csrf_token
        const response = await window.nkamgSecureFetch('/api-backend/dga/predict', {
          method: 'POST',
          headers,
          body: JSON.stringify({ input: value }),
          signal: controller.signal
        })
        const data = await response.json().catch(() => ({}))
        if (!response.ok) throw new Error(data.detail || '域名检测服务暂不可用，请稍后重试')
        renderResult(output, data)
        status.textContent = ''
        status.className = 'dga-url-widget-status'
      } catch (error) {
        status.textContent = error.name === 'AbortError'
          ? '域名检测等待超时，请稍后重新提交。'
          : error.message || '域名检测服务暂不可用，请稍后重试。'
        status.className = 'dga-url-widget-status is-error'
      } finally {
        window.clearInterval(timer)
        window.clearTimeout(timeout)
        button.disabled = false
        input.disabled = false
      }
    })
    return true
  }

  function renderResult(container, data) {
    const verdict = Number(data.verdict)
    const label = verdict === 0 ? '未检出 DGA 特征' : verdict === 1 ? '检出 DGA 特征' : verdict === 2 ? '疑似 DGA' : ''
    const state = verdict === 0 ? 'safe' : verdict === 1 ? 'malicious' : 'suspicious'
    if (!label || !Array.isArray(data.models) || data.models.length !== 10) {
      throw new Error('DGA检测结果不完整，请稍后重试')
    }

    const hero = document.createElement('section')
    hero.className = `dga-url-widget-result is-${state}`
    hero.setAttribute('aria-label', `检测结果：${label}`)
    const icon = document.createElement('span')
    icon.className = 'dga-url-widget-icon'
    icon.setAttribute('aria-hidden', 'true')
    icon.textContent = verdict === 0 ? '✓' : verdict === 1 ? '!' : '?'

    const summary = document.createElement('div')
    summary.className = 'dga-url-widget-result-summary'
    const eyebrow = document.createElement('span')
    eyebrow.className = 'dga-url-widget-result-eyebrow'
    eyebrow.textContent = 'DGA 综合判定'
    const title = document.createElement('strong')
    title.textContent = label
    const domain = document.createElement('span')
    domain.className = 'dga-url-widget-domain'
    domain.textContent = String(data.hostname || '')
    const explanation = document.createElement('span')
    explanation.className = 'dga-url-widget-explanation'
    summary.append(eyebrow, title, domain)
    if (verdict === 2) {
      explanation.textContent = '模型证据不足或结果存在分歧，建议进一步核查'
      summary.append(explanation)
    }

    const metrics = document.createElement('div')
    metrics.className = 'dga-url-widget-metrics'
    for (const [name, value] of [
      ['排队等待', formatDuration(data.queue_wait_ms)],
      ['模型推理', formatDuration(data.duration_ms)],
      ['模型版本', String(data.model_version || '—')]
    ]) {
      const metric = document.createElement('div')
      metric.className = 'dga-url-widget-metric'
      const key = document.createElement('span')
      key.textContent = name
      const val = document.createElement('strong')
      val.textContent = value
      metric.append(key, val)
      metrics.append(metric)
    }
    hero.append(icon, summary, metrics)
    container.append(hero)

    const modelsSection = document.createElement('section')
    modelsSection.className = 'dga-url-widget-models'
    const heading = document.createElement('div')
    heading.className = 'dga-url-widget-models-heading'
    const headingTitle = document.createElement('strong')
    headingTitle.textContent = '十个模型的独立输出'
    const count = document.createElement('span')
    count.textContent = '10 / 10 已完成'
    heading.append(headingTitle, count)
    const tableWrap = document.createElement('div')
    tableWrap.className = 'dga-url-widget-table-wrap'
    const table = document.createElement('table')
    table.className = 'dga-url-widget-table'
    const thead = document.createElement('thead')
    const headerRow = document.createElement('tr')
    for (const label of ['序号', '检测模型', '模型分数', 'p-value', '结果']) {
      const th = document.createElement('th')
      th.scope = 'col'
      th.textContent = label
      headerRow.append(th)
    }
    thead.append(headerRow)
    const tbody = document.createElement('tbody')

    for (const [index, model] of data.models.entries()) {
      const modelVerdict = Number(model.verdict)
      const modelState = modelVerdict === 0 ? 'safe' : modelVerdict === 1 ? 'malicious' : modelVerdict === 2 ? 'suspicious' : 'unknown'
      const modelLabel = modelVerdict === 0 ? '未检出 DGA' : modelVerdict === 1 ? '检出 DGA' : modelVerdict === 2 ? '疑似 DGA' : '未知'
      const row = document.createElement('tr')
      row.className = `is-${modelState}`
      const numberCell = document.createElement('td')
      numberCell.className = 'dga-url-widget-row-number'
      numberCell.textContent = String(index + 1).padStart(2, '0')
      const nameCell = document.createElement('th')
      nameCell.scope = 'row'
      nameCell.className = 'dga-url-widget-model-name'
      nameCell.textContent = String(model.name || `模型 ${index + 1}`)
      const scoreCell = document.createElement('td')
      scoreCell.textContent = formatScore(model.score)
      const pValueCell = document.createElement('td')
      pValueCell.className = 'dga-url-widget-pvalue'
      pValueCell.textContent = formatScore(model.p_value)
      const verdictCell = document.createElement('td')
      const badge = document.createElement('span')
      badge.className = `dga-url-widget-model-verdict is-${modelState}`
      badge.textContent = modelLabel
      verdictCell.append(badge)
      row.append(numberCell, nameCell, scoreCell, pValueCell, verdictCell)
      tbody.append(row)
    }
    table.append(thead, tbody)
    tableWrap.append(table)
    const note = document.createElement('p')
    note.className = 'dga-url-widget-model-note'
    note.textContent = '模型分数与 p-value 用于展示各模型输出，不代表经过校准的恶意概率。'
    modelsSection.append(heading, tableWrap, note)
    container.append(modelsSection)
  }

  function formatScore(value) {
    const number = Number(value)
    return Number.isFinite(number) ? number.toFixed(4) : '—'
  }

  function formatDuration(value) {
    const ms = Number(value)
    if (!Number.isFinite(ms)) return '—'
    return ms < 1000 ? `${Math.round(ms)} ms` : `${(ms / 1000).toFixed(2)} 秒`
  }

  let attempts = 0
  const timer = window.setInterval(() => {
    attempts += 1
    if (attach() || attempts >= 200) window.clearInterval(timer)
  }, 50)
  if (document.readyState !== 'loading') attach()
  else document.addEventListener('DOMContentLoaded', attach, { once: true })
})()

(() => {
  if (window.__nkamgDgaUrlWidget) return
  window.__nkamgDgaUrlWidget = true

  const syncCatalogVisibility = () => {
    const urlTab = document.querySelector('#tool-tab-url')
    const catalog = document.querySelector('.models-collapse')
    if (!urlTab || !catalog) return false
    if (urlTab.getAttribute('aria-selected') === 'true') {
      catalog.style.setProperty('display', 'none', 'important')
    } else {
      catalog.style.removeProperty('display')
    }
    return true
  }

  const attach = () => {
    syncCatalogVisibility()
    let panel = document.querySelector('.url-panel-content')
    if (panel?.dataset.dgaReady === 'true') return true

    if (panel) {
      const description = panel.querySelector('p')
      if (!description) return false
      panel.dataset.dgaReady = 'true'
      description.textContent = '分析 URL 中域名的 DGA 特征，不会访问网站或跟随跳转。'
      panel.querySelector('.development-note')?.remove()
    } else {
      const uploadPanel = document.querySelector('.upload-zone')
      if (!uploadPanel) return false
      panel = document.createElement('section')
      panel.className = 'dga-url-widget-panel'
      panel.setAttribute('aria-label', 'URL域名检测')
      panel.innerHTML = '<div class="eyebrow">URL / DOMAIN ANALYSIS</div><h2>URL 域名检测</h2><p>分析 URL 中域名的 DGA 特征，不会访问网站或跟随跳转。</p>'
      uploadPanel.insertAdjacentElement('afterend', panel)
      panel.dataset.dgaReady = 'true'
    }

    const form = document.createElement('form')
    form.className = 'dga-url-widget-form'
    const input = document.createElement('input')
    input.type = 'text'
    input.maxLength = 2048
    input.autocomplete = 'url'
    input.placeholder = '输入域名或 URL，例如 https://example.com/path'
    input.setAttribute('aria-label', '输入要检测的域名或URL')
    const button = document.createElement('button')
    button.type = 'submit'
    button.className = 'dga-url-widget-button'
    button.textContent = '检测 URL'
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
      tab.addEventListener('click', () => window.requestAnimationFrame(syncCatalogVisibility))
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
        const response = await fetch('/api-backend/dga/predict', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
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
    const label = verdict === 0 ? '安全' : verdict === 1 ? '恶意' : verdict === 2 ? '可疑' : ''
    if (!label || !Array.isArray(data.models) || data.models.length !== 10) {
      throw new Error('DGA检测结果不完整，请稍后重试')
    }
    const card = document.createElement('div')
    const state = verdict === 0 ? 'safe' : verdict === 1 ? 'malicious' : 'suspicious'
    card.className = `dga-url-widget-result is-${state}`
    const icon = document.createElement('span')
    icon.className = 'dga-url-widget-icon'
    icon.setAttribute('aria-hidden', 'true')
    icon.textContent = verdict === 0 ? '✓' : verdict === 1 ? '!' : '?'
    const text = document.createElement('div')
    text.className = 'dga-url-widget-result-text'
    const title = document.createElement('strong')
    title.textContent = `${label} · ${data.hostname || ''}`
    const timing = document.createElement('span')
    timing.textContent = `排队 ${formatDuration(data.queue_wait_ms)} · 推理 ${formatDuration(data.duration_ms)} · 模型 ${data.model_version || '—'}`
    text.append(title, timing)
    card.append(icon, text)
    container.append(card)

    const details = document.createElement('details')
    details.className = 'dga-url-widget-models'
    const summary = document.createElement('summary')
    summary.textContent = '查看十个模型的分析结果'
    details.append(summary)
    for (const model of data.models) {
      const row = document.createElement('div')
      row.className = 'dga-url-widget-model-row'
      const name = document.createElement('span')
      name.textContent = String(model.name || '模型')
      const result = document.createElement('span')
      const modelVerdict = Number(model.verdict)
      result.textContent = modelVerdict === 0 ? '安全' : modelVerdict === 1 ? '恶意' : modelVerdict === 2 ? '可疑' : '未知'
      row.append(name, result)
      details.append(row)
    }
    container.append(details)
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

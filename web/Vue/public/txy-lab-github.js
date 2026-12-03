(() => {
  const repo = 'https://github.com/nkiszhi/NKAMG-AIDefender'
  const title = '天鉴多模型威胁分析平台'

  function addLabMarker() {
    const heading = [...document.querySelectorAll('.brand-copy h1')]
      .find((node) => node.textContent.trim() === title)
    if (heading?.parentElement) heading.parentElement.classList.add('txy-lab-branded')
    const intro = heading?.parentElement?.querySelector(':scope > p')
    if (intro?.textContent.trim() === '面向 PE 样本的多模型威胁分析平台') intro.remove()
    if (heading && !heading.parentElement.querySelector('.txy-lab-marker')) {
      const marker = document.createElement('span')
      marker.className = 'txy-lab-marker'
      marker.textContent = 'NKAMG · 南开大学反病毒实验室'
      marker.setAttribute('aria-label', 'NKAMG · 南开大学反病毒实验室')
      heading.insertAdjacentElement('afterend', marker)
    }

    const search = document.querySelector('#tool-tab-search')
    if (search && !document.querySelector('.txy-github-shortcut')) {
      const link = document.createElement('a')
      link.className = 'workbench-tab txy-github-shortcut'
      link.href = repo
      link.target = '_blank'
      link.rel = 'noopener noreferrer'
      link.title = 'GitHub 代码仓库'
      link.setAttribute('aria-label', '打开 GitHub 代码仓库（新窗口）')
      link.innerHTML = '<svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path fill="currentColor" d="M12 .9a11.1 11.1 0 0 0-3.51 21.63c.56.1.76-.24.76-.54v-2.08c-3.1.68-3.76-1.32-3.76-1.32-.5-1.3-1.24-1.65-1.24-1.65-1.01-.69.08-.68.08-.68 1.12.08 1.71 1.15 1.71 1.15 1 .1.98 2.02 3.32 1.47.1-.72.39-1.22.7-1.5-2.48-.28-5.1-1.24-5.1-5.5 0-1.22.44-2.21 1.15-2.99-.12-.28-.5-1.42.11-2.96 0 0 .94-.3 3.05 1.14a10.6 10.6 0 0 1 5.55 0c2.12-1.44 3.05-1.14 3.05-1.14.61 1.54.23 2.68.11 2.96.72.78 1.15 1.77 1.15 2.99 0 4.27-2.62 5.21-5.12 5.49.4.34.75 1.02.75 2.06v3.06c0 .3.2.65.77.54A11.1 11.1 0 0 0 12 .9Z"/></svg>'
      search.insertAdjacentElement('afterend', link)
      const tabs = search.parentElement
      if (tabs) tabs.classList.add('has-github-shortcut')
    }
  }

  const observer = new MutationObserver(addLabMarker)
  observer.observe(document.documentElement, { childList: true, subtree: true })
  addLabMarker()
})()

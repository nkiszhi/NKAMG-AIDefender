const textColor = '#91a0bc'
export const chartColors = ['#809bfa', '#5abdb1', '#bc96dc', '#e4b87c', '#d78ea0', '#6aafce', '#a8b87c', '#b59dc0', '#7b92b8', '#c49c7e']
const number = value => Number(value || 0).toLocaleString('zh-CN')
export const compactNumber = value => new Intl.NumberFormat('zh-CN', {
  notation: 'compact', maximumFractionDigits: 1
}).format(Number(value || 0))

const tooltip = {
  renderMode: 'richText', backgroundColor: '#202b43', borderColor: '#425071',
  textStyle: { color: '#e1e7f5', fontSize: 12 }, padding: [12, 16], confine: true
}

export function monthlyTrendOption(rows, label) {
  return {
    animationDuration: 450,
    aria: { enabled: true },
    grid: { top: 18, right: 14, bottom: 28, left: 54 },
    tooltip: { ...tooltip, trigger: 'axis', valueFormatter: number },
    xAxis: {
      type: 'category', boundaryGap: false, data: rows.map(row => row.name),
      axisTick: { show: false }, axisLine: { show: false },
      axisLabel: { color: textColor, fontSize: 11, margin: 14, formatter: value => `${Number(value.slice(5))}月` }
    },
    yAxis: {
      type: 'value', splitNumber: 3,
      axisLabel: { color: textColor, fontSize: 10, formatter: compactNumber },
      splitLine: { lineStyle: { color: 'rgba(136,155,193,0.12)', type: 'dashed' } }
    },
    series: [{
      name: label, type: 'line', smooth: 0.25, showSymbol: true, showAllSymbol: true, symbol: 'circle', symbolSize: 6,
      data: rows.map(row => row.count), lineStyle: { color: '#829ff6', width: 2.5 },
      itemStyle: { color: '#a7bcff', borderColor: '#617fc8', borderWidth: 3 },
      areaStyle: { color: { type: 'linear', x: 0, y: 0, x2: 0, y2: 1,
        colorStops: [{ offset: 0, color: 'rgba(112,146,239,0.32)' }, { offset: 1, color: 'rgba(112,146,239,0.01)' }] } },
      emphasis: { focus: 'series' }
    }]
  }
}

export function distributionOption(rows, colors = chartColors, theme = 'dark') {
  const isLight = theme === 'light'
  const chartTooltip = isLight
    ? { ...tooltip, backgroundColor: '#ffffff', borderColor: '#d7e0ef', textStyle: { color: '#263650', fontSize: 12 } }
    : tooltip
  return {
    animationDuration: 450, color: colors, aria: { enabled: true },
    tooltip: { ...chartTooltip, trigger: 'item', valueFormatter: number },
    series: [{
      type: 'pie', radius: ['69%', '87%'], center: ['50%', '50%'],
      avoidLabelOverlap: true, minShowLabelAngle: 3, stillShowZeroSum: false,
      label: { show: false }, labelLine: { show: false },
      itemStyle: { borderColor: isLight ? '#ffffff' : '#18243a', borderWidth: 2, borderRadius: 3 },
      emphasis: { scaleSize: 5, label: { show: false } },
      data: rows.map(row => ({ name: row.name, value: row.count }))
    }]
  }
}


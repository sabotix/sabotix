/**
 * Sabotix — Chart.js Theme & Helper Utilities
 * Provides uniform styling, light/dark mode adaptation, and palette consistency.
 */

(function () {
  'use strict';

  const PALETTE = {
    light: {
      critical: '#a51c2c',
      high: '#c85f10',
      medium: '#dda80c',
      low: '#3b7cc4',
      ok: '#2c8a5e',
      accent: '#3730a3',
      ink: '#10161d',
      ink2: '#556070',
      ink3: '#8a94a1',
      ink4: '#c3c9d1',
      line: '#e4e7ec',
      line2: '#eef0f3',
      surface: '#ffffff',
      canvas: '#f4f5f7'
    },
    dark: {
      critical: '#f0607f',
      high: '#ad631c',
      medium: '#c5ab55',
      low: '#5a95d8',
      ok: '#4b9d72',
      accent: '#8b85e8',
      ink: '#e6ebf1',
      ink2: '#a5b0bd',
      ink3: '#74808e',
      ink4: '#4a5561',
      line: '#232c36',
      line2: '#1b232c',
      surface: '#141b23',
      canvas: '#0d1116'
    }
  };

  function isDarkMode() {
    return document.documentElement.getAttribute('data-bs-theme') === 'dark';
  }

  function getThemeColors() {
    const dark = isDarkMode();
    const p = dark ? PALETTE.dark : PALETTE.light;
    return {
      isDark: dark,
      ...p
    };
  }

  const registeredCharts = new Set();

  function applyGlobalDefaults() {
    if (typeof Chart === 'undefined') return;

    const c = getThemeColors();
    Chart.defaults.font.family = "'IBM Plex Sans', -apple-system, system-ui, sans-serif";
    Chart.defaults.font.size = 11;
    Chart.defaults.color = c.ink3;
    Chart.defaults.borderColor = c.line2;

    // Elements defaults
    if (Chart.defaults.elements) {
      if (Chart.defaults.elements.line) {
        Chart.defaults.elements.line.borderWidth = 2;
        Chart.defaults.elements.line.tension = 0.3;
      }
      if (Chart.defaults.elements.point) {
        Chart.defaults.elements.point.radius = 0;
        Chart.defaults.elements.point.hitRadius = 8;
      }
    }

    // Plugins defaults
    if (Chart.defaults.plugins) {
      if (Chart.defaults.plugins.legend) {
        Chart.defaults.plugins.legend.labels.color = c.ink2;
        Chart.defaults.plugins.legend.labels.boxWidth = 12;
        Chart.defaults.plugins.legend.labels.boxHeight = 12;
        Chart.defaults.plugins.legend.labels.font = {
          family: "'IBM Plex Sans', -apple-system, sans-serif",
          size: 11,
          weight: '500'
        };
      }
      if (Chart.defaults.plugins.tooltip) {
        Chart.defaults.plugins.tooltip.backgroundColor = c.isDark ? '#1b232c' : '#10161d';
        Chart.defaults.plugins.tooltip.titleColor = '#ffffff';
        Chart.defaults.plugins.tooltip.bodyColor = '#e6ebf1';
        Chart.defaults.plugins.tooltip.borderColor = c.isDark ? '#334155' : '#e4e7ec';
        Chart.defaults.plugins.tooltip.borderWidth = 1;
        Chart.defaults.plugins.tooltip.padding = 8;
        Chart.defaults.plugins.tooltip.cornerRadius = 4;
        Chart.defaults.plugins.tooltip.titleFont = {
          family: "'IBM Plex Sans', -apple-system, sans-serif",
          size: 11,
          weight: '600'
        };
        Chart.defaults.plugins.tooltip.bodyFont = {
          family: "'IBM Plex Mono', monospace",
          size: 11
        };
      }
    }
  }

  function registerChart(chart) {
    if (chart) {
      registeredCharts.add(chart);
    }
    return chart;
  }

  function unregisterChart(chart) {
    if (chart) {
      registeredCharts.delete(chart);
    }
  }

  function updateAllChartsOnThemeChange() {
    applyGlobalDefaults();
    const c = getThemeColors();

    registeredCharts.forEach(chart => {
      if (!chart || !chart.ctx) {
        registeredCharts.delete(chart);
        return;
      }
      try {
        if (chart.options && chart.options.scales) {
          Object.values(chart.options.scales).forEach(scale => {
            if (scale.grid) {
              scale.grid.color = c.line2;
            }
            if (scale.ticks) {
              scale.ticks.color = c.ink3;
              scale.ticks.font = {
                family: "'IBM Plex Mono', monospace",
                size: 10
              };
            }
          });
        }
        if (chart.options && chart.options.plugins && chart.options.plugins.legend) {
          if (chart.options.plugins.legend.labels) {
            chart.options.plugins.legend.labels.color = c.ink2;
          }
        }
        chart.update();
      } catch (e) {
        console.warn('Failed to update chart theme', e);
      }
    });
  }

  // Observe data-bs-theme changes
  if (typeof MutationObserver !== 'undefined') {
    const observer = new MutationObserver(mutations => {
      for (const m of mutations) {
        if (m.type === 'attributes' && m.attributeName === 'data-bs-theme') {
          updateAllChartsOnThemeChange();
        }
      }
    });
    observer.observe(document.documentElement, { attributes: true, attributeFilter: ['data-bs-theme'] });
  }

  window.addEventListener('secops:theme-changed', updateAllChartsOnThemeChange);

  // Initial apply
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', applyGlobalDefaults);
  } else {
    applyGlobalDefaults();
  }

  // Flow chart (MCON-03, /metrics/flow). A diverging bar per day/week:
  // what came in above zero, what went out below, so the net is readable as
  // the difference and a single-day import is one bar, not a smoothed wave
  // spread over the days around it. Onboarding (a stream's first import) and
  // retired-stream closures start hidden: they change what the dashboard can
  // see, not the risk. The legend toggles them.
  function initFlowCharts() {
    if (typeof Chart === 'undefined') return;
    document.querySelectorAll('canvas[data-flow-chart]').forEach(function (canvas) {
      const source = document.getElementById(canvas.dataset.flowChart);
      if (!source) return;
      let flow;
      try { flow = JSON.parse(source.textContent); } catch (e) { return; }
      const c = getThemeColors();
      const s = flow.series || {};
      const neg = function (arr) { return (arr || []).map(function (v) { return -v; }); };
      // Labels in the page's language (I18N-06); SecOps.t is read at draw time, secops.js may load after this file.
      const tr = function (key, english) {
        const t = window.SecOps && window.SecOps.t;
        const out = t ? t(key) : key;
        return out === key ? english : out;
      };
      const lang = document.documentElement.lang || undefined;
      const set = function (label, data, color, stack, hidden) {
        return { label: label, data: data, backgroundColor: color, stack: stack,
                 hidden: !!hidden, borderWidth: 0, barPercentage: 0.9, categoryPercentage: 0.9 };
      };
      const chart = new Chart(canvas.getContext('2d'), {
        type: 'bar',
        data: {
          labels: flow.labels || [],
          datasets: [
            set(tr('flow.new', 'New'), s.new, c.high, 'in'),
            set(tr('flow.reopened', 'Reopened'), s.reopened, c.medium, 'in'),
            set(tr('flow.onboarding', 'Onboarding'), s.onboarding, c.ink4, 'in', true),
            set(tr('flow.technical_fixes', 'Technical fixes'), neg(s.technical_fix), c.ok, 'out'),
            set(tr('flow.risk_accepted', 'Risk accepted'), neg(s.risk_accepted), c.low, 'out'),
            set(tr('flow.false_positive', 'False positive'), neg(s.false_positive), c.ink3, 'out'),
            set(tr('flow.retired_streams', 'Retired streams'), neg(s.orphan_closed), c.ink4, 'out', true)
          ]
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          interaction: { mode: 'index', intersect: false },
          scales: {
            x: { stacked: true, grid: { display: false } },
            y: { stacked: true, ticks: { callback: function (v) { return Math.abs(v).toLocaleString(lang); } } }
          },
          plugins: {
            tooltip: { callbacks: { label: function (ctx) {
              return ctx.dataset.label + ': ' + Math.abs(ctx.parsed.y).toLocaleString(lang);
            } } }
          }
        }
      });
      registerChart(chart);
    });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initFlowCharts);
  } else {
    initFlowCharts();
  }

  window.SecOpsCharts = {
    PALETTE: PALETTE,
    getThemeColors: getThemeColors,
    applyGlobalDefaults: applyGlobalDefaults,
    registerChart: registerChart,
    unregisterChart: unregisterChart,
    refreshAll: updateAllChartsOnThemeChange
  };

})();

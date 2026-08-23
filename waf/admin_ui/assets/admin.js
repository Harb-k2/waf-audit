(() => {
  const initMenu = () => {
    const sidebar = document.querySelector('[data-sidebar]');
    const toggle = document.querySelector('[data-menu-toggle]');
    if (!sidebar || !toggle) return;
    toggle.addEventListener('click', () => {
      const open = sidebar.classList.toggle('nav-open');
      toggle.setAttribute('aria-expanded', String(open));
    });
  };

  const initTrafficChart = () => {
    const chart = document.querySelector('[data-traffic-chart]');
    if (!chart) return;
    const canvas = chart.querySelector('canvas');
    if (!canvas) return;

    let series = [];
    try { series = JSON.parse(chart.dataset.series || '[]'); } catch (_) { series = []; }
    if (!Array.isArray(series) || !series.length) return;

    const colors = {
      total: '#a795ff',
      allowed: '#4bd9a0',
      blocked: '#ff7f91',
      suspicious: '#f4bd68',
    };
    const keys = ['total', 'allowed', 'blocked', 'suspicious'];
    let frame = 0;

    const draw = () => {
      frame = 0;
      const rect = canvas.getBoundingClientRect();
      const ratio = Math.min(window.devicePixelRatio || 1, 2);
      const width = Math.max(300, Math.floor(rect.width));
      const height = Math.max(190, Math.floor(rect.height));
      if (canvas.width !== width * ratio || canvas.height !== height * ratio) {
        canvas.width = width * ratio;
        canvas.height = height * ratio;
      }
      const ctx = canvas.getContext('2d');
      if (!ctx) return;
      ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
      ctx.clearRect(0, 0, width, height);

      const pad = { left: 42, right: 14, top: 16, bottom: 29 };
      const plotWidth = Math.max(1, width - pad.left - pad.right);
      const plotHeight = Math.max(1, height - pad.top - pad.bottom);
      const max = Math.max(1, ...series.flatMap(item => keys.map(key => Number(item[key] || 0))));
      const x = index => pad.left + (series.length <= 1 ? plotWidth / 2 : (plotWidth / (series.length - 1)) * index);
      const y = value => pad.top + plotHeight - (Number(value || 0) / max) * plotHeight;

      ctx.font = '11px ui-sans-serif, system-ui';
      ctx.lineWidth = 1;
      ctx.strokeStyle = 'rgba(149, 178, 214, .14)';
      ctx.fillStyle = '#8b9bb0';
      for (let step = 0; step <= 4; step += 1) {
        const value = Math.round(max - (max / 4) * step);
        const yPos = pad.top + (plotHeight / 4) * step;
        ctx.beginPath(); ctx.moveTo(pad.left, yPos); ctx.lineTo(width - pad.right, yPos); ctx.stroke();
        ctx.fillText(String(value), 4, yPos + 4);
      }

      keys.forEach(key => {
        const points = series.map((item, index) => ({ x: x(index), y: y(item[key]) }));
        if (!points.length) return;
        ctx.beginPath(); ctx.moveTo(points[0].x, points[0].y);
        points.slice(1).forEach(point => ctx.lineTo(point.x, point.y));
        ctx.strokeStyle = colors[key]; ctx.lineWidth = key === 'total' ? 2.6 : 1.7; ctx.stroke();
        points.forEach(point => {
          ctx.beginPath(); ctx.fillStyle = colors[key]; ctx.arc(point.x, point.y, key === 'total' ? 2.8 : 2.2, 0, Math.PI * 2); ctx.fill();
        });
      });

      ctx.fillStyle = '#8b9bb0';
      const labels = series.length > 7 ? [0, Math.floor(series.length / 2), series.length - 1] : series.map((_, i) => i);
      labels.forEach(index => {
        const raw = String(series[index].bucket_start || series[index].bucket || series[index].timestamp || '');
        const label = raw.includes('T') ? raw.split('T')[1].slice(0, 5) : raw.slice(-5);
        const offset = index === series.length - 1 ? 30 : 16;
        ctx.fillText(label, Math.max(pad.left, Math.min(width - offset, x(index) - 16)), height - 7);
      });
    };

    const scheduleDraw = () => { if (!frame) frame = window.requestAnimationFrame(draw); };
    draw();
    if (window.ResizeObserver) new ResizeObserver(scheduleDraw).observe(chart);
    else window.addEventListener('resize', scheduleDraw, { passive: true });
  };

  initMenu();
  initTrafficChart();
})();

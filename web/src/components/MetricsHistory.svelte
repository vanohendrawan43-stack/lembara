<script>
  import { onMount } from 'svelte';
  import { apiFetch, formatBytes } from '../lib/api.js';

  let { isAdmin = false } = $props();

  const RANGES = [
    { id: '1h', label: '1j' },
    { id: '6h', label: '6j' },
    { id: '24h', label: '24j' },
    { id: '7d', label: '7h' },
    { id: '30d', label: '30h' },
  ];

  let range = $state('24h');
  let history = $state(null);
  let loading = $state(false);
  let errMsg = $state('');
  let toast = $state('');
  let hoverIdx = $state(-1);

  const W = 520;
  const H = 130;
  const PAD = 8;

  function buildPath(points, getter, maxVal) {
    if (!points || points.length < 2) return '';
    const cap = Math.max(maxVal, 0.0001);
    const stepX = (W - PAD * 2) / (points.length - 1);
    return points
      .map((pt, i) => {
        const x = PAD + i * stepX;
        const val = Math.max(0, Number(getter(pt)) || 0);
        const y = H - PAD - (Math.min(val, cap) / cap) * (H - PAD * 2);
        return `${i === 0 ? 'M' : 'L'}${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(' ');
  }

  function formatTs(ts) {
    if (!ts) return '-';
    const d = new Date(ts * 1000);
    return d.toLocaleString('id-ID', {
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
    });
  }

  function formatRate(bps) {
    return `${formatBytes(bps)}/s`;
  }

  let pts = $derived(history?.points || []);
  let hovered = $derived(hoverIdx >= 0 && hoverIdx < pts.length ? pts[hoverIdx] : null);

  let maxNet = $derived(
    Math.max(1024, ...pts.map((p) => Math.max(p.net_rx_bps || 0, p.net_tx_bps || 0)))
  );
  let maxDisk = $derived(
    Math.max(1024, ...pts.map((p) => Math.max(p.disk_read_bps || 0, p.disk_write_bps || 0)))
  );
  let maxLoad = $derived(Math.max(1, ...pts.map((p) => p.load_1m || 0)));

  let cpuPath = $derived(buildPath(pts, (p) => p.cpu_pct, 100));
  let memPath = $derived(buildPath(pts, (p) => p.mem_pct, 100));
  let rxPath = $derived(buildPath(pts, (p) => p.net_rx_bps, maxNet));
  let txPath = $derived(buildPath(pts, (p) => p.net_tx_bps, maxNet));
  let drPath = $derived(buildPath(pts, (p) => p.disk_read_bps, maxDisk));
  let dwPath = $derived(buildPath(pts, (p) => p.disk_write_bps, maxDisk));
  let loadPath = $derived(buildPath(pts, (p) => p.load_1m, maxLoad));

  function onSvgMove(e) {
    if (pts.length < 2) return;
    const rect = e.currentTarget.getBoundingClientRect();
    const relX = (e.clientX - rect.left) / rect.width;
    const idx = Math.round(relX * (pts.length - 1));
    hoverIdx = Math.max(0, Math.min(pts.length - 1, idx));
  }

  export async function load(nextRange = range) {
    range = nextRange;
    loading = true;
    errMsg = '';
    try {
      history = await apiFetch(`/system/metrics?range=${encodeURIComponent(range)}`);
      hoverIdx = -1;
    } catch (e) {
      errMsg = e.message;
    } finally {
      loading = false;
    }
  }

  async function clearHistory() {
    if (!confirm('Hapus seluruh riwayat metrik historis di SQLite?')) return;
    toast = '';
    errMsg = '';
    try {
      const res = await apiFetch('/system/metrics/clear', { method: 'POST' });
      toast = `Riwayat metrik dibersihkan (${res.deleted || 0} sampel).`;
      await load(range);
    } catch (e) {
      errMsg = e.message;
    }
  }

  onMount(() => { load('24h'); });
</script>

<section class="card">
  <div class="row-between" style="margin-bottom: 12px; flex-wrap: wrap; gap: 8px;">
    <div>
      <h2 class="section-title" style="margin: 0;">Historical Monitoring (Time-Series SQLite)</h2>
      <div class="muted" style="font-size: 11.5px; margin-top: 2px;">
        Sampling ringan tiap 60 detik · retensi otomatis 30 hari · {history?.summary?.sample_count || 0} sampel
      </div>
    </div>
    <div style="display: flex; gap: 6px; align-items: center; flex-wrap: wrap;">
      <div class="range-group">
        {#each RANGES as r}
          <button
            type="button"
            class={['rbtn', range === r.id && 'active']}
            onclick={() => load(r.id)}
          >
            {r.label}
          </button>
        {/each}
      </div>
      <button type="button" class="btn btn-sm" onclick={() => load(range)} disabled={loading}>
        {loading ? '...' : 'Refresh'}
      </button>
      {#if isAdmin}
        <button type="button" class="btn btn-sm btn-danger" onclick={clearHistory}>Reset</button>
      {/if}
    </div>
  </div>

  {#if toast}<div class="alert-info">{toast}</div>{/if}
  {#if errMsg}<div class="alert-danger">{errMsg}</div>{/if}

  {#if history?.summary}
    <div class="kpi-strip">
      <div class="kpi">
        <span class="muted">CPU Avg / Max</span>
        <strong class="mono">{history.summary.avg_cpu.toFixed(1)}% / {history.summary.max_cpu.toFixed(1)}%</strong>
      </div>
      <div class="kpi">
        <span class="muted">RAM Avg / Max</span>
        <strong class="mono">{history.summary.avg_mem.toFixed(1)}% / {history.summary.max_mem.toFixed(1)}%</strong>
      </div>
      <div class="kpi">
        <span class="muted">Max Load (1m)</span>
        <strong class="mono">{history.summary.max_load.toFixed(2)}</strong>
      </div>
      <div class="kpi">
        <span class="muted">Peak Net RX / TX</span>
        <strong class="mono">{formatRate(history.summary.peak_net_rx_bps)} / {formatRate(history.summary.peak_net_tx_bps)}</strong>
      </div>
      <div class="kpi">
        <span class="muted">Peak Disk R / W</span>
        <strong class="mono">{formatRate(history.summary.peak_disk_read_bps)} / {formatRate(history.summary.peak_disk_write_bps)}</strong>
      </div>
    </div>
  {/if}

  {#if hovered}
    <div class="hover-bar mono">
      <span>{formatTs(hovered.ts)}</span>
      <span style="color: #10b981;">CPU {hovered.cpu_pct.toFixed(1)}%</span>
      <span style="color: #38bdf8;">RAM {hovered.mem_pct.toFixed(1)}%</span>
      <span>Load {hovered.load_1m.toFixed(2)}</span>
      <span>Net ↓{formatRate(hovered.net_rx_bps)} ↑{formatRate(hovered.net_tx_bps)}</span>
      <span>Disk R:{formatRate(hovered.disk_read_bps)} W:{formatRate(hovered.disk_write_bps)}</span>
    </div>
  {/if}

  {#if pts.length < 2}
    <div class="muted" style="font-size: 12.5px; padding: 14px 0;">
      Menunggu minimal 2 sampel (1–2 menit setelah server berjalan) untuk menampilkan grafik tren.
    </div>
  {:else}
    <div class="charts-grid">
      <!-- Chart 1: CPU & RAM -->
      <div class="chart-box">
        <div class="chart-head">
          <span>CPU & RAM (%)</span>
          <span class="legend mono">
            <i style="background:#10b981"></i>CPU
            <i style="background:#38bdf8"></i>RAM
          </span>
        </div>
        <svg viewBox="0 0 {W} {H}" class="svg-chart" onmousemove={onSvgMove} onmouseleave={() => { hoverIdx = -1; }} role="img" aria-label="Grafik CPU dan RAM">
          <line x1={PAD} y1={H / 2} x2={W - PAD} y2={H / 2} stroke="#27272a" stroke-dasharray="3,3" />
          <path d={memPath} fill="none" stroke="#38bdf8" stroke-width="1.8" />
          <path d={cpuPath} fill="none" stroke="#10b981" stroke-width="1.8" />
        </svg>
      </div>

      <!-- Chart 2: Network I/O -->
      <div class="chart-box">
        <div class="chart-head">
          <span>Network I/O (peak {formatRate(maxNet)})</span>
          <span class="legend mono">
            <i style="background:#10b981"></i>RX
            <i style="background:#f59e0b"></i>TX
          </span>
        </div>
        <svg viewBox="0 0 {W} {H}" class="svg-chart" onmousemove={onSvgMove} onmouseleave={() => { hoverIdx = -1; }} role="img" aria-label="Grafik Network IO">
          <line x1={PAD} y1={H / 2} x2={W - PAD} y2={H / 2} stroke="#27272a" stroke-dasharray="3,3" />
          <path d={txPath} fill="none" stroke="#f59e0b" stroke-width="1.8" />
          <path d={rxPath} fill="none" stroke="#10b981" stroke-width="1.8" />
        </svg>
      </div>

      <!-- Chart 3: Disk I/O -->
      <div class="chart-box">
        <div class="chart-head">
          <span>Disk I/O (peak {formatRate(maxDisk)})</span>
          <span class="legend mono">
            <i style="background:#a78bfa"></i>Read
            <i style="background:#f43f5e"></i>Write
          </span>
        </div>
        <svg viewBox="0 0 {W} {H}" class="svg-chart" onmousemove={onSvgMove} onmouseleave={() => { hoverIdx = -1; }} role="img" aria-label="Grafik Disk IO">
          <line x1={PAD} y1={H / 2} x2={W - PAD} y2={H / 2} stroke="#27272a" stroke-dasharray="3,3" />
          <path d={dwPath} fill="none" stroke="#f43f5e" stroke-width="1.8" />
          <path d={drPath} fill="none" stroke="#a78bfa" stroke-width="1.8" />
        </svg>
      </div>

      <!-- Chart 4: Load Average -->
      <div class="chart-box">
        <div class="chart-head">
          <span>Load Average 1m (max {maxLoad.toFixed(2)})</span>
          <span class="legend mono"><i style="background:#e4e4e7"></i>Load</span>
        </div>
        <svg viewBox="0 0 {W} {H}" class="svg-chart" onmousemove={onSvgMove} onmouseleave={() => { hoverIdx = -1; }} role="img" aria-label="Grafik Load Average">
          <line x1={PAD} y1={H / 2} x2={W - PAD} y2={H / 2} stroke="#27272a" stroke-dasharray="3,3" />
          <path d={loadPath} fill="none" stroke="var(--spark-mem)" stroke-width="1.8" />
        </svg>
      </div>
    </div>
  {/if}
</section>

<style>
  .row-between { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .section-title { font-size: 14.5px; font-weight: 600; }
  .muted { color: var(--muted); }
  .range-group { display: inline-flex; background: var(--code-bg); border: 1px solid var(--border); border-radius: 6px; padding: 2px; gap: 2px; }
  .rbtn {
    border: none; background: transparent; color: var(--muted); padding: 4px 8px;
    border-radius: 4px; font-size: 12px; cursor: pointer; font-weight: 500;
  }
  .rbtn:hover { color: var(--text); }
  .rbtn.active { background: #1e1e24; color: var(--code-text); }

  .kpi-strip { display: grid; grid-template-columns: repeat(auto-fit, minmax(155px, 1fr)); gap: 8px; margin-bottom: 10px; }
  .kpi { background: var(--code-bg); border: 1px solid var(--border); border-radius: 7px; padding: 8px 10px; display: flex; flex-direction: column; gap: 3px; font-size: 11px; }
  .kpi strong { font-size: 12.5px; color: var(--code-text); }

  .hover-bar {
    display: flex; gap: 12px; flex-wrap: wrap; font-size: 11.5px; padding: 6px 10px;
    margin-bottom: 10px; border-radius: 6px; background: var(--surface-2); border: 1px solid var(--border-strong);
  }

  .charts-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 10px; }
  .chart-box { background: var(--code-bg); border: 1px solid var(--border); border-radius: 8px; padding: 10px; }
  .chart-head { display: flex; justify-content: space-between; align-items: center; font-size: 11.5px; color: var(--muted); margin-bottom: 6px; }
  .legend { display: inline-flex; align-items: center; gap: 8px; font-size: 11px; }
  .legend i { display: inline-block; width: 8px; height: 8px; border-radius: 2px; margin-right: 3px; }
  .svg-chart { width: 100%; height: 120px; display: block; cursor: crosshair; }

  .alert-danger {
    padding: 8px 12px; border-radius: 7px; font-size: 12px; margin-bottom: 10px;
    background: rgba(239, 68, 68, 0.1); border: 1px solid rgba(239, 68, 68, 0.3); color: #f87171;
  }
  .alert-info {
    padding: 8px 12px; border-radius: 7px; font-size: 12px; margin-bottom: 10px;
    background: rgba(16, 185, 129, 0.1); border: 1px solid rgba(16, 185, 129, 0.3); color: #34d399;
  }
</style>

<script>
  import { onMount } from 'svelte';
  import { apiFetch } from '../lib/api.js';

  let data = $state({ supported: true, apps: [], active_jobs: [], message: null });
  let errMsg = $state('');
  let cleanOut = $state('');
  let cleaning = $state(false);
  let currentJob = $state(null);
  let pollTimer = null;

  async function runDiskCleanup() {
    if (!confirm('Jalankan apt-get autoremove, apt-get clean, dan journalctl --vacuum-time=7d?')) return;
    cleaning = true;
    errMsg = '';
    cleanOut = '';
    try {
      const res = await apiFetch('/store/cleanup', { method: 'POST' });
      cleanOut = res.output || 'Pembersihan disk selesai.';
    } catch (e) {
      errMsg = e.message;
    } finally {
      cleaning = false;
    }
  }

  export async function load() {
    try {
      data = await apiFetch('/store/apps');
      const running = (data.active_jobs || []).find((j) => j.status === 'running');
      if (running) {
        currentJob = running;
        startPolling(running.id);
      }
    } catch (e) {
      errMsg = e.message;
    }
  }

  function startPolling(jobId) {
    clearInterval(pollTimer);
    pollTimer = setInterval(async () => {
      try {
        const job = await apiFetch(`/store/jobs/${encodeURIComponent(jobId)}`);
        currentJob = job;
        if (job.status !== 'running') {
          clearInterval(pollTimer);
          pollTimer = null;
          await load();
        }
      } catch (e) {
        clearInterval(pollTimer);
        pollTimer = null;
        errMsg = `Gagal memantau status job: ${e.message}`;
      }
    }, 1500);
  }

  async function trigger(app, uninstall = false) {
    const label = uninstall ? 'UNINSTALL' : 'INSTALL';
    if (!confirm(`Yakin ingin ${label} ${app.name} (${app.packages.join(', ')})?`)) return;
    errMsg = '';
    try {
      const ep = uninstall ? `/store/uninstall/${app.id}` : `/store/install/${app.id}`;
      const res = await apiFetch(ep, { method: 'POST' });
      currentJob = res.job;
      startPolling(res.job.id);
    } catch (e) {
      errMsg = e.message;
    }
  }

  onMount(() => {
    load();
    return () => clearInterval(pollTimer);
  });
</script>

<div class="stack">
  {#if errMsg}<div class="alert-danger">{errMsg}</div>{/if}

  {#if currentJob}
    <div class="card">
      <div class="row-between" style="margin-bottom: 10px;">
        <div style="display: flex; align-items: center; gap: 10px;">
          <h3 class="mono" style="font-size: 14px;">
            Job: {currentJob.action.toUpperCase()} {currentJob.app_id}
          </h3>
          <span
            class="badge {currentJob.status === 'ok'
              ? 'badge-ok'
              : currentJob.status === 'failed'
                ? 'badge-danger'
                : 'badge-warn'}"
          >
            {currentJob.status === 'running' ? 'Sedang Berjalan...' : currentJob.status.toUpperCase()}
          </span>
        </div>
        {#if currentJob.status !== 'running'}
          <button class="btn btn-sm" onclick={() => (currentJob = null)}>Tutup Log</button>
        {/if}
      </div>
      <pre class="log-box mono">{currentJob.output}</pre>
    </div>
  {/if}

  <div class="card">
    <div class="row-between" style="margin-bottom: 14px;">
      <div>
        <h2 class="section-title" style="margin: 0;">LEMBARA App Store</h2>
        <div class="muted" style="font-size: 12px;">
          Instalasi 1-klik paket resmi Ubuntu/Debian (`apt-get`) + auto-enable systemd service
        </div>
      </div>
      <div style="display: flex; gap: 8px; flex-wrap: wrap;">
        <button class="btn btn-sm" disabled={!data.supported || cleaning} onclick={runDiskCleanup}>
          {cleaning ? 'Membersihkan...' : 'Bersihkan Disk (APT & Log)'}
        </button>
        <button class="btn btn-sm" onclick={load}>Refresh</button>
      </div>
    </div>

    {#if cleanOut}
      <div style="margin-bottom: 14px;">
        <div class="row-between" style="margin-bottom: 6px;">
          <span class="mono muted" style="font-size: 11.5px;">Hasil Disk Cleaner</span>
          <button class="btn btn-sm" onclick={() => (cleanOut = '')}>Tutup</button>
        </div>
        <pre class="log-box mono" style="max-height: 180px;">{cleanOut}</pre>
      </div>
    {/if}

    {#if !data.supported && data.message}
      <div class="alert-info">{data.message}</div>
    {/if}

    <div class="store-grid">
      {#each data.apps as app}
        <div class="app-card">
          <div class="row-between">
            <div style="font-weight: 700; font-size: 15px;">{app.name}</div>
            {#if app.custom_managed}
              <span class="badge badge-ok">Custom (/www)</span>
            {:else}
              <span class="badge {app.installed ? 'badge-ok' : 'badge-muted'}">
                {app.installed ? 'Terpasang' : 'Belum'}
              </span>
            {/if}
          </div>
          <div style="margin: 6px 0; display: flex; gap: 6px; flex-wrap: wrap;">
            <span class="badge badge-muted">{app.category}</span>
            {#if !app.installed && app.busy_port}
              <span class="badge badge-warn">⚠ Port :{app.busy_port} Terpakai</span>
            {/if}
          </div>
          <p class="muted" style="font-size: 12.5px; margin: 6px 0 10px; flex: 1;">
            {app.description}
          </p>
          {#if app.version}
            <div class="mono muted" style="font-size: 11px; margin-bottom: 10px; word-break: break-all;">
              {app.version}
            </div>
          {/if}
          <div class="row-between" style="margin-top: auto;">
            <span class="mono muted" style="font-size: 11px;">{app.packages[0]}</span>
            {#if app.custom_managed}
              <span class="muted" style="font-size: 11px;">Dilindungi</span>
            {:else if app.installed}
              <button
                class="btn btn-sm btn-danger"
                disabled={!data.supported || currentJob?.status === 'running'}
                onclick={() => trigger(app, true)}
              >
                Uninstall
              </button>
            {:else}
              <button
                class="btn btn-primary btn-sm"
                disabled={!data.supported || !!app.busy_port || currentJob?.status === 'running'}
                onclick={() => trigger(app, false)}
              >
                {app.busy_port ? `Port :${app.busy_port} Sibuk` : 'Install'}
              </button>
            {/if}
          </div>
        </div>
      {/each}
    </div>
  </div>
</div>

<style>
  .stack { display: flex; flex-direction: column; gap: 14px; }
  .row-between { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .section-title { font-size: 15px; font-weight: 600; }
  .muted { color: var(--muted); }
  .store-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
    gap: 12px;
  }
  .app-card {
    background: var(--surface-2);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 14px;
    display: flex;
    flex-direction: column;
  }
  .log-box {
    background: #070a10;
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 12px;
    font-size: 12px;
    max-height: 280px;
    overflow: auto;
    white-space: pre-wrap;
    color: #cbd5e1;
  }
  .alert-danger {
    padding: 10px 12px; border-radius: 8px; font-size: 13px;
    background: rgba(248, 113, 113, 0.12); border: 1px solid rgba(248, 113, 113, 0.35); color: var(--danger);
  }
  .alert-info {
    padding: 10px 12px; border-radius: 8px; font-size: 13px; margin-bottom: 12px;
    background: rgba(56, 189, 248, 0.12); border: 1px solid rgba(56, 189, 248, 0.35); color: var(--accent);
  }
</style>

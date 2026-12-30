<script>
  import { onMount } from 'svelte';
  import { apiFetch } from '../lib/api.js';

  let subTab = $state('store'); // store | tuner | php
  let data = $state({ supported: true, apps: [], active_jobs: [], message: null });
  let errMsg = $state('');
  let toast = $state('');
  let cleanOut = $state('');
  let cleaning = $state(false);
  let currentJob = $state(null);
  let pollTimer = null;

  // Config Tuner state
  let tuner = $state(null);
  let tunerBusy = $state('');

  // Multi-PHP Manager state
  let phpOv = $state(null);
  let phpBusy = $state('');

  function hasPhpExt(v, ext) {
    return (v.extensions || []).some((e) => e.toLowerCase().includes(ext));
  }

  async function loadPhp() {
    errMsg = '';
    try {
      phpOv = await apiFetch('/php/overview');
    } catch (e) {
      errMsg = e.message;
    }
  }

  async function installPhpExt(version, extension) {
    toast = '';
    errMsg = '';
    phpBusy = `ext:${version}:${extension}`;
    try {
      const res = await apiFetch('/php/extension/install', {
        method: 'POST',
        body: JSON.stringify({ version, extension }),
      });
      toast = `Instalasi php${version}-${extension} dimulai (${res.task_id}). Pantau di Global Task Queue.`;
      window.dispatchEvent(new CustomEvent('lembara:open-tasks'));
    } catch (e) {
      errMsg = e.message;
    } finally {
      phpBusy = '';
    }
  }

  async function savePhpIni(v) {
    toast = '';
    errMsg = '';
    phpBusy = `ini:${v.version}`;
    try {
      const res = await apiFetch('/php/ini', {
        method: 'POST',
        body: JSON.stringify({
          version: v.version,
          memory_limit: v.ini.memory_limit,
          upload_max_filesize: v.ini.upload_max_filesize,
          post_max_size: v.ini.post_max_size,
          max_execution_time: Number(v.ini.max_execution_time) || 60,
          disable_functions: v.ini.disable_functions || '',
        }),
      });
      toast = res.message || `php.ini PHP ${v.version} diperbarui.`;
      await loadPhp();
    } catch (e) {
      errMsg = e.message;
    } finally {
      phpBusy = '';
    }
  }

  async function ctrlPhpFpm(version, action) {
    toast = '';
    errMsg = '';
    phpBusy = `fpm:${version}:${action}`;
    try {
      const res = await apiFetch(`/php/${encodeURIComponent(version)}/${action}`, { method: 'POST' });
      toast = res.message || `php${version}-fpm ${action} berhasil.`;
      await loadPhp();
    } catch (e) {
      errMsg = e.message;
    } finally {
      phpBusy = '';
    }
  }

  async function loadTuner() {
    errMsg = '';
    try {
      tuner = await apiFetch('/tuner/overview');
    } catch (e) {
      errMsg = e.message;
    }
  }

  function applyRamPreset(tier) {
    if (!tuner?.presets) return;
    const p = tuner.presets.find((x) => x.tier === tier);
    if (!p) return;
    tuner = {
      ...tuner,
      nginx: { ...p.nginx },
      mariadb: { ...p.mariadb },
      redis: { ...p.redis },
    };
    toast = `Preset RAM ${tier.toUpperCase()} dimuat ke form. Klik "Terapkan" pada masing-masing layanan untuk menyimpan.`;
  }

  async function saveTuning(app) {
    if (!tuner) return;
    toast = '';
    errMsg = '';
    tunerBusy = app;
    try {
      const res = await apiFetch(`/tuner/${app}`, {
        method: 'POST',
        body: JSON.stringify(tuner[app]),
      });
      toast = res.message || `Tuning ${app} diterapkan.`;
      await loadTuner();
    } catch (e) {
      errMsg = e.message;
    } finally {
      tunerBusy = '';
    }
  }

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
  <div class="card" style="padding: 10px 14px;">
    <div style="display: flex; gap: 6px; flex-wrap: wrap;">
      <button class={['vtab', subTab === 'store' && 'active']} onclick={() => { subTab = 'store'; toast = ''; errMsg = ''; }}>
        App Store
      </button>
      <button class={['vtab', subTab === 'tuner' && 'active']} onclick={() => { subTab = 'tuner'; toast = ''; errMsg = ''; loadTuner(); }}>
        Config Tuner (Nginx / MariaDB / Redis)
      </button>
      <button class={['vtab', subTab === 'php' && 'active']} onclick={() => { subTab = 'php'; toast = ''; errMsg = ''; loadPhp(); }}>
        PHP Manager
      </button>
    </div>
  </div>

  {#if toast}<div class="alert-info">{toast}</div>{/if}
  {#if errMsg}<div class="alert-danger">{errMsg}</div>{/if}

  {#if subTab === 'php'}
    {#if !phpOv}
      <div class="card muted">Mendeteksi versi PHP-FPM terpasang...</div>
    {:else if !phpOv.supported}
      <div class="card muted">{phpOv.message}</div>
    {:else if !phpOv.versions.length}
      <div class="card muted">Belum ada PHP-FPM terdeteksi. Pasang PHP dari tab <strong>App Store</strong> terlebih dahulu.</div>
    {:else}
      <div class="stack">
        {#each phpOv.versions as v}
          <div class="card stack">
            <div class="row-between" style="flex-wrap: wrap; gap: 8px;">
              <div style="display: flex; align-items: center; gap: 10px;">
                <h2 class="section-title" style="margin: 0;">PHP {v.version}</h2>
                <span class={v.active ? 'badge-ok' : 'badge-warn'}>{v.active ? 'FPM Active' : 'Stopped'}</span>
                <span class="mono muted" style="font-size: 11.5px;">{v.socket_path}</span>
              </div>
              <div style="display: flex; gap: 6px;">
                <button class="btn btn-sm" disabled={phpBusy !== ''} onclick={() => ctrlPhpFpm(v.version, 'reload')}>Reload</button>
                <button class="btn btn-sm" disabled={phpBusy !== ''} onclick={() => ctrlPhpFpm(v.version, 'restart')}>Restart</button>
              </div>
            </div>

            <div>
              <div class="muted" style="font-size: 12px; margin-bottom: 6px;">
                Ekstensi Populer (1-klik install via Task Queue):
              </div>
              <div style="display: flex; gap: 6px; flex-wrap: wrap;">
                {#each phpOv.popular_extensions as ext}
                  <button
                    class={['btn btn-sm', hasPhpExt(v, ext) && 'btn-primary']}
                    disabled={hasPhpExt(v, ext) || phpBusy !== ''}
                    onclick={() => installPhpExt(v.version, ext)}
                  >
                    {hasPhpExt(v, ext) ? `✓ ${ext}` : `+ ${ext}`}
                  </button>
                {/each}
              </div>
            </div>

            <div class="store-grid">
              <label class="field">
                <span>memory_limit</span>
                <input class="input mono" bind:value={v.ini.memory_limit} />
              </label>
              <label class="field">
                <span>upload_max_filesize</span>
                <input class="input mono" bind:value={v.ini.upload_max_filesize} />
              </label>
              <label class="field">
                <span>post_max_size</span>
                <input class="input mono" bind:value={v.ini.post_max_size} />
              </label>
              <label class="field">
                <span>max_execution_time (s)</span>
                <input class="input mono" type="number" min="1" max="3600" bind:value={v.ini.max_execution_time} />
              </label>
            </div>

            <label class="field">
              <span>disable_functions</span>
              <input class="input mono" bind:value={v.ini.disable_functions} />
            </label>

            <div>
              <button class="btn btn-primary btn-sm" disabled={phpBusy !== ''} onclick={() => savePhpIni(v)}>
                {phpBusy === `ini:${v.version}` ? 'Menyimpan...' : `Simpan php.ini PHP ${v.version} & Reload FPM`}
              </button>
            </div>
          </div>
        {/each}
      </div>
    {/if}
  {:else if subTab === 'tuner'}
    {#if !tuner}
      <div class="card muted">Memuat parameter tuning server...</div>
    {:else}
      <div class="card">
        <div class="row-between" style="flex-wrap: wrap; gap: 10px;">
          <div>
            <h2 class="section-title" style="margin: 0;">Auto-Preset Tuning Berdasarkan RAM Server</h2>
            <div class="muted" style="font-size: 12px;">
              RAM terdeteksi: <strong class="mono">{tuner.total_ram_mb} MB</strong> · Rekomendasi: <strong class="mono">{tuner.recommended_tier.toUpperCase()}</strong>
            </div>
          </div>
          <div style="display: flex; gap: 6px; flex-wrap: wrap;">
            {#each ['1gb', '2gb', '4gb', '8gb'] as tier}
              <button
                class={['btn btn-sm', tuner.recommended_tier === tier && 'btn-primary']}
                onclick={() => applyRamPreset(tier)}
              >
                Preset {tier.toUpperCase()}
              </button>
            {/each}
          </div>
        </div>
      </div>

      <div class="store-grid">
        <!-- Nginx Tuner -->
        <div class="card stack">
          <div class="row-between">
            <h3 style="margin: 0; font-size: 14.5px;">Nginx Tuning</h3>
            <span class={tuner.nginx_installed ? 'badge-ok' : 'badge-muted'}>
              {tuner.nginx_installed ? 'Terpasang' : 'Tidak Terdeteksi'}
            </span>
          </div>
          <label class="field">
            <span>worker_processes</span>
            <input class="input mono" bind:value={tuner.nginx.worker_processes} />
          </label>
          <label class="field">
            <span>worker_connections</span>
            <input class="input mono" type="number" min="256" max="65535" bind:value={tuner.nginx.worker_connections} />
          </label>
          <label class="field">
            <span>keepalive_timeout (detik)</span>
            <input class="input mono" type="number" min="5" max="300" bind:value={tuner.nginx.keepalive_timeout} />
          </label>
          <label class="field">
            <span>client_max_body_size (MB)</span>
            <input class="input mono" type="number" min="1" max="2048" bind:value={tuner.nginx.client_max_body_size_mb} />
          </label>
          <button class="btn btn-primary btn-sm" disabled={tunerBusy !== ''} onclick={() => saveTuning('nginx')}>
            {tunerBusy === 'nginx' ? 'Menerapkan...' : 'Terapkan Tuning Nginx'}
          </button>
        </div>

        <!-- MariaDB Tuner -->
        <div class="card stack">
          <div class="row-between">
            <h3 style="margin: 0; font-size: 14.5px;">MariaDB / MySQL Tuning</h3>
            <span class={tuner.mariadb_installed ? 'badge-ok' : 'badge-muted'}>
              {tuner.mariadb_installed ? 'Terpasang' : 'Tidak Terdeteksi'}
            </span>
          </div>
          <label class="field">
            <span>innodb_buffer_pool_size (MB)</span>
            <input class="input mono" type="number" min="64" max="65536" bind:value={tuner.mariadb.innodb_buffer_pool_size_mb} />
          </label>
          <label class="field">
            <span>max_connections</span>
            <input class="input mono" type="number" min="20" max="5000" bind:value={tuner.mariadb.max_connections} />
          </label>
          <label class="field">
            <span>long_query_time (detik)</span>
            <input class="input mono" type="number" min="1" max="60" bind:value={tuner.mariadb.long_query_time} />
          </label>
          <label style="display: flex; align-items: center; gap: 8px; font-size: 12.5px;">
            <input type="checkbox" bind:checked={tuner.mariadb.slow_query_log} />
            <span>Aktifkan slow_query_log</span>
          </label>
          <button class="btn btn-primary btn-sm" disabled={tunerBusy !== ''} onclick={() => saveTuning('mariadb')}>
            {tunerBusy === 'mariadb' ? 'Menerapkan...' : 'Terapkan Tuning MariaDB'}
          </button>
        </div>

        <!-- Redis Tuner -->
        <div class="card stack">
          <div class="row-between">
            <h3 style="margin: 0; font-size: 14.5px;">Redis Tuning</h3>
            <span class={tuner.redis_installed ? 'badge-ok' : 'badge-muted'}>
              {tuner.redis_installed ? 'Terpasang' : 'Tidak Terdeteksi'}
            </span>
          </div>
          <label class="field">
            <span>maxmemory (MB)</span>
            <input class="input mono" type="number" min="32" max="65536" bind:value={tuner.redis.maxmemory_mb} />
          </label>
          <label class="field">
            <span>maxmemory-policy</span>
            <select class="input mono" bind:value={tuner.redis.maxmemory_policy}>
              <option value="allkeys-lru">allkeys-lru</option>
              <option value="volatile-lru">volatile-lru</option>
              <option value="allkeys-lfu">allkeys-lfu</option>
              <option value="noeviction">noeviction</option>
            </select>
          </label>
          <label style="display: flex; align-items: center; gap: 8px; font-size: 12.5px;">
            <input type="checkbox" bind:checked={tuner.redis.appendonly} />
            <span>Aktifkan AOF Persistence (`appendonly yes`)</span>
          </label>
          <button class="btn btn-primary btn-sm" disabled={tunerBusy !== ''} onclick={() => saveTuning('redis')}>
            {tunerBusy === 'redis' ? 'Menerapkan...' : 'Terapkan Tuning Redis'}
          </button>
        </div>
      </div>
    {/if}
  {:else}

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
  {/if}
</div>

<style>
  .vtab {
    background: transparent; border: 1px solid var(--border); color: var(--muted);
    padding: 6px 12px; border-radius: 7px; font-size: 12.5px; cursor: pointer;
  }
  .vtab.active {
    background: var(--bg-elev, #27272a); color: var(--text, #fafafa); border-color: var(--accent, #38bdf8);
  }
  .field { display: flex; flex-direction: column; gap: 5px; font-size: 12.5px; color: var(--muted); }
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

<script>
  import { onMount } from 'svelte';
  import { apiFetch } from '../lib/api.js';

  let jobs = $state([]);
  let targets = $state({ databases: [], site_dirs: [] });
  let toast = $state('');
  let errMsg = $state('');
  let busy = $state('');

  // Form state (create or edit)
  let editingId = $state(null);
  let name = $state('');
  let jobType = $state('backup_db'); // backup_db | backup_site | http_ping | log_rotate | free_cache | shell
  let retentionCount = $state(7);

  // Preset-specific fields
  let presetDb = $state('all');
  let presetSitePath = $state('/www/wwwroot');
  let presetUploadCloud = $state(false);
  let presetUrl = $state('');
  let presetMethod = $state('GET');
  let presetLogDir = $state('/var/log/nginx');
  let presetLogMaxMb = $state(100);
  let shellCommand = $state('');

  // Visual Schedule Builder state
  let schedMode = $state('visual'); // visual | manual
  let freq = $state('daily'); // every_n_min | every_n_hour | daily | weekly | monthly
  let everyN = $state(15);
  let hour = $state(2);
  let minute = $state(0);
  let weekday = $state(0); // 0=Minggu..6=Sabtu
  let monthDay = $state(1); // 1..28
  let manualSchedule = $state('0 2 * * *');

  let logModal = $state({ open: false, job: null });

  const DAYS = ['Minggu', 'Senin', 'Selasa', 'Rabu', 'Kamis', 'Jumat', 'Sabtu'];
  const JOB_TYPES = [
    { id: 'backup_db', label: 'Backup Database', badge: 'DB BACKUP' },
    { id: 'backup_site', label: 'Backup Website', badge: 'SITE BACKUP' },
    { id: 'http_ping', label: 'HTTP Ping', badge: 'HTTP PING' },
    { id: 'log_rotate', label: 'Rotate Log', badge: 'LOG ROTATE' },
    { id: 'free_cache', label: 'Free Cache RAM', badge: 'FREE CACHE' },
    { id: 'shell', label: 'Shell Custom', badge: 'SHELL' },
  ];

  function pad2(n) {
    return String(Number(n) || 0).padStart(2, '0');
  }

  let computedSchedule = $derived.by(() => {
    if (schedMode === 'manual') return manualSchedule.trim();
    const m = Math.max(0, Math.min(59, Number(minute) || 0));
    const h = Math.max(0, Math.min(23, Number(hour) || 0));
    if (freq === 'every_n_min') {
      const n = Math.max(1, Math.min(59, Number(everyN) || 5));
      return `*/${n} * * * *`;
    }
    if (freq === 'every_n_hour') {
      const n = Math.max(1, Math.min(23, Number(everyN) || 1));
      return `${m} */${n} * * *`;
    }
    if (freq === 'daily') return `${m} ${h} * * *`;
    if (freq === 'weekly') return `${m} ${h} * * ${weekday}`;
    if (freq === 'monthly') {
      const d = Math.max(1, Math.min(28, Number(monthDay) || 1));
      return `${m} ${h} ${d} * *`;
    }
    return '0 2 * * *';
  });

  function describeCron(expr) {
    const p = (expr || '').trim().split(/\s+/);
    if (p.length !== 5) return expr;
    const [m, h, dom, mon, dow] = p;
    if (m.startsWith('*/') && h === '*' && dom === '*' && mon === '*' && dow === '*') {
      return `Setiap ${m.slice(2)} menit`;
    }
    if (h.startsWith('*/') && dom === '*' && mon === '*' && dow === '*') {
      return `Setiap ${h.slice(2)} jam (menit :${pad2(m)})`;
    }
    if (dom === '*' && mon === '*' && dow === '*' && /^\d+$/.test(m) && /^\d+$/.test(h)) {
      return `Setiap hari pukul ${pad2(h)}:${pad2(m)} UTC`;
    }
    if (dom === '*' && mon === '*' && /^[0-6]$/.test(dow) && /^\d+$/.test(m) && /^\d+$/.test(h)) {
      return `Setiap ${DAYS[Number(dow)]} pukul ${pad2(h)}:${pad2(m)} UTC`;
    }
    if (/^\d+$/.test(dom) && mon === '*' && dow === '*' && /^\d+$/.test(m) && /^\d+$/.test(h)) {
      return `Setiap tgl ${dom} pukul ${pad2(h)}:${pad2(m)} UTC`;
    }
    return `Jadwal kustom (${expr})`;
  }

  let humanSummary = $derived(describeCron(computedSchedule));

  function badgeForType(t) {
    return JOB_TYPES.find((x) => x.id === t)?.badge || 'SHELL';
  }

  function buildPresetConfig() {
    switch (jobType) {
      case 'backup_db':
        return JSON.stringify({ database: presetDb || 'all', upload_to_cloud: !!presetUploadCloud });
      case 'backup_site':
        return JSON.stringify({ target_path: presetSitePath.trim(), upload_to_cloud: !!presetUploadCloud });
      case 'http_ping':
        return JSON.stringify({ url: presetUrl.trim(), method: presetMethod });
      case 'log_rotate':
        return JSON.stringify({ target_dir: presetLogDir.trim(), max_mb: Number(presetLogMaxMb) || 100 });
      default:
        return '{}';
    }
  }

  export async function load() {
    try {
      const [jobsRes, tgtRes] = await Promise.all([
        apiFetch('/cron/jobs'),
        apiFetch('/cron/targets').catch(() => ({ databases: [], site_dirs: [] })),
      ]);
      jobs = jobsRes.jobs || [];
      targets = tgtRes;
      if (targets.site_dirs?.length && presetSitePath === '/www/wwwroot') {
        presetSitePath = targets.site_dirs[0];
      }
    } catch (e) {
      errMsg = e.message;
    }
  }

  function resetForm() {
    editingId = null;
    name = '';
    shellCommand = '';
    presetUrl = '';
    presetUploadCloud = false;
    retentionCount = 7;
    schedMode = 'visual';
    freq = 'daily';
    hour = 2;
    minute = 0;
  }

  function startEdit(j) {
    editingId = j.id;
    name = j.name;
    jobType = j.job_type || 'shell';
    retentionCount = j.retention_count || 7;
    schedMode = 'manual';
    manualSchedule = j.schedule;
    shellCommand = j.job_type === 'shell' ? j.command : '';
    try {
      const cfg = JSON.parse(j.preset_config || '{}');
      presetUploadCloud = !!cfg.upload_to_cloud;
      if (jobType === 'backup_db') presetDb = cfg.database || 'all';
      if (jobType === 'backup_site') presetSitePath = cfg.target_path || '/www/wwwroot';
      if (jobType === 'http_ping') {
        presetUrl = cfg.url || '';
        presetMethod = cfg.method || 'GET';
      }
      if (jobType === 'log_rotate') {
        presetLogDir = cfg.target_dir || '/var/log/nginx';
        presetLogMaxMb = cfg.max_mb || 100;
      }
    } catch {
      // ignore invalid JSON
    }
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }

  async function saveJob(e) {
    e.preventDefault();
    toast = '';
    errMsg = '';
    busy = 'save';
    try {
      const payload = {
        name: name.trim(),
        schedule: computedSchedule,
        command: jobType === 'shell' ? shellCommand.trim() : '',
        job_type: jobType,
        preset_config: buildPresetConfig(),
        retention_count: Number(retentionCount) || 7,
      };
      if (editingId) {
        await apiFetch(`/cron/jobs/${editingId}/update`, {
          method: 'POST',
          body: JSON.stringify(payload),
        });
        toast = `Cron job "${payload.name}" berhasil diperbarui.`;
      } else {
        await apiFetch('/cron/jobs', {
          method: 'POST',
          body: JSON.stringify(payload),
        });
        toast = `Cron job "${payload.name}" ditambahkan.`;
      }
      resetForm();
      await load();
    } catch (err) {
      errMsg = err.message;
    } finally {
      busy = '';
    }
  }

  async function toggleJob(j) {
    toast = '';
    errMsg = '';
    try {
      await apiFetch(`/cron/jobs/${j.id}/toggle`, {
        method: 'POST',
        body: JSON.stringify({ enabled: !j.enabled }),
      });
      await load();
    } catch (err) {
      errMsg = err.message;
    }
  }

  async function runNow(j) {
    busy = `run:${j.id}`;
    toast = '';
    errMsg = '';
    try {
      const res = await apiFetch(`/cron/jobs/${j.id}/run`, { method: 'POST' });
      toast = `Cron "${j.name}" selesai: ${res.job?.last_status}`;
      await load();
      if (res.job) logModal = { open: true, job: res.job };
    } catch (err) {
      errMsg = err.message;
    } finally {
      busy = '';
    }
  }

  async function deleteJob(j) {
    if (!confirm(`Hapus cron job "${j.name}"?`)) return;
    toast = '';
    errMsg = '';
    try {
      await apiFetch(`/cron/jobs/${j.id}/delete`, { method: 'POST' });
      toast = `Cron job "${j.name}" dihapus.`;
      if (editingId === j.id) resetForm();
      await load();
    } catch (err) {
      errMsg = err.message;
    }
  }

  onMount(() => { load(); });
</script>

<div class="stack">
  {#if toast}<div class="alert-info">{toast}</div>{/if}
  {#if errMsg}<div class="alert-danger">{errMsg}</div>{/if}

  <!-- VISUAL CRON BUILDER CARD -->
  <div class="card">
    <div class="row-between" style="margin-bottom: 12px;">
      <h2 class="section-title" style="margin: 0;">
        {editingId ? `Edit Cron Job #${editingId}` : 'Tambah Cron Job (Visual Builder & Native Presets)'}
      </h2>
      {#if editingId}
        <button class="btn btn-sm" type="button" onclick={resetForm}>Batal Edit</button>
      {/if}
    </div>

    <!-- 6 Preset Type Selector -->
    <div class="type-chips" style="margin-bottom: 14px;">
      {#each JOB_TYPES as t}
        <button
          type="button"
          class={['type-chip', jobType === t.id && 'active']}
          onclick={() => { jobType = t.id; }}
        >
          {t.label}
        </button>
      {/each}
    </div>

    <form class="stack" onsubmit={saveJob}>
      <div class="grid-2">
        <label class="field">
          <span>Nama Tugas</span>
          <input class="input" placeholder="Backup Harian DB / Ping Healthcheck" bind:value={name} required />
        </label>

        {#if jobType === 'backup_db'}
          <label class="field">
            <span>Target Database</span>
            <select class="input mono" bind:value={presetDb}>
              <option value="all">Semua Database Non-Sistem</option>
              {#each targets.databases as db}
                <option value={db}>{db}</option>
              {/each}
            </select>
          </label>
        {:else if jobType === 'backup_site'}
          <label class="field">
            <span>Direktori Website / Folder</span>
            <input class="input mono" list="site-dirs-list" bind:value={presetSitePath} placeholder="/www/wwwroot/example.com" required />
            <datalist id="site-dirs-list">
              {#each targets.site_dirs as dir}
                <option value={dir}></option>
              {/each}
            </datalist>
          </label>
        {:else if jobType === 'http_ping'}
          <label class="field">
            <span>URL Target (HTTP/HTTPS)</span>
            <input class="input mono" type="url" bind:value={presetUrl} placeholder="https://example.com/health" required />
          </label>
        {:else if jobType === 'log_rotate'}
          <label class="field">
            <span>Direktori Log (/var/log/... atau /www/wwwlogs/...)</span>
            <input class="input mono" bind:value={presetLogDir} placeholder="/var/log/nginx" required />
          </label>
        {:else if jobType === 'free_cache'}
          <div class="field">
            <span>Aksi Preset</span>
            <div class="preset-info mono">sync && echo 3 &gt; /proc/sys/vm/drop_caches</div>
          </div>
        {:else}
          <label class="field">
            <span>Perintah Shell</span>
            <input class="input mono" bind:value={shellCommand} placeholder="certbot renew --quiet" required />
          </label>
        {/if}
      </div>

      <!-- Extra Preset Params -->
      {#if jobType === 'backup_db' || jobType === 'backup_site'}
        <div class="grid-2">
          <label class="field">
            <span>Retensi (Simpan N backup terakhir)</span>
            <input class="input mono" type="number" min="1" max="100" bind:value={retentionCount} />
          </label>
          <div class="field">
            <span>Off-Site Cloud Backup</span>
            <label class="preset-info" style="display: flex; align-items: center; gap: 8px; cursor: pointer;">
              <input type="checkbox" bind:checked={presetUploadCloud} />
              <span>Auto-Upload ke Cloud S3/R2 (jika aktif) + rotasi {retentionCount} file</span>
            </label>
          </div>
        </div>
      {:else if jobType === 'http_ping'}
        <div class="grid-2">
          <label class="field">
            <span>HTTP Method</span>
            <select class="input mono" bind:value={presetMethod}>
              <option value="GET">GET</option>
              <option value="POST">POST</option>
            </select>
          </label>
        </div>
      {:else if jobType === 'log_rotate'}
        <div class="grid-2">
          <label class="field">
            <span>Batas Ukuran File Log (MB)</span>
            <input class="input mono" type="number" min="1" max="10000" bind:value={presetLogMaxMb} />
          </label>
        </div>
      {/if}

      <!-- Schedule Builder Box -->
      <div class="sched-box">
        <div class="row-between" style="margin-bottom: 10px; flex-wrap: wrap;">
          <div style="display: flex; gap: 6px; align-items: center; flex-wrap: wrap;">
            <button
              type="button"
              class={['mode-btn', schedMode === 'visual' && 'active']}
              onclick={() => { schedMode = 'visual'; }}
            >
              Mode Visual
            </button>
            <button
              type="button"
              class={['mode-btn', schedMode === 'manual' && 'active']}
              onclick={() => { manualSchedule = computedSchedule; schedMode = 'manual'; }}
            >
              Mode Cron Manual (5-field)
            </button>
            <span class="badge badge-muted mono" title="Scheduler Cron LEMBARA berjalan pada zona waktu UTC">Timezone: UTC</span>
          </div>
          <div class="summary-pill">
            <span>{humanSummary}</span>
            <code class="mono">{computedSchedule}</code>
          </div>
        </div>

        {#if schedMode === 'visual'}
          <div class="sched-grid">
            <label class="field">
              <span>Frekuensi</span>
              <select class="input" bind:value={freq}>
                <option value="every_n_min">Setiap N Menit</option>
                <option value="every_n_hour">Setiap N Jam</option>
                <option value="daily">Harian</option>
                <option value="weekly">Mingguan</option>
                <option value="monthly">Bulanan</option>
              </select>
            </label>

            {#if freq === 'every_n_min'}
              <label class="field">
                <span>Interval (1–59 menit)</span>
                <input class="input mono" type="number" min="1" max="59" bind:value={everyN} />
              </label>
            {:else if freq === 'every_n_hour'}
              <label class="field">
                <span>Interval (1–23 jam)</span>
                <input class="input mono" type="number" min="1" max="23" bind:value={everyN} />
              </label>
              <label class="field">
                <span>Pada Menit (0–59)</span>
                <input class="input mono" type="number" min="0" max="59" bind:value={minute} />
              </label>
            {:else}
              {#if freq === 'weekly'}
                <label class="field">
                  <span>Hari</span>
                  <select class="input" bind:value={weekday}>
                    {#each DAYS as d, idx}
                      <option value={idx}>{d}</option>
                    {/each}
                  </select>
                </label>
              {/if}
              {#if freq === 'monthly'}
                <label class="field">
                  <span>Tanggal (1–28)</span>
                  <input class="input mono" type="number" min="1" max="28" bind:value={monthDay} />
                </label>
              {/if}
              <label class="field">
                <span>Jam (UTC 0–23)</span>
                <input class="input mono" type="number" min="0" max="23" bind:value={hour} />
              </label>
              <label class="field">
                <span>Menit (0–59)</span>
                <input class="input mono" type="number" min="0" max="59" bind:value={minute} />
              </label>
            {/if}
          </div>
        {:else}
          <label class="field">
            <span>Ekspresi Cron 5-Field (menit jam tanggal bulan hari-pekan, UTC)</span>
            <input class="input mono" bind:value={manualSchedule} placeholder="0 2 * * *" required />
          </label>
        {/if}
      </div>

      <div style="display: flex; justify-content: flex-end; gap: 8px;">
        <button class="btn btn-primary" type="submit" disabled={busy !== ''}>
          {busy === 'save' ? 'Menyimpan...' : editingId ? 'Simpan Perubahan' : '+ Tambah Cron Job'}
        </button>
      </div>
    </form>
  </div>

  <!-- CRON JOBS TABLE -->
  <div class="card">
    <div class="row-between" style="margin-bottom: 12px;">
      <h2 class="section-title" style="margin: 0;">Daftar Cron Jobs ({jobs.length})</h2>
      <button class="btn btn-sm" onclick={load}>Refresh</button>
    </div>

    {#if !jobs.length}
      <div class="muted">Belum ada cron job terjadwal.</div>
    {:else}
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Tugas & Detail</th>
              <th>Jadwal (UTC)</th>
              <th>Status</th>
              <th>Terakhir Jalan</th>
              <th>Aksi</th>
            </tr>
          </thead>
          <tbody>
            {#each jobs as j}
              <tr>
                <td>
                  <div style="display: flex; align-items: center; gap: 6px; flex-wrap: wrap;">
                    <span class="type-badge mono">{badgeForType(j.job_type)}</span>
                    <strong>{j.name}</strong>
                    {#if j.job_type === 'backup_db' || j.job_type === 'backup_site'}
                      <span class="muted mono" style="font-size: 11px;">(simpan {j.retention_count})</span>
                    {/if}
                  </div>
                  <div class="mono muted" style="font-size: 11.5px; margin-top: 2px; word-break: break-all;">{j.command}</div>
                </td>
                <td>
                  <div style="font-size: 12.5px;">{describeCron(j.schedule)}</div>
                  <div class="mono muted" style="font-size: 11px;">{j.schedule}</div>
                </td>
                <td>
                  <span class={['badge', j.enabled ? 'badge-ok' : 'badge-muted']}>
                    {j.enabled ? 'Aktif' : 'Pause'}
                  </span>
                </td>
                <td class="mono" style="font-size: 12px;">
                  {#if j.last_run}
                    <span class={['badge', j.last_status === 'OK' ? 'badge-ok' : 'badge-danger']}>{j.last_status}</span>
                    <div class="muted" style="font-size: 11px; margin-top: 2px;">
                      {j.last_run.replace('T', ' ').slice(0, 19)}
                    </div>
                  {:else}
                    <span class="muted">Belum pernah</span>
                  {/if}
                </td>
                <td>
                  <div style="display: flex; gap: 5px; flex-wrap: wrap;">
                    <button class="btn btn-primary btn-sm" disabled={busy !== ''} onclick={() => runNow(j)}>
                      {busy === `run:${j.id}` ? 'Running...' : 'Run Now'}
                    </button>
                    <button class="btn btn-sm" onclick={() => startEdit(j)}>Edit</button>
                    <button class="btn btn-sm" onclick={() => toggleJob(j)}>
                      {j.enabled ? 'Pause' : 'Aktifkan'}
                    </button>
                    {#if j.last_run}
                      <button class="btn btn-sm" onclick={() => { logModal = { open: true, job: j }; }}>Log</button>
                    {/if}
                    <button class="btn btn-sm btn-danger" onclick={() => deleteJob(j)}>Hapus</button>
                  </div>
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
  </div>
</div>

{#if logModal.open && logModal.job}
  <div
    class="modal-backdrop"
    onclick={() => { logModal = { open: false, job: null }; }}
    onkeydown={(e) => e.key === 'Escape' && (logModal = { open: false, job: null })}
    role="presentation"
  >
    <div
      class="card modal"
      onclick={(e) => e.stopPropagation()}
      onkeydown={(e) => e.stopPropagation()}
      role="dialog"
      aria-modal="true"
      tabindex="-1"
    >
      <div class="row-between" style="margin-bottom: 12px;">
        <h3 class="mono" style="margin: 0; font-size: 14px;">Cron Output: {logModal.job.name}</h3>
        <button class="btn btn-sm" onclick={() => { logModal = { open: false, job: null }; }}>Tutup</button>
      </div>
      <pre class="log-box mono">{logModal.job.last_output || '(tidak ada output)'}</pre>
    </div>
  </div>
{/if}

<style>
  .stack { display: flex; flex-direction: column; gap: 14px; }
  .grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; }
  .row-between { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .section-title { font-size: 14.5px; font-weight: 600; }
  .field { display: flex; flex-direction: column; gap: 5px; font-size: 12px; color: var(--muted); }
  .muted { color: var(--muted); }

  .type-chips { display: flex; flex-wrap: wrap; gap: 6px; }
  .type-chip {
    padding: 6px 11px; border-radius: 7px; font-size: 12px; font-weight: 500;
    background: var(--code-bg); border: 1px solid var(--border); color: var(--muted); cursor: pointer;
  }
  .type-chip:hover { color: var(--text); border-color: var(--border-strong); }
  .type-chip.active { color: #34d399; border-color: rgba(16, 185, 129, 0.5); background: rgba(16, 185, 129, 0.1); }

  .preset-info {
    padding: 8px 10px; border-radius: 6px; background: var(--code-bg); border: 1px solid var(--border);
    font-size: 12px; color: var(--text);
  }

  .sched-box {
    border: 1px solid var(--border); border-radius: 8px; padding: 12px;
    background: rgba(255, 255, 255, 0.015);
  }
  .sched-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px; }
  .mode-btn {
    padding: 5px 10px; border-radius: 6px; font-size: 12px; cursor: pointer;
    background: transparent; border: 1px solid transparent; color: var(--muted);
  }
  .mode-btn.active { background: #1e1e24; border-color: var(--border-strong); color: var(--code-text); }
  .summary-pill {
    display: inline-flex; align-items: center; gap: 8px; font-size: 12px; color: #34d399;
    background: rgba(16, 185, 129, 0.1); border: 1px solid rgba(16, 185, 129, 0.3);
    padding: 4px 10px; border-radius: 999px;
  }
  .summary-pill code { color: var(--code-text); font-size: 11.5px; }

  .type-badge {
    font-size: 10px; padding: 2px 6px; border-radius: 4px;
    background: rgba(16, 185, 129, 0.14); color: #34d399; font-weight: 600;
  }

  .alert-danger {
    padding: 9px 12px; border-radius: 7px; font-size: 12.5px;
    background: rgba(239, 68, 68, 0.1); border: 1px solid rgba(239, 68, 68, 0.3); color: #f87171;
  }
  .alert-info {
    padding: 9px 12px; border-radius: 7px; font-size: 12.5px;
    background: rgba(16, 185, 129, 0.1); border: 1px solid rgba(16, 185, 129, 0.3); color: #34d399;
  }
  .modal-backdrop {
    position: fixed; inset: 0; background: rgba(0, 0, 0, 0.75);
    display: flex; align-items: center; justify-content: center; padding: 18px; z-index: 60;
  }
  .modal { width: 100%; max-width: 820px; max-height: 80vh; display: flex; flex-direction: column; }
  .log-box {
    background: var(--code-bg); border: 1px solid var(--border); border-radius: 8px;
    padding: 12px; font-size: 12px; overflow: auto; max-height: 60vh; white-space: pre-wrap; color: var(--code-text);
  }
</style>

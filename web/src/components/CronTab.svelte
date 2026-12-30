<script>
  import { onMount } from 'svelte';
  import { apiFetch } from '../lib/api.js';

  let jobs = $state([]);
  let toast = $state('');
  let errMsg = $state('');
  let busy = $state('');

  let name = $state('');
  let schedule = $state('0 2 * * *');
  let command = $state('');

  let logModal = $state({ open: false, job: null });

  const presets = [
    { label: 'Tiap 5 menit', sched: '*/5 * * * *' },
    { label: 'Tiap jam', sched: '0 * * * *' },
    { label: 'Harian 02:00 UTC', sched: '0 2 * * *' },
    { label: 'Mingguan (Min 03:00)', sched: '0 3 * * 0' },
  ];

  export async function load() {
    try {
      const res = await apiFetch('/cron/jobs');
      jobs = res.jobs || [];
    } catch (e) {
      errMsg = e.message;
    }
  }

  async function createJob(e) {
    e.preventDefault();
    toast = '';
    errMsg = '';
    busy = 'create';
    try {
      await apiFetch('/cron/jobs', {
        method: 'POST',
        body: JSON.stringify({ name, schedule, command }),
      });
      toast = `Cron job "${name}" ditambahkan.`;
      name = '';
      command = '';
      await load();
    } catch (err) {
      errMsg = err.message;
    } finally {
      busy = '';
    }
  }

  async function toggleJob(j) {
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
    try {
      await apiFetch(`/cron/jobs/${j.id}/delete`, { method: 'POST' });
      toast = `Cron job "${j.name}" dihapus.`;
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

  <div class="card">
    <h2 class="section-title">Tambah Cron Job (Native Rust Scheduler)</h2>
    <div class="chips" style="margin-bottom: 12px;">
      {#each presets as p}
        <button type="button" class="chip mono" onclick={() => (schedule = p.sched)}>
          {p.label} ({p.sched})
        </button>
      {/each}
    </div>
    <form class="grid-form" onsubmit={createJob}>
      <label class="field">
        <span>Nama Tugas</span>
        <input class="input" placeholder="Renew SSL / Clean Logs" bind:value={name} required />
      </label>
      <label class="field">
        <span>Jadwal Cron (5-field UTC)</span>
        <input class="input mono" placeholder="0 2 * * *" bind:value={schedule} required />
      </label>
      <label class="field" style="grid-column: span 2;">
        <span>Perintah Shell</span>
        <input class="input mono" placeholder="certbot renew --quiet" bind:value={command} required />
      </label>
      <div style="display: flex; align-items: flex-end;">
        <button class="btn btn-primary" type="submit" disabled={busy !== ''}>
          {busy === 'create' ? 'Menyimpan...' : '+ Tambah Cron'}
        </button>
      </div>
    </form>
  </div>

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
              <th>Nama & Perintah</th>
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
                  <div style="font-weight: 600;">{j.name}</div>
                  <div class="mono muted" style="font-size: 11.5px;">{j.command}</div>
                </td>
                <td class="mono">{j.schedule}</td>
                <td>
                  <span class="badge {j.enabled ? 'badge-ok' : 'badge-muted'}">
                    {j.enabled ? 'Aktif' : 'Pause'}
                  </span>
                </td>
                <td class="mono" style="font-size: 12px;">
                  {#if j.last_run}
                    <span class="badge {j.last_status === 'OK' ? 'badge-ok' : 'badge-danger'}">{j.last_status}</span>
                    <div class="muted" style="font-size: 11px; margin-top: 2px;">
                      {j.last_run.replace('T', ' ').slice(0, 19)}
                    </div>
                  {:else}
                    <span class="muted">Belum pernah</span>
                  {/if}
                </td>
                <td>
                  <div style="display: flex; gap: 6px; flex-wrap: wrap;">
                    <button class="btn btn-primary btn-sm" disabled={busy !== ''} onclick={() => runNow(j)}>
                      {busy === `run:${j.id}` ? 'Running...' : 'Run Now'}
                    </button>
                    <button class="btn btn-sm" onclick={() => toggleJob(j)}>
                      {j.enabled ? 'Pause' : 'Aktifkan'}
                    </button>
                    {#if j.last_run}
                      <button class="btn btn-sm" onclick={() => (logModal = { open: true, job: j })}>Output</button>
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
    onclick={() => (logModal.open = false)}
    onkeydown={(e) => e.key === 'Escape' && (logModal.open = false)}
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
        <h3 class="mono">Cron Output: {logModal.job.name}</h3>
        <button class="btn btn-sm" onclick={() => (logModal.open = false)}>Tutup</button>
      </div>
      <pre class="log-box mono">{logModal.job.last_output || '(tidak ada output)'}</pre>
    </div>
  </div>
{/if}

<style>
  .stack { display: flex; flex-direction: column; gap: 14px; }
  .grid-form { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 12px; }
  .row-between { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .section-title { font-size: 15px; font-weight: 600; margin-bottom: 12px; }
  .field { display: flex; flex-direction: column; gap: 6px; font-size: 13px; color: var(--muted); }
  .muted { color: var(--muted); }
  .chips { display: flex; flex-wrap: wrap; gap: 6px; }
  .chip {
    background: var(--surface-2); border: 1px solid var(--border); color: var(--accent);
    padding: 4px 9px; border-radius: 999px; font-size: 11.5px; cursor: pointer;
  }
  .chip:hover { border-color: var(--accent); }
  .alert-danger {
    padding: 10px 12px; border-radius: 8px; font-size: 13px;
    background: rgba(248, 113, 113, 0.12); border: 1px solid rgba(248, 113, 113, 0.35); color: var(--danger);
  }
  .alert-info {
    padding: 10px 12px; border-radius: 8px; font-size: 13px;
    background: rgba(56, 189, 248, 0.12); border: 1px solid rgba(56, 189, 248, 0.35); color: var(--accent);
  }
  .modal-backdrop {
    position: fixed; inset: 0; background: rgba(0, 0, 0, 0.75);
    display: flex; align-items: center; justify-content: center; padding: 18px; z-index: 60;
  }
  .modal { width: 100%; max-width: 820px; max-height: 80vh; display: flex; flex-direction: column; }
  .log-box {
    background: #070a10; border: 1px solid var(--border); border-radius: 8px;
    padding: 12px; font-size: 12px; overflow: auto; max-height: 60vh; white-space: pre-wrap; color: #cbd5e1;
  }
</style>

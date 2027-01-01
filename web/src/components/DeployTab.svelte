<script>
  import { onMount } from 'svelte';
  import { apiFetch, getBasePath } from '../lib/api.js';

  let projects = $state([]);
  let toast = $state('');
  let errMsg = $state('');
  let busy = $state('');

  let name = $state('');
  let repoPath = $state('/www/wwwroot/backend/');
  let branch = $state('main');
  let buildPreset = $state('cargo-release');
  let serviceUnit = $state('');

  let runsModal = $state({ open: false, project: null, runs: [], loading: false });

  export async function load() {
    try {
      const res = await apiFetch('/deploy/projects');
      projects = res.projects || [];
    } catch (e) {
      errMsg = e.message;
    }
  }

  async function createProject(e) {
    e.preventDefault();
    toast = '';
    errMsg = '';
    busy = 'create';
    try {
      await apiFetch('/deploy/projects', {
        method: 'POST',
        body: JSON.stringify({
          name,
          repo_path: repoPath,
          branch,
          build_preset: buildPreset,
          service_unit: serviceUnit,
        }),
      });
      toast = `Project deploy "${name}" ditambahkan.`;
      name = '';
      serviceUnit = '';
      await load();
    } catch (err) {
      errMsg = err.message;
    } finally {
      busy = '';
    }
  }

  async function runDeploy(p, rollback = false) {
    const label = rollback ? 'ROLLBACK' : 'DEPLOY';
    if (!confirm(`Jalankan ${label} untuk "${p.name}"?`)) return;
    busy = `${p.id}:${label}`;
    toast = '';
    errMsg = '';
    try {
      const ep = rollback ? `/deploy/projects/${p.id}/rollback` : `/deploy/projects/${p.id}/run`;
      const res = await apiFetch(ep, { method: 'POST' });
      toast = `${label} ${p.name}: ${res.run?.status} (commit ${res.run?.commit_hash || '-'})`;
      await load();
      await openRuns(p);
    } catch (err) {
      errMsg = err.message;
    } finally {
      busy = '';
    }
  }

  async function deleteProject(p) {
    if (!confirm(`Hapus project deploy "${p.name}"?`)) return;
    try {
      await apiFetch(`/deploy/projects/${p.id}/delete`, { method: 'POST' });
      toast = `Project "${p.name}" dihapus.`;
      await load();
    } catch (err) {
      errMsg = err.message;
    }
  }

  async function openRuns(p) {
    runsModal = { open: true, project: p, runs: [], loading: true };
    try {
      const res = await apiFetch(`/deploy/projects/${p.id}/runs`);
      runsModal = { open: true, project: p, runs: res.runs || [], loading: false };
    } catch (err) {
      runsModal = { open: true, project: p, runs: [], loading: false };
      errMsg = err.message;
    }
  }

  function copyWebhook(p) {
    const url = `${location.origin}${getBasePath()}/api/webhooks/deploy/${p.id}?token=${p.webhook_token}`;
    navigator.clipboard?.writeText(url);
    toast = `Webhook URL disalin: ${url}`;
  }

  onMount(() => { load(); });
</script>

<div class="stack">
  {#if toast}<div class="alert-info mono" style="word-break: break-all;">{toast}</div>{/if}
  {#if errMsg}<div class="alert-danger">{errMsg}</div>{/if}

  <div class="card">
    <h2 class="section-title">Tambah Git Auto-Deploy Project</h2>
    <form class="grid-form" onsubmit={createProject}>
      <label class="field">
        <span>Nama Project</span>
        <input class="input" placeholder="kelasku-api" bind:value={name} required />
      </label>
      <label class="field">
        <span>Repo Path di Server</span>
        <input class="input mono" bind:value={repoPath} required />
      </label>
      <label class="field">
        <span>Branch</span>
        <input class="input mono" bind:value={branch} required />
      </label>
      <label class="field">
        <span>Build Preset</span>
        <select class="input" bind:value={buildPreset}>
          <option value="cargo-release">Rust (cargo build --release)</option>
          <option value="go-build">Golang (go build ./...)</option>
          <option value="npm-build">Node/Vite (npm run build)</option>
          <option value="none">Git Pull Only (tanpa build)</option>
        </select>
      </label>
      <label class="field">
        <span>Systemd Service Restart (opsional)</span>
        <input class="input mono" placeholder="kelasku.service" bind:value={serviceUnit} />
      </label>
      <div style="display: flex; align-items: flex-end;">
        <button class="btn btn-primary" type="submit" disabled={busy !== ''}>
          {busy === 'create' ? 'Menyimpan...' : '+ Tambah Project'}
        </button>
      </div>
    </form>
  </div>

  <div class="card">
    <div class="row-between" style="margin-bottom: 12px;">
      <h2 class="section-title" style="margin: 0;">Daftar Deploy Pipeline ({projects.length})</h2>
      <button class="btn btn-sm" onclick={load}>Refresh</button>
    </div>

    {#if !projects.length}
      <div class="muted">Belum ada deploy project. Tambahkan di atas untuk mengaktifkan Git Auto-Deploy & Webhook.</div>
    {:else}
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Project</th>
              <th>Repo & Branch</th>
              <th>Build / Service</th>
              <th>Commit</th>
              <th>Aksi</th>
            </tr>
          </thead>
          <tbody>
            {#each projects as p}
              <tr>
                <td class="mono" style="font-weight: 600;">{p.name}</td>
                <td class="mono" style="font-size: 12px;">
                  <div>{p.repo_path}</div>
                  <div class="muted">branch: {p.branch}</div>
                </td>
                <td class="mono" style="font-size: 12px;">
                  <span class="badge badge-muted">{p.build_preset}</span>
                  {#if p.service_unit}
                    <div class="muted" style="margin-top: 3px;">↻ {p.service_unit}</div>
                  {/if}
                </td>
                <td class="mono" style="font-size: 12px;">
                  <div>now: {p.last_commit || '-'}</div>
                  {#if p.prev_commit}
                    <div class="muted">prev: {p.prev_commit}</div>
                  {/if}
                </td>
                <td>
                  <div style="display: flex; gap: 6px; flex-wrap: wrap;">
                    <button class="btn btn-primary btn-sm" disabled={busy !== ''} onclick={() => runDeploy(p, false)}>
                      Deploy
                    </button>
                    {#if p.prev_commit}
                      <button class="btn btn-sm" disabled={busy !== ''} onclick={() => runDeploy(p, true)}>
                        Rollback
                      </button>
                    {/if}
                    <button class="btn btn-sm" onclick={() => copyWebhook(p)}>Webhook</button>
                    <button class="btn btn-sm" onclick={() => openRuns(p)}>Logs</button>
                    <button class="btn btn-sm btn-danger" onclick={() => deleteProject(p)}>Hapus</button>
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

{#if runsModal.open}
  <div
    class="modal-backdrop"
    onclick={() => (runsModal.open = false)}
    onkeydown={(e) => e.key === 'Escape' && (runsModal.open = false)}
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
        <h3 class="mono">Deploy History: {runsModal.project?.name}</h3>
        <button class="btn btn-sm" onclick={() => (runsModal.open = false)}>Tutup</button>
      </div>
      <div class="runs-list">
        {#if runsModal.loading}
          <div class="muted">Memuat riwayat...</div>
        {:else if !runsModal.runs.length}
          <div class="muted">Belum pernah dijalankan.</div>
        {:else}
          {#each runsModal.runs as r}
            <div class="run-item">
              <div class="row-between" style="margin-bottom: 6px;">
                <div>
                  <span class="badge {r.status === 'OK' ? 'badge-ok' : 'badge-danger'}">{r.status}</span>
                  <span class="mono" style="margin-left: 8px; font-size: 12px;">commit {r.commit_hash || '-'}</span>
                  <span class="muted" style="margin-left: 8px; font-size: 12px;">oleh {r.triggered_by}</span>
                </div>
                <span class="mono muted" style="font-size: 11px;">{r.started_at.replace('T', ' ').slice(0, 19)}</span>
              </div>
              <pre class="log-box mono">{r.output}</pre>
            </div>
          {/each}
        {/if}
      </div>
    </div>
  </div>
{/if}

<style>
  .stack { display: flex; flex-direction: column; gap: 14px; }
  .grid-form { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 12px; }
  .row-between { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .section-title { font-size: 15px; font-weight: 600; margin-bottom: 12px; }
  .field { display: flex; flex-direction: column; gap: 6px; font-size: 13px; color: var(--muted); }
  .muted { color: var(--muted); }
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
  .modal { width: 100%; max-width: 880px; max-height: 84vh; display: flex; flex-direction: column; }
  .runs-list { overflow: auto; display: flex; flex-direction: column; gap: 12px; }
  .run-item { background: var(--surface-2); border: 1px solid var(--border); border-radius: 8px; padding: 10px; }
  .log-box {
    background: var(--code-bg); border: 1px solid var(--border); border-radius: 6px;
    padding: 10px; font-size: 11px; max-height: 220px; overflow: auto; white-space: pre-wrap; color: var(--code-text);
  }
</style>

<script>
  import { apiFetch } from '../lib/api.js';

  let { open = false, editingApp = null, onclose = () => {}, onsaved = () => {} } = $props();

  const RUNTIME_PRESETS = {
    node: { label: 'Node.js', exec: '/usr/bin/node dist/server.js', env: 'NODE_ENV=production\nPORT=3000' },
    go: { label: 'Go Binary', exec: '/www/wwwroot/myapp/server', env: 'PORT=8080' },
    rust: { label: 'Rust Binary', exec: '/www/wwwroot/myapp/target/release/app', env: 'RUST_LOG=info\nPORT=8080' },
    python: { label: 'Python (Uvicorn/Gunicorn)', exec: '/www/wwwroot/myapp/venv/bin/uvicorn main:app --host 127.0.0.1 --port 8000', env: 'PYTHONUNBUFFERED=1' },
    custom: { label: 'Custom Command', exec: '', env: '' },
  };

  let slug = $state('');
  let runtime = $state('node');
  let description = $state('');
  let workingDir = $state('/www/wwwroot/');
  let execStart = $state(RUNTIME_PRESETS.node.exec);
  let user = $state('www-data');
  let envText = $state(RUNTIME_PRESETS.node.env);
  let memoryMaxMb = $state('256');
  let cpuQuotaPercent = $state('100');
  let autoStart = $state(true);
  let busy = $state(false);
  let errMsg = $state('');

  $effect(() => {
    if (!open) return;
    errMsg = '';
    if (editingApp) {
      slug = editingApp.slug || '';
      runtime = editingApp.runtime || 'custom';
      description = editingApp.description || '';
      workingDir = editingApp.working_dir || '/www/wwwroot/';
      execStart = editingApp.exec_start || '';
      user = editingApp.user || 'www-data';
      envText = (editingApp.env_vars || []).join('\n');
      memoryMaxMb = editingApp.memory_max_mb ? String(editingApp.memory_max_mb) : '';
      cpuQuotaPercent = editingApp.cpu_quota_percent ? String(editingApp.cpu_quota_percent) : '';
      autoStart = true;
    } else {
      slug = '';
      runtime = 'node';
      description = '';
      workingDir = '/www/wwwroot/';
      execStart = RUNTIME_PRESETS.node.exec;
      user = 'www-data';
      envText = RUNTIME_PRESETS.node.env;
      memoryMaxMb = '256';
      cpuQuotaPercent = '100';
      autoStart = true;
    }
  });

  function selectRuntime(rt) {
    runtime = rt;
    if (!editingApp) {
      execStart = RUNTIME_PRESETS[rt]?.exec || '';
      envText = RUNTIME_PRESETS[rt]?.env || '';
    }
  }

  async function submitForm(e) {
    e.preventDefault();
    errMsg = '';
    busy = true;
    try {
      const env_vars = envText
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean);
      const mem = memoryMaxMb.trim() ? Number(memoryMaxMb.trim()) : null;
      const cpu = cpuQuotaPercent.trim() ? Number(cpuQuotaPercent.trim()) : null;

      const res = await apiFetch('/services/apps', {
        method: 'POST',
        body: JSON.stringify({
          slug: slug.trim().toLowerCase(),
          runtime,
          description: description.trim(),
          working_dir: workingDir.trim(),
          exec_start: execStart.trim(),
          user: user.trim() || 'www-data',
          env_vars,
          memory_max_mb: mem,
          cpu_quota_percent: cpu,
          auto_start: autoStart,
        }),
      });
      onsaved(res.message || `Daemon ${res.unit} disimpan.`);
      onclose();
    } catch (err) {
      errMsg = err.message;
    } finally {
      busy = false;
    }
  }
</script>

{#if open}
  <div
    class="modal-backdrop"
    role="presentation"
    onclick={onclose}
    onkeydown={(e) => { if (e.key === 'Escape') onclose(); }}
  >
    <div
      class="card app-modal"
      role="dialog"
      aria-modal="true"
      tabindex="-1"
      onclick={(e) => e.stopPropagation()}
      onkeydown={(e) => e.stopPropagation()}
    >
      <div class="row-between" style="margin-bottom: 12px;">
        <h3 style="margin: 0; font-size: 15px;">
          {editingApp ? `Edit Managed Daemon: lembara-app-${editingApp.slug}.service` : 'Buat App Daemon (Pengganti PM2 / Supervisor)'}
        </h3>
        <button class="btn btn-sm" type="button" onclick={onclose}>Tutup</button>
      </div>

      {#if errMsg}
        <div class="alert-danger" style="margin-bottom: 10px;">{errMsg}</div>
      {/if}

      <div class="rt-chips" style="margin-bottom: 12px;">
        {#each Object.entries(RUNTIME_PRESETS) as [key, info]}
          <button
            type="button"
            class={['rt-chip', runtime === key && 'active']}
            onclick={() => selectRuntime(key)}
          >
            {info.label}
          </button>
        {/each}
      </div>

      <form class="stack" onsubmit={submitForm}>
        <div class="grid-2">
          <label class="field">
            <span>Slug Unit (lembara-app-&lt;slug&gt;.service)</span>
            <input class="input mono" placeholder="api-utama" bind:value={slug} disabled={!!editingApp} required />
          </label>
          <label class="field">
            <span>User Linux</span>
            <input class="input mono" placeholder="www-data / root" bind:value={user} required />
          </label>
        </div>

        <label class="field">
          <span>Working Directory (path absolut)</span>
          <input class="input mono" placeholder="/www/wwwroot/api-utama" bind:value={workingDir} required />
        </label>

        <label class="field">
          <span>ExecStart (perintah eksekusi lengkap)</span>
          <input class="input mono" placeholder="/usr/bin/node dist/server.js" bind:value={execStart} required />
        </label>

        <label class="field">
          <span>Deskripsi (opsional)</span>
          <input class="input" placeholder="Backend API Node.js" bind:value={description} />
        </label>

        <label class="field">
          <span>Environment Variables (1 baris per KEY=VALUE)</span>
          <textarea class="input mono" rows="3" placeholder="NODE_ENV=production&#10;PORT=3000" bind:value={envText}></textarea>
        </label>

        <div class="grid-2">
          <label class="field">
            <span>Batas RAM MemoryMax (MB, opsional)</span>
            <input class="input mono" type="number" min="32" max="65536" placeholder="256" bind:value={memoryMaxMb} />
          </label>
          <label class="field">
            <span>Batas CPUQuota (%, opsional)</span>
            <input class="input mono" type="number" min="5" max="1600" placeholder="100" bind:value={cpuQuotaPercent} />
          </label>
        </div>

        <label style="display: flex; align-items: center; gap: 8px; font-size: 13px;">
          <input type="checkbox" bind:checked={autoStart} />
          <span>Auto-enable &amp; langsung jalankan daemon (`systemctl enable --now`)</span>
        </label>

        <div style="display: flex; justify-content: flex-end; gap: 8px;">
          <button class="btn" type="button" onclick={onclose}>Batal</button>
          <button class="btn btn-primary" type="submit" disabled={busy}>
            {busy ? 'Menyimpan...' : 'Simpan & Terapkan Daemon'}
          </button>
        </div>
      </form>
    </div>
  </div>
{/if}

<style>
  .modal-backdrop {
    position: fixed; inset: 0; background: rgba(0, 0, 0, 0.62); z-index: 70;
    display: flex; align-items: center; justify-content: center; padding: 16px;
  }
  .app-modal {
    width: min(620px, 96vw); max-height: 92vh; overflow-y: auto;
  }
  .stack { display: flex; flex-direction: column; gap: 10px; }
  .grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 10px; }
  .row-between { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .field { display: flex; flex-direction: column; gap: 5px; font-size: 12.5px; color: var(--muted); }
  .rt-chips { display: flex; gap: 6px; flex-wrap: wrap; }
  .rt-chip {
    background: transparent; border: 1px solid var(--border); color: var(--muted);
    padding: 5px 10px; border-radius: 6px; font-size: 12px; cursor: pointer;
  }
  .rt-chip.active {
    background: var(--bg-elev, #27272a); color: var(--text, #fafafa); border-color: var(--accent, #38bdf8);
  }
  .alert-danger {
    padding: 9px 12px; border-radius: 7px; font-size: 12.5px;
    background: rgba(239, 68, 68, 0.12); border: 1px solid rgba(239, 68, 68, 0.35); color: #f87171;
  }
</style>

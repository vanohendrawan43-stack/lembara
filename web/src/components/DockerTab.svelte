<script>
  import { onMount } from 'svelte';
  import { apiFetch } from '../lib/api.js';
  import CodeEditor from './CodeEditor.svelte';

  let subTab = $state('containers'); // containers | catalog | stacks | images
  let data = $state({ supported: true, containers: [], message: null });
  let catalogApps = $state([]);
  let stacks = $state([]);
  let images = $state([]);

  let toast = $state('');
  let errMsg = $state('');
  let consoleOut = $state('');
  let busy = $state('');
  let logModal = $state({ open: false, name: '', logs: '', loading: false });

  let stackName = $state('');
  let stackYaml = $state(`services:\n  redis:\n    image: redis:7-alpine\n    restart: unless-stopped\n    ports:\n      - "127.0.0.1:6379:6379"\n`);

  const templates = [
    {
      label: 'Redis (Local-Safe)',
      name: 'redis-local',
      yaml: `services:\n  redis:\n    image: redis:7-alpine\n    restart: unless-stopped\n    ports:\n      - "127.0.0.1:6379:6379"\n`,
    },
    {
      label: 'Uptime Kuma',
      name: 'uptime-kuma',
      yaml: `services:\n  uptime-kuma:\n    image: louislam/uptime-kuma:1\n    restart: unless-stopped\n    ports:\n      - "127.0.0.1:3001:3001"\n    volumes:\n      - kuma-data:/app/data\nvolumes:\n  kuma-data:\n`,
    },
  ];

  export async function loadContainers() {
    try {
      data = await apiFetch('/docker/containers');
    } catch (e) {
      errMsg = e.message;
    }
  }

  async function loadCatalog() {
    try {
      const res = await apiFetch('/docker/catalog');
      catalogApps = res.apps || [];
    } catch (e) {
      errMsg = e.message;
    }
  }

  function useCatalogApp(app) {
    stackName = app.id;
    stackYaml = app.compose_yaml;
    subTab = 'stacks';
    toast = `Template "${app.name}" dimuat ke Compose Editor. Sesuaikan password/port jika perlu lalu klik Deploy.`;
  }

  async function loadStacks() {
    try {
      const res = await apiFetch('/docker/stacks');
      stacks = res.stacks || [];
    } catch (e) {
      errMsg = e.message;
    }
  }

  async function loadImages() {
    try {
      const res = await apiFetch('/docker/images');
      images = res.images || [];
    } catch (e) {
      images = [];
      errMsg = e.message;
    }
  }

  async function action(c, act) {
    if (!confirm(`Yakin ingin ${act.toUpperCase()} container ${c.name}?`)) return;
    busy = `${c.id}:${act}`;
    toast = '';
    errMsg = '';
    try {
      const res = await apiFetch(`/docker/containers/${encodeURIComponent(c.id)}/${act}`, { method: 'POST' });
      toast = res.message || `Berhasil ${act} ${c.name}`;
      await loadContainers();
    } catch (e) {
      errMsg = e.message;
    } finally {
      busy = '';
    }
  }

  async function viewLogs(c) {
    logModal = { open: true, name: c.name, logs: '', loading: true };
    try {
      const res = await apiFetch(`/docker/containers/${encodeURIComponent(c.id)}/logs?lines=150`);
      logModal = { open: true, name: c.name, logs: res.logs || '(kosong)', loading: false };
    } catch (e) {
      logModal = { open: true, name: c.name, logs: `Error: ${e.message}`, loading: false };
    }
  }

  async function deployStack(e, up = true) {
    e?.preventDefault();
    busy = 'stack-deploy';
    toast = '';
    errMsg = '';
    consoleOut = '';
    try {
      const res = await apiFetch('/docker/stacks/deploy', {
        method: 'POST',
        body: JSON.stringify({ name: stackName, yaml: stackYaml, up }),
      });
      toast = up ? `Stack "${stackName}" berhasil di-deploy.` : `Stack "${stackName}" disimpan.`;
      consoleOut = res.output || '';
      await loadStacks();
      await loadContainers();
    } catch (err) {
      errMsg = err.message;
    } finally {
      busy = '';
    }
  }

  async function downStack(name) {
    if (!confirm(`Hentikan (docker compose down) stack "${name}"?`)) return;
    busy = `down:${name}`;
    try {
      const res = await apiFetch(`/docker/stacks/${encodeURIComponent(name)}/down`, { method: 'POST' });
      toast = `Stack "${name}" dihentikan.`;
      consoleOut = res.output || '';
      await loadContainers();
    } catch (err) {
      errMsg = err.message;
    } finally {
      busy = '';
    }
  }

  async function deleteStack(name) {
    if (!confirm(`Hapus permanen stack "${name}" beserta docker-compose.yml?`)) return;
    try {
      await apiFetch(`/docker/stacks/${encodeURIComponent(name)}/delete`, { method: 'POST' });
      toast = `Stack "${name}" dihapus.`;
      await loadStacks();
      await loadContainers();
    } catch (err) {
      errMsg = err.message;
    }
  }

  async function pruneDocker() {
    if (!confirm('Jalankan `docker system prune -f` untuk menghapus container berhenti & image tak terpakai?')) return;
    busy = 'prune';
    toast = '';
    errMsg = '';
    try {
      const res = await apiFetch('/docker/prune', { method: 'POST' });
      toast = 'Docker system prune selesai.';
      consoleOut = res.output || '';
      await loadImages();
      await loadContainers();
    } catch (err) {
      errMsg = err.message;
    } finally {
      busy = '';
    }
  }

  onMount(() => {
    loadContainers();
    loadStacks();
  });
</script>

<div class="stack">
  <div class="subtabs">
    <button class="btn btn-sm {subTab === 'containers' ? 'btn-primary' : ''}" onclick={() => { subTab = 'containers'; loadContainers(); }}>
      Containers & Stats ({data.containers?.length || 0})
    </button>
    <button class="btn btn-sm {subTab === 'catalog' ? 'btn-primary' : ''}" onclick={() => { subTab = 'catalog'; loadCatalog(); }}>
      App Catalog (1-Klik)
    </button>
    <button class="btn btn-sm {subTab === 'stacks' ? 'btn-primary' : ''}" onclick={() => { subTab = 'stacks'; loadStacks(); }}>
      Compose Stacks ({stacks.length})
    </button>
    <button class="btn btn-sm {subTab === 'images' ? 'btn-primary' : ''}" onclick={() => { subTab = 'images'; loadImages(); }}>
      Images & Prune
    </button>
  </div>

  {#if toast}<div class="alert-info">{toast}</div>{/if}
  {#if errMsg}<div class="alert-danger" style="white-space: pre-wrap;">{errMsg}</div>{/if}
  {#if consoleOut}
    <div class="card">
      <div class="row-between" style="margin-bottom: 8px;">
        <span class="mono muted" style="font-size: 12px;">Output Docker</span>
        <button class="btn btn-sm" onclick={() => (consoleOut = '')}>Tutup</button>
      </div>
      <pre class="log-box mono" style="max-height: 220px;">{consoleOut}</pre>
    </div>
  {/if}

  {#if subTab === 'containers'}
    <div class="card">
      <div class="row-between" style="margin-bottom: 14px;">
        <h2 class="section-title" style="margin: 0;">Docker Containers & Live Stats</h2>
        <button class="btn btn-sm" onclick={loadContainers}>Refresh</button>
      </div>

      {#if !data.supported}
        <div class="muted">{data.message || 'Docker tidak tersedia. Install Docker melalui tab App Store.'}</div>
      {:else if !data.containers.length}
        <div class="muted">Tidak ada container Docker ditemukan. Buat stack baru di sub-tab Compose Stacks.</div>
      {:else}
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Container</th>
                <th>Status & Stats</th>
                <th>Ports & Firewall Check</th>
                <th>Aksi</th>
              </tr>
            </thead>
            <tbody>
              {#each data.containers as c}
                <tr>
                  <td class="mono">
                    <div style="font-weight: 600;">{c.name}</div>
                    <div class="muted" style="font-size: 11px;">{c.image} · {c.id}</div>
                  </td>
                  <td>
                    <span class="badge {c.state === 'running' ? 'badge-ok' : 'badge-muted'}">{c.status}</span>
                    {#if c.cpu_perc || c.mem_usage}
                      <div class="mono muted" style="font-size: 11px; margin-top: 4px;">
                        CPU {c.cpu_perc || '-'} · RAM {c.mem_usage || '-'}
                      </div>
                    {/if}
                  </td>
                  <td class="mono" style="font-size: 12px;">
                    <div>{c.ports || '-'}</div>
                    {#if c.firewall_bypass_warning}
                      <span class="badge badge-danger" style="margin-top: 4px;">
                        ⚠ Expose 0.0.0.0 (Bypass UFW!)
                      </span>
                    {/if}
                  </td>
                  <td>
                    <div style="display: flex; gap: 6px; flex-wrap: wrap;">
                      <button class="btn btn-sm" onclick={() => viewLogs(c)}>Logs</button>
                      <button class="btn btn-sm" disabled={busy !== ''} onclick={() => action(c, 'restart')}>Restart</button>
                      {#if c.state === 'running'}
                        <button class="btn btn-sm btn-danger" disabled={busy !== ''} onclick={() => action(c, 'stop')}>Stop</button>
                      {:else}
                        <button class="btn btn-sm" disabled={busy !== ''} onclick={() => action(c, 'start')}>Start</button>
                      {/if}
                    </div>
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </div>
  {:else if subTab === 'catalog'}
    <div class="card">
      <div class="row-between" style="margin-bottom: 14px;">
        <div>
          <h2 class="section-title" style="margin: 0;">1-Click Docker App Catalog ({catalogApps.length})</h2>
          <div class="muted" style="font-size: 12px;">Semua template otomatis mengikat port ke <code class="mono">127.0.0.1</code> (aman, tidak bypass UFW)</div>
        </div>
        <button class="btn btn-sm" onclick={loadCatalog}>Refresh</button>
      </div>
      <div class="catalog-grid">
        {#each catalogApps as app}
          <div class="stack-item" style="display: flex; flex-direction: column;">
            <div class="row-between">
              <strong style="font-size: 14px;">{app.name}</strong>
              <span class="badge badge-muted">{app.category}</span>
            </div>
            <p class="muted" style="font-size: 12px; margin: 6px 0 10px; flex: 1;">{app.description}</p>
            <div class="row-between">
              <span class="mono muted" style="font-size: 11px;">{app.default_port}</span>
              <button class="btn btn-primary btn-sm" onclick={() => useCatalogApp(app)}>Deploy 1-Klik</button>
            </div>
          </div>
        {/each}
      </div>
    </div>
  {:else if subTab === 'stacks'}
    <div class="grid-2">
      <div class="card">
        <h2 class="section-title">Deploy Docker Compose Stack</h2>
        <div class="chips" style="margin-bottom: 10px;">
          {#each templates as t}
            <button type="button" class="chip" onclick={() => { stackName = t.name; stackYaml = t.yaml; }}>
              Template: {t.label}
            </button>
          {/each}
        </div>
        <form class="stack" onsubmit={(e) => deployStack(e, true)}>
          <label class="field">
            <span>Nama Stack</span>
            <input class="input mono" placeholder="redis-local" bind:value={stackName} required />
          </label>
          <div class="field">
            <span>docker-compose.yml (CodeMirror 6 YAML)</span>
            <div style="height: 260px; border: 1px solid var(--border); border-radius: 8px; overflow: hidden;">
              <CodeEditor
                value={stackYaml}
                filename="docker-compose.yml"
                onchange={(v) => { stackYaml = v; }}
                onsave={() => deployStack(null, false)}
              />
            </div>
          </div>
          <div style="display: flex; gap: 8px;">
            <button class="btn btn-primary" type="submit" disabled={busy !== ''}>
              {busy === 'stack-deploy' ? 'Deploying...' : 'Save & Deploy (up -d)'}
            </button>
            <button class="btn" type="button" disabled={busy !== '' || !stackName} onclick={() => deployStack(null, false)}>
              Simpan Saja
            </button>
          </div>
        </form>
      </div>

      <div class="card">
        <div class="row-between" style="margin-bottom: 12px;">
          <h2 class="section-title" style="margin: 0;">Stack Tersimpan ({stacks.length})</h2>
          <button class="btn btn-sm" onclick={loadStacks}>Refresh</button>
        </div>
        {#if !stacks.length}
          <div class="muted">Belum ada stack compose tersimpan.</div>
        {:else}
          <div class="stack">
            {#each stacks as s}
              <div class="stack-item">
                <div class="row-between">
                  <div class="mono" style="font-weight: 600;">{s.name}</div>
                  <span class="mono muted" style="font-size: 11px;">{s.modified}</span>
                </div>
                <div style="display: flex; gap: 6px; margin-top: 10px; flex-wrap: wrap;">
                  <button class="btn btn-sm" onclick={() => { stackName = s.name; stackYaml = s.yaml; }}>Edit YAML</button>
                  <button class="btn btn-sm" disabled={busy !== ''} onclick={() => downStack(s.name)}>Down</button>
                  <button class="btn btn-sm btn-danger" onclick={() => deleteStack(s.name)}>Hapus</button>
                </div>
              </div>
            {/each}
          </div>
        {/if}
      </div>
    </div>
  {:else if subTab === 'images'}
    <div class="card">
      <div class="row-between" style="margin-bottom: 14px;">
        <h2 class="section-title" style="margin: 0;">Docker Images ({images.length})</h2>
        <div style="display: flex; gap: 8px;">
          <button class="btn btn-danger btn-sm" disabled={busy !== ''} onclick={pruneDocker}>
            {busy === 'prune' ? 'Pruning...' : 'Prune Unused'}
          </button>
          <button class="btn btn-sm" onclick={loadImages}>Refresh</button>
        </div>
      </div>
      {#if !images.length}
        <div class="muted">Tidak ada image Docker (atau Docker belum terpasang).</div>
      {:else}
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Repository</th>
                <th>Tag</th>
                <th>ID</th>
                <th>Ukuran</th>
                <th>Umur</th>
              </tr>
            </thead>
            <tbody>
              {#each images as img}
                <tr>
                  <td class="mono">{img.repository}</td>
                  <td><span class="badge badge-muted mono">{img.tag}</span></td>
                  <td class="mono muted">{img.id}</td>
                  <td class="mono">{img.size}</td>
                  <td class="muted">{img.created}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </div>
  {/if}
</div>

{#if logModal.open}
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
        <h3 class="mono">Docker Logs: {logModal.name}</h3>
        <button class="btn btn-sm" onclick={() => (logModal.open = false)}>Tutup</button>
      </div>
      <pre class="log-box mono">{logModal.loading ? 'Mengambil docker logs...' : logModal.logs}</pre>
    </div>
  </div>
{/if}

<style>
  .stack { display: flex; flex-direction: column; gap: 14px; }
  .subtabs { display: flex; gap: 8px; flex-wrap: wrap; }
  .grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 14px; }
  .catalog-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 12px; }
  .row-between { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .section-title { font-size: 15px; font-weight: 600; margin-bottom: 12px; }
  .field { display: flex; flex-direction: column; gap: 6px; font-size: 13px; color: var(--muted); }
  .muted { color: var(--muted); }
  .chips { display: flex; flex-wrap: wrap; gap: 6px; }
  .chip {
    background: var(--surface-2); border: 1px solid var(--border); color: var(--accent);
    padding: 4px 9px; border-radius: 999px; font-size: 12px; cursor: pointer;
  }
  .chip:hover { border-color: var(--accent); }
  .stack-item {
    background: var(--surface-2); border: 1px solid var(--border); border-radius: 8px; padding: 12px;
  }
  .alert-danger {
    padding: 10px 12px; border-radius: 8px; font-size: 13px;
    background: rgba(248, 113, 113, 0.12); border: 1px solid rgba(248, 113, 113, 0.35); color: var(--danger);
  }
  .alert-info {
    padding: 10px 12px; border-radius: 8px; font-size: 13px;
    background: rgba(56, 189, 248, 0.12); border: 1px solid rgba(56, 189, 248, 0.35); color: var(--accent);
  }
  .modal-backdrop {
    position: fixed; inset: 0; background: rgba(0, 0, 0, 0.72);
    display: flex; align-items: center; justify-content: center; padding: 20px; z-index: 50;
  }
  .modal { width: 100%; max-width: 860px; max-height: 82vh; display: flex; flex-direction: column; }
  .log-box {
    background: var(--code-bg); border: 1px solid var(--border); border-radius: 8px;
    padding: 12px; font-size: 12px; overflow: auto; max-height: 62vh; white-space: pre-wrap; color: var(--code-text);
  }
</style>

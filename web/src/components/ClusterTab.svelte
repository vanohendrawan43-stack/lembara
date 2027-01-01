<script>
  import { onMount } from 'svelte';
  import { apiFetch, formatBytes, formatUptime } from '../lib/api.js';

  let { ownNodeToken = '' } = $props();

  let nodes = $state([]);
  let loading = $state(false);
  let toast = $state('');
  let errMsg = $state('');

  let name = $state('');
  let endpoint = $state('');
  let nodeToken = $state('');
  let tlsFingerprint = $state('');
  let busy = $state(false);

  // Remote Control Modal state
  let remoteNode = $state(null);
  let remoteTab = $state('services'); // services | containers
  let remoteServices = $state([]);
  let remoteContainers = $state([]);
  let remoteLoading = $state(false);
  let remoteMsg = $state('');
  let remoteErr = $state('');
  let remoteBusy = $state('');

  export async function load() {
    loading = true;
    try {
      const res = await apiFetch('/cluster/nodes');
      nodes = res.nodes || [];
    } catch (e) {
      errMsg = e.message;
    } finally {
      loading = false;
    }
  }

  async function addNode(e) {
    e.preventDefault();
    toast = '';
    errMsg = '';
    busy = true;
    try {
      await apiFetch('/cluster/nodes', {
        method: 'POST',
        body: JSON.stringify({
          name,
          endpoint,
          node_token: nodeToken,
          tls_fingerprint: tlsFingerprint.trim(),
        }),
      });
      toast = `Node "${name}" berhasil ditambahkan ke cluster.`;
      name = '';
      endpoint = '';
      nodeToken = '';
      tlsFingerprint = '';
      await load();
    } catch (err) {
      errMsg = err.message;
    } finally {
      busy = false;
    }
  }

  async function delNode(n) {
    if (!confirm(`Hapus node "${n.name}" dari cluster?`)) return;
    try {
      await apiFetch(`/cluster/nodes/${n.id}/delete`, { method: 'POST' });
      toast = `Node "${n.name}" dihapus.`;
      await load();
    } catch (err) {
      errMsg = err.message;
    }
  }

  async function openRemote(n) {
    remoteNode = n;
    remoteTab = 'services';
    remoteMsg = '';
    remoteErr = '';
    await loadRemoteData();
  }

  async function loadRemoteData() {
    if (!remoteNode) return;
    remoteLoading = true;
    remoteErr = '';
    try {
      if (remoteTab === 'services') {
        const res = await apiFetch(`/cluster/nodes/${remoteNode.id}/services`);
        remoteServices = (res.services || []).slice(0, 80);
      } else {
        const res = await apiFetch(`/cluster/nodes/${remoteNode.id}/containers`);
        remoteContainers = res.containers || [];
      }
    } catch (e) {
      remoteErr = e.message;
    } finally {
      remoteLoading = false;
    }
  }

  async function remoteServiceAct(unit, act) {
    if (!remoteNode) return;
    remoteBusy = `svc:${unit}:${act}`;
    remoteMsg = '';
    remoteErr = '';
    try {
      const res = await apiFetch(
        `/cluster/nodes/${remoteNode.id}/services/${encodeURIComponent(unit)}/${act}`,
        { method: 'POST' }
      );
      remoteMsg = res.message || `${unit} di-${act}.`;
      await loadRemoteData();
    } catch (e) {
      remoteErr = e.message;
    } finally {
      remoteBusy = '';
    }
  }

  async function remoteContainerAct(cid, act) {
    if (!remoteNode) return;
    remoteBusy = `ct:${cid}:${act}`;
    remoteMsg = '';
    remoteErr = '';
    try {
      const res = await apiFetch(
        `/cluster/nodes/${remoteNode.id}/containers/${encodeURIComponent(cid)}/${act}`,
        { method: 'POST' }
      );
      remoteMsg = res.message || `Container ${cid} di-${act}.`;
      await loadRemoteData();
    } catch (e) {
      remoteErr = e.message;
    } finally {
      remoteBusy = '';
    }
  }

  onMount(() => { load(); });
</script>

<div class="stack">
  {#if toast}<div class="alert-info">{toast}</div>{/if}
  {#if errMsg}<div class="alert-danger">{errMsg}</div>{/if}

  <div class="grid-2">
    <div class="card">
      <h2 class="section-title">Tambah Remote VPS Node</h2>
      <form class="stack" onsubmit={addNode}>
        <label class="field">
          <span>Nama Node</span>
          <input class="input" placeholder="vps-singapore-02" bind:value={name} required />
        </label>
        <label class="field">
          <span>Endpoint LEMBARA Remote (termasuk entrance path)</span>
          <input class="input mono" placeholder="https://10.201.0.2:8443/lmb-xxxxxxxx" bind:value={endpoint} required />
        </label>
        <label class="field">
          <span>Node Token Remote</span>
          <input class="input mono" type="password" bind:value={nodeToken} required />
        </label>
        <label class="field">
          <span>TLS SHA-256 Fingerprint (opsional, untuk TLS Pinning)</span>
          <input class="input mono" placeholder="64 hex chars (boleh dipisahkan ':')" bind:value={tlsFingerprint} />
        </label>
        <button class="btn btn-primary" type="submit" disabled={busy}>
          {busy ? 'Menambahkan...' : '+ Hubungkan Node'}
        </button>
      </form>
    </div>

    <div class="card">
      <h2 class="section-title">Identitas Node Server Ini</h2>
      <p class="muted" style="font-size: 13px; margin-bottom: 12px;">
        Gunakan token di bawah ini jika ingin memantau &amp; mengontrol server ini dari instance LEMBARA Master lain (tanpa install agent tambahan).
      </p>
      <div class="token-box mono">{ownNodeToken || '(tidak tersedia)'}</div>
      <button
        class="btn btn-sm"
        style="margin-top: 10px;"
        onclick={() => { navigator.clipboard?.writeText(ownNodeToken); toast = 'Node token disalin.'; }}
      >
        Salin Node Token
      </button>
    </div>
  </div>

  <div class="card">
    <div class="row-between" style="margin-bottom: 14px;">
      <h2 class="section-title" style="margin: 0;">Multi-VPS Cluster ({nodes.length})</h2>
      <button class="btn btn-sm" onclick={load} disabled={loading}>
        {loading ? 'Memeriksa...' : 'Refresh Semua Node'}
      </button>
    </div>

    {#if !nodes.length}
      <div class="muted">Belum ada remote VPS node terdaftar.</div>
    {:else}
      <div class="cluster-grid">
        {#each nodes as n}
          <div class="node-card">
            <div class="row-between">
              <div style="font-weight: 700;">{n.name}</div>
              <div style="display: flex; gap: 5px; flex-wrap: wrap;">
                <span class="badge {n.tls_verified ? 'badge-ok' : 'badge-warn'}">
                  {n.tls_verified ? 'TLS Pinned' : 'Self-Signed'}
                </span>
                <span class="badge {n.online ? 'badge-ok' : 'badge-danger'}">
                  {n.online ? `ONLINE (${n.latency_ms}ms)` : 'OFFLINE'}
                </span>
              </div>
            </div>
            <div class="mono muted" style="font-size: 11px; margin: 4px 0 10px; word-break: break-all;">
              {n.endpoint}
            </div>
            {#if n.online && n.telemetry}
              <div class="node-stats mono">
                <div>Host: {n.telemetry.hostname}</div>
                <div>CPU: {n.telemetry.cpu_usage_percent.toFixed(1)}% ({n.telemetry.cpu_cores}c)</div>
                <div>RAM: {formatBytes(n.telemetry.mem_used_bytes)} / {formatBytes(n.telemetry.mem_total_bytes)}</div>
                <div>Disk max: {n.telemetry.max_disk_percent.toFixed(1)}%</div>
                <div>Load 1m: {n.telemetry.load_1m.toFixed(2)}</div>
                <div>Up: {formatUptime(n.telemetry.uptime_secs)}</div>
              </div>
            {:else}
              <div style="font-size: 12px; color: var(--danger);">{n.error || 'Tidak dapat dijangkau'}</div>
            {/if}
            <div style="margin-top: 12px; display: flex; gap: 6px; flex-wrap: wrap;">
              {#if n.online}
                <button class="btn btn-sm btn-primary" onclick={() => openRemote(n)}>Kelola Remote</button>
              {/if}
              <button class="btn btn-sm btn-danger" onclick={() => delNode(n)}>Hapus</button>
            </div>
          </div>
        {/each}
      </div>
    {/if}
  </div>
</div>

<!-- REMOTE CONTROL MODAL -->
{#if remoteNode}
  <div
    class="modal-backdrop"
    role="presentation"
    onclick={() => { remoteNode = null; }}
    onkeydown={(e) => { if (e.key === 'Escape') remoteNode = null; }}
  >
    <div
      class="card remote-modal"
      role="dialog"
      aria-modal="true"
      tabindex="-1"
      onclick={(e) => e.stopPropagation()}
      onkeydown={(e) => e.stopPropagation()}
    >
      <div class="row-between" style="margin-bottom: 12px; flex-wrap: wrap;">
        <div>
          <h3 style="margin: 0; font-size: 15px;">Remote Control: <span class="mono">{remoteNode.name}</span></h3>
          <div class="mono muted" style="font-size: 11px;">{remoteNode.endpoint}</div>
        </div>
        <div style="display: flex; gap: 6px;">
          <button class="btn btn-sm" onclick={loadRemoteData} disabled={remoteLoading}>
            {remoteLoading ? '...' : 'Refresh'}
          </button>
          <button class="btn btn-sm" onclick={() => { remoteNode = null; }}>Tutup</button>
        </div>
      </div>

      <div style="display: flex; gap: 6px; margin-bottom: 12px;">
        <button
          class={['btn btn-sm', remoteTab === 'services' && 'btn-primary']}
          onclick={() => { remoteTab = 'services'; loadRemoteData(); }}
        >
          Systemd Services
        </button>
        <button
          class={['btn btn-sm', remoteTab === 'containers' && 'btn-primary']}
          onclick={() => { remoteTab = 'containers'; loadRemoteData(); }}
        >
          Docker Containers
        </button>
      </div>

      {#if remoteMsg}<div class="alert-info" style="margin-bottom: 10px;">{remoteMsg}</div>{/if}
      {#if remoteErr}<div class="alert-danger" style="margin-bottom: 10px;">{remoteErr}</div>{/if}

      <div style="overflow: auto; max-height: 60vh;">
        {#if remoteLoading}
          <div class="muted">Mengambil status dari node remote...</div>
        {:else if remoteTab === 'services'}
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Unit</th>
                  <th>Status</th>
                  <th>Aksi</th>
                </tr>
              </thead>
              <tbody>
                {#each remoteServices as s}
                  <tr>
                    <td class="mono" style="font-size: 12px;">{s.unit}</td>
                    <td>
                      <span class="badge {s.active === 'active' ? 'badge-ok' : 'badge-muted'}">{s.active}</span>
                    </td>
                    <td>
                      <div style="display: flex; gap: 5px;">
                        <button class="btn btn-sm" disabled={remoteBusy !== ''} onclick={() => remoteServiceAct(s.unit, 'start')}>Start</button>
                        <button class="btn btn-sm" disabled={remoteBusy !== ''} onclick={() => remoteServiceAct(s.unit, 'restart')}>Restart</button>
                        <button class="btn btn-sm btn-danger" disabled={remoteBusy !== ''} onclick={() => remoteServiceAct(s.unit, 'stop')}>Stop</button>
                      </div>
                    </td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {:else}
          {#if !remoteContainers.length}
            <div class="muted">Tidak ada container Docker di node ini.</div>
          {:else}
            <div class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Container</th>
                    <th>Status</th>
                    <th>Aksi</th>
                  </tr>
                </thead>
                <tbody>
                  {#each remoteContainers as c}
                    <tr>
                      <td class="mono" style="font-size: 12px;">{c.name} <span class="muted">({c.image})</span></td>
                      <td>
                        <span class="badge {c.state === 'running' ? 'badge-ok' : 'badge-muted'}">{c.status}</span>
                      </td>
                      <td>
                        <div style="display: flex; gap: 5px;">
                          <button class="btn btn-sm" disabled={remoteBusy !== ''} onclick={() => remoteContainerAct(c.id, 'start')}>Start</button>
                          <button class="btn btn-sm" disabled={remoteBusy !== ''} onclick={() => remoteContainerAct(c.id, 'restart')}>Restart</button>
                          <button class="btn btn-sm btn-danger" disabled={remoteBusy !== ''} onclick={() => remoteContainerAct(c.id, 'stop')}>Stop</button>
                        </div>
                      </td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            </div>
          {/if}
        {/if}
      </div>
    </div>
  </div>
{/if}

<style>
  .stack { display: flex; flex-direction: column; gap: 14px; }
  .grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 14px; }
  .cluster-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 12px; }
  .row-between { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .section-title { font-size: 15px; font-weight: 600; margin-bottom: 12px; }
  .field { display: flex; flex-direction: column; gap: 6px; font-size: 13px; color: var(--muted); }
  .muted { color: var(--muted); }
  .token-box {
    background: var(--code-bg); border: 1px solid var(--border); border-radius: 8px;
    padding: 10px 12px; font-size: 12px; word-break: break-all; color: var(--accent);
  }
  .node-card {
    background: var(--surface-2); border: 1px solid var(--border); border-radius: 10px; padding: 14px;
  }
  .node-stats { display: grid; grid-template-columns: 1fr 1fr; gap: 6px; font-size: 12px; }
  .modal-backdrop {
    position: fixed; inset: 0; background: rgba(0, 0, 0, 0.7); z-index: 65;
    display: flex; align-items: center; justify-content: center; padding: 16px;
  }
  .remote-modal { width: min(820px, 96vw); max-height: 86vh; display: flex; flex-direction: column; }
  .alert-danger {
    padding: 10px 12px; border-radius: 8px; font-size: 13px;
    background: rgba(248, 113, 113, 0.12); border: 1px solid rgba(248, 113, 113, 0.35); color: var(--danger);
  }
  .alert-info {
    padding: 10px 12px; border-radius: 8px; font-size: 13px;
    background: rgba(56, 189, 248, 0.12); border: 1px solid rgba(56, 189, 248, 0.35); color: var(--accent);
  }
</style>

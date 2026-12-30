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
  let busy = $state(false);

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
        body: JSON.stringify({ name, endpoint, node_token: nodeToken }),
      });
      toast = `Node "${name}" berhasil ditambahkan ke cluster.`;
      name = '';
      endpoint = '';
      nodeToken = '';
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
        <button class="btn btn-primary" type="submit" disabled={busy}>
          {busy ? 'Menambahkan...' : '+ Hubungkan Node'}
        </button>
      </form>
    </div>

    <div class="card">
      <h2 class="section-title">Identitas Node Server Ini</h2>
      <p class="muted" style="font-size: 13px; margin-bottom: 12px;">
        Gunakan token di bawah ini jika ingin memantau server ini dari instance LEMBARA Master lain (tanpa perlu install agent tambahan).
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
              <span class="badge {n.online ? 'badge-ok' : 'badge-danger'}">
                {n.online ? `ONLINE (${n.latency_ms}ms)` : 'OFFLINE'}
              </span>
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
            <div style="margin-top: 12px;">
              <button class="btn btn-sm btn-danger" onclick={() => delNode(n)}>Hapus</button>
            </div>
          </div>
        {/each}
      </div>
    {/if}
  </div>
</div>

<style>
  .stack { display: flex; flex-direction: column; gap: 14px; }
  .grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 14px; }
  .cluster-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 12px; }
  .row-between { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .section-title { font-size: 15px; font-weight: 600; margin-bottom: 12px; }
  .field { display: flex; flex-direction: column; gap: 6px; font-size: 13px; color: var(--muted); }
  .muted { color: var(--muted); }
  .token-box {
    background: #070a10; border: 1px solid var(--border); border-radius: 8px;
    padding: 10px 12px; font-size: 12px; word-break: break-all; color: var(--accent);
  }
  .node-card {
    background: var(--surface-2); border: 1px solid var(--border); border-radius: 10px; padding: 14px;
  }
  .node-stats { display: grid; grid-template-columns: 1fr 1fr; gap: 6px; font-size: 12px; }
  .alert-danger {
    padding: 10px 12px; border-radius: 8px; font-size: 13px;
    background: rgba(248, 113, 113, 0.12); border: 1px solid rgba(248, 113, 113, 0.35); color: var(--danger);
  }
  .alert-info {
    padding: 10px 12px; border-radius: 8px; font-size: 13px;
    background: rgba(56, 189, 248, 0.12); border: 1px solid rgba(56, 189, 248, 0.35); color: var(--accent);
  }
</style>

<script>
  import { onMount } from 'svelte';
  import { apiFetch } from '../lib/api.js';

  let data = $state({ supported: true, active: false, rules: [], message: null });
  let toast = $state('');
  let errMsg = $state('');
  let busy = $state(false);

  let action = $state('allow');
  let port = $state('8443/tcp');
  let fromIp = $state('');
  let comment = $state('');

  export async function load() {
    try {
      data = await apiFetch('/firewall/overview');
    } catch (e) {
      errMsg = e.message;
    }
  }

  async function addRule(e) {
    e.preventDefault();
    toast = '';
    errMsg = '';
    busy = true;
    try {
      const res = await apiFetch('/firewall/rules', {
        method: 'POST',
        body: JSON.stringify({
          action,
          port,
          from_ip: fromIp.trim() || null,
          comment: comment.trim() || null,
        }),
      });
      toast = res.message || 'Rule firewall ditambahkan.';
      comment = '';
      await load();
    } catch (err) {
      errMsg = err.message;
    } finally {
      busy = false;
    }
  }

  async function delRule(num) {
    if (!confirm(`Hapus rule UFW #${num}?`)) return;
    toast = '';
    errMsg = '';
    try {
      const res = await apiFetch(`/firewall/rules/${num}/delete`, { method: 'POST' });
      toast = res.message || `Rule #${num} dihapus.`;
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
      <div class="row-between" style="margin-bottom: 12px;">
        <div style="display: flex; align-items: center; gap: 10px;">
          <h2 class="section-title" style="margin: 0;">UFW Firewall Rules</h2>
          {#if data.supported}
            <span class="badge {data.active ? 'badge-ok' : 'badge-danger'}">
              {data.active ? 'Active' : 'Inactive'}
            </span>
          {/if}
        </div>
        <button class="btn btn-sm" onclick={load}>Refresh</button>
      </div>

      {#if !data.supported}
        <div class="muted">{data.message}</div>
      {:else if !data.rules.length}
        <div class="muted">Belum ada rule UFW.</div>
      {:else}
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>#</th>
                <th>Rule</th>
                <th>Action</th>
                <th>Aksi</th>
              </tr>
            </thead>
            <tbody>
              {#each data.rules as r}
                <tr>
                  <td class="mono muted">{r.number}</td>
                  <td class="mono" style="font-size: 12px;">{r.raw}</td>
                  <td>
                    <span class="badge {r.action === 'ALLOW' ? 'badge-ok' : r.action === 'LIMIT' ? 'badge-warn' : 'badge-danger'}">
                      {r.action}
                    </span>
                  </td>
                  <td>
                    <button class="btn btn-sm btn-danger" onclick={() => delRule(r.number)}>Hapus</button>
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </div>

    <div class="card">
      <h2 class="section-title">Tambah Rule UFW</h2>
      <form class="stack" onsubmit={addRule}>
        <label class="field">
          <span>Action</span>
          <select class="input" bind:value={action}>
            <option value="allow">ALLOW</option>
            <option value="deny">DENY</option>
            <option value="reject">REJECT</option>
            <option value="limit">LIMIT (anti brute-force)</option>
          </select>
        </label>
        <label class="field">
          <span>Port / Proto (mis. 8443/tcp, 51820/udp)</span>
          <input class="input mono" bind:value={port} required />
        </label>
        <label class="field">
          <span>Dari IP / CIDR (opsional, kosong = Anywhere)</span>
          <input class="input mono" placeholder="10.201.0.0/24" bind:value={fromIp} />
        </label>
        <label class="field">
          <span>Komentar (opsional)</span>
          <input class="input" placeholder="LEMBARA Panel" bind:value={comment} />
        </label>
        <button class="btn btn-primary" type="submit" disabled={busy}>
          {busy ? 'Menerapkan...' : 'Tambah Rule'}
        </button>
      </form>
    </div>
  </div>
</div>

<style>
  .stack { display: flex; flex-direction: column; gap: 14px; }
  .grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 14px; }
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
</style>

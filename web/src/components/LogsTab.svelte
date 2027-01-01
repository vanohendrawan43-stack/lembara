<script>
  import { onMount } from 'svelte';
  import { apiFetch } from '../lib/api.js';

  let source = $state('lembara');
  let lines = $state(150);
  let filter = $state('');
  let loading = $state(false);
  let content = $state('');
  let lineCount = $state(0);
  let errMsg = $state('');

  const sources = [
    { id: 'lembara', label: 'LEMBARA Service' },
    { id: 'auth', label: 'SSH / Auth Log' },
    { id: 'journal_err', label: 'System Errors (journalctl -p err)' },
    { id: 'journal_warn', label: 'System Warnings' },
    { id: 'nginx_error', label: 'Nginx Error Log' },
    { id: 'nginx_access', label: 'Nginx Access Log' },
    { id: 'syslog', label: 'Syslog' },
    { id: 'kernel', label: 'Kernel / dmesg' },
  ];

  export async function load() {
    loading = true;
    errMsg = '';
    try {
      const q = new URLSearchParams({
        source,
        lines: String(lines),
        filter: filter.trim(),
      });
      const res = await apiFetch(`/logs/system?${q.toString()}`);
      content = res.content || '(log kosong)';
      lineCount = res.lines || 0;
    } catch (e) {
      errMsg = e.message;
      content = '';
    } finally {
      loading = false;
    }
  }

  onMount(() => { load(); });
</script>

<div class="card">
  <div class="toolbar">
    <select class="input" style="max-width: 240px;" bind:value={source} onchange={load}>
      {#each sources as s}
        <option value={s.id}>{s.label}</option>
      {/each}
    </select>
    <input
      class="input"
      style="flex: 1; min-width: 180px;"
      placeholder="Filter kata kunci (mis. Failed password, error, 502)..."
      bind:value={filter}
      onkeydown={(e) => e.key === 'Enter' && load()}
    />
    <select class="input mono" style="max-width: 110px;" bind:value={lines} onchange={load}>
      <option value={80}>80 baris</option>
      <option value={150}>150 baris</option>
      <option value={300}>300 baris</option>
      <option value={500}>500 baris</option>
    </select>
    <button class="btn btn-primary btn-sm" onclick={load} disabled={loading}>
      {loading ? 'Memuat...' : 'Refresh'}
    </button>
  </div>

  {#if errMsg}<div class="alert-danger">{errMsg}</div>{/if}

  <div class="muted mono" style="font-size: 11.5px; margin-bottom: 8px;">
    Menampilkan {lineCount} baris dari sumber: {source}
  </div>
  <pre class="log-box mono">{loading ? 'Membaca log server...' : content}</pre>
</div>

<style>
  .toolbar { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 12px; }
  .muted { color: var(--muted); }
  .log-box {
    background: var(--code-bg); border: 1px solid var(--border); border-radius: 8px;
    padding: 12px; font-size: 12px; line-height: 1.5; height: 64vh; min-height: 360px;
    overflow: auto; white-space: pre-wrap; color: var(--code-text);
  }
  .alert-danger {
    padding: 9px 12px; border-radius: 7px; font-size: 12.5px; margin-bottom: 10px;
    background: rgba(239, 68, 68, 0.1); border: 1px solid rgba(239, 68, 68, 0.3); color: #f87171;
  }
</style>

<script>
  import { apiFetch } from '../lib/api.js';

  let { open = false, onclose = () => {}, oncountchange = () => {} } = $props();

  let tasks = $state([]);
  let runningCount = $state(0);
  let loading = $state(false);
  let errMsg = $state('');
  let expandedId = $state('');

  async function loadTasks(silent = false) {
    if (!silent) loading = true;
    errMsg = '';
    try {
      const res = await apiFetch('/tasks');
      tasks = res.tasks || [];
      runningCount = res.running_count || 0;
      oncountchange(runningCount);
    } catch (e) {
      if (!silent) errMsg = e.message;
    } finally {
      if (!silent) loading = false;
    }
  }

  async function clearFinished() {
    errMsg = '';
    try {
      await apiFetch('/tasks/clear', { method: 'POST' });
      await loadTasks(false);
    } catch (e) {
      errMsg = e.message;
    }
  }

  $effect(() => {
    if (open) {
      loadTasks(false);
    }
  });

  $effect(() => {
    if (!open && runningCount === 0) return;
    const ms = open ? 2500 : 5000;
    const id = setInterval(() => {
      loadTasks(true);
    }, ms);
    return () => clearInterval(id);
  });

  function statusBadge(status) {
    if (status === 'ok') return 'badge-ok';
    if (status === 'failed') return 'badge-danger';
    return 'badge-warn';
  }

  function statusLabel(status) {
    if (status === 'ok') return 'Selesai';
    if (status === 'failed') return 'Gagal';
    return 'Berjalan';
  }

  function fmtTime(iso) {
    if (!iso) return '-';
    return iso.replace('T', ' ').slice(0, 19) + ' UTC';
  }
</script>

{#if open}
  <div
    class="drawer-backdrop"
    role="button"
    tabindex="0"
    aria-label="Tutup Task Queue"
    onclick={onclose}
    onkeydown={(e) => { if (e.key === 'Escape') onclose(); }}
  ></div>
  <aside class="task-drawer">
    <div class="drawer-head">
      <div>
        <div class="drawer-title">Global Task Queue</div>
        <div class="muted" style="font-size: 11.5px;">
          {runningCount > 0 ? `${runningCount} tugas sedang berjalan` : `${tasks.length} riwayat tugas terakhir`}
        </div>
      </div>
      <div style="display: flex; gap: 6px;">
        <button class="btn btn-sm" onclick={() => loadTasks(false)} disabled={loading}>
          {loading ? '...' : 'Refresh'}
        </button>
        <button class="btn btn-sm" onclick={clearFinished}>Bersihkan</button>
        <button class="btn btn-sm" onclick={onclose}>✕</button>
      </div>
    </div>

    {#if errMsg}
      <div class="alert-danger" style="margin: 10px 14px 0;">{errMsg}</div>
    {/if}

    <div class="drawer-body">
      {#if !tasks.length}
        <div class="muted" style="text-align: center; padding: 36px 12px; font-size: 12.5px;">
          Belum ada background task tercatat.
        </div>
      {:else}
        {#each tasks as t (t.id)}
          <div class="task-card">
            <div class="task-top">
              <div style="min-width: 0;">
                <div class="task-title">{t.title}</div>
                <div class="mono muted" style="font-size: 11px;">
                  {t.kind} · oleh {t.started_by} · {fmtTime(t.started_at)}
                </div>
              </div>
              <span class={['badge', statusBadge(t.status)]}>{statusLabel(t.status)}</span>
            </div>

            {#if t.status === 'running'}
              <div class="bar-bg" style="margin-top: 8px;">
                <div class="bar-fill" style="width: {Math.max(8, t.progress)}%"></div>
              </div>
            {/if}

            <div class="task-actions">
              <span class="mono muted" style="font-size: 11px;">
                {t.finished_at ? `Selesai: ${fmtTime(t.finished_at)}` : `Progress: ${t.progress}%`}
              </span>
              {#if t.output}
                <button
                  class="btn btn-sm"
                  onclick={() => { expandedId = expandedId === t.id ? '' : t.id; }}
                >
                  {expandedId === t.id ? 'Tutup Log' : 'Lihat Log'}
                </button>
              {/if}
            </div>

            {#if expandedId === t.id && t.output}
              <pre class="task-log mono">{t.output}</pre>
            {/if}
          </div>
        {/each}
      {/if}
    </div>
  </aside>
{/if}

<style>
  .drawer-backdrop {
    position: fixed;
    inset: 0;
    background: rgba(0, 0, 0, 0.52);
    z-index: 60;
  }
  .task-drawer {
    position: fixed;
    top: 0;
    right: 0;
    bottom: 0;
    width: min(440px, 96vw);
    background: var(--bg-elev, #111114);
    border-left: 1px solid var(--border);
    z-index: 61;
    display: flex;
    flex-direction: column;
    box-shadow: -8px 0 32px rgba(0, 0, 0, 0.45);
  }
  .drawer-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 14px 16px;
    border-bottom: 1px solid var(--border);
  }
  .drawer-title {
    font-size: 14.5px;
    font-weight: 600;
  }
  .drawer-body {
    flex: 1;
    overflow-y: auto;
    padding: 12px 14px;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  .task-card {
    background: var(--bg-card, #18181b);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 10px 12px;
  }
  .task-top {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 8px;
  }
  .task-title {
    font-size: 13px;
    font-weight: 600;
    word-break: break-word;
  }
  .task-actions {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-top: 8px;
  }
  .task-log {
    margin: 8px 0 0;
    padding: 8px 10px;
    background: var(--code-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    font-size: 11px;
    max-height: 200px;
    overflow: auto;
    white-space: pre-wrap;
    word-break: break-word;
    color: var(--code-text);
  }
</style>

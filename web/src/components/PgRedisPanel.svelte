<script>
  import { untrack } from 'svelte';
  import { apiFetch, formatBytes } from '../lib/api.js';
  import CodeEditor from './CodeEditor.svelte';

  let { mode = 'pg' } = $props(); // 'pg' | 'redis'

  let toast = $state('');
  let errMsg = $state('');
  let busy = $state('');

  // --- PostgreSQL ---
  let pg = $state({ supported: true, version: null, databases: [], roles: [], backups: [], message: null });
  let pgName = $state('');
  let pgOwner = $state('');
  let pgPass = $state('');
  let pgQueryDb = $state('postgres');
  let pgSql = $state('SELECT datname, pg_size_pretty(pg_database_size(datname)) AS size FROM pg_database WHERE datistemplate = false;');
  let pgResult = $state(null);

  // --- Redis Explorer ---
  let redisPort = $state(6379);
  let redisPass = $state('');
  let redisDb = $state(0);
  let redisPattern = $state('*');
  let redisOv = $state(null);
  let redisKeys = $state([]);
  let selectedKey = $state(null);

  async function loadPg() {
    errMsg = '';
    try {
      pg = await apiFetch('/databases/pg/overview');
      if (pg.databases?.length && pgQueryDb === 'postgres') {
        pgQueryDb = pg.databases[0].name;
      }
    } catch (e) {
      errMsg = e.message;
    }
  }

  async function createPgDb(e) {
    e.preventDefault();
    toast = '';
    errMsg = '';
    busy = 'pg-create';
    try {
      const res = await apiFetch('/databases/pg/create', {
        method: 'POST',
        body: JSON.stringify({ name: pgName.trim(), owner: pgOwner.trim(), password: pgPass }),
      });
      toast = res.message || 'Database PostgreSQL dibuat.';
      pgName = '';
      pgOwner = '';
      pgPass = '';
      await loadPg();
    } catch (err) {
      errMsg = err.message;
    } finally {
      busy = '';
    }
  }

  async function dropPgDb(name) {
    if (!confirm(`Hapus database PostgreSQL "${name}" secara permanen?`)) return;
    toast = '';
    errMsg = '';
    busy = `pg-drop:${name}`;
    try {
      const res = await apiFetch(`/databases/pg/${encodeURIComponent(name)}/drop`, { method: 'POST' });
      toast = res.message;
      await loadPg();
    } catch (err) {
      errMsg = err.message;
    } finally {
      busy = '';
    }
  }

  async function backupPgDb(name) {
    toast = '';
    errMsg = '';
    busy = `pg-bk:${name}`;
    try {
      const res = await apiFetch(`/databases/pg/${encodeURIComponent(name)}/backup`, { method: 'POST' });
      toast = `Backup PostgreSQL berhasil: ${res.backup?.name}`;
      await loadPg();
    } catch (err) {
      errMsg = err.message;
    } finally {
      busy = '';
    }
  }

  async function runPgQuery() {
    toast = '';
    errMsg = '';
    busy = 'pg-query';
    try {
      pgResult = await apiFetch('/databases/pg/query', {
        method: 'POST',
        body: JSON.stringify({ database: pgQueryDb, sql: pgSql }),
      });
    } catch (err) {
      errMsg = err.message;
    } finally {
      busy = '';
    }
  }

  function redisQueryParams(extra = {}) {
    const p = new URLSearchParams();
    p.set('port', String(Number(redisPort) || 6379));
    for (const [k, v] of Object.entries(extra)) p.set(k, String(v));
    return p.toString();
  }

  function redisFetchOpts() {
    const headers = {};
    if (redisPass.trim()) headers['X-Redis-Password'] = redisPass.trim();
    return { headers };
  }

  async function loadRedis() {
    errMsg = '';
    selectedKey = null;
    try {
      redisOv = await apiFetch(`/databases/redis/overview?${redisQueryParams()}`, redisFetchOpts());
      if (redisOv.connected) {
        const res = await apiFetch(
          `/databases/redis/keys?${redisQueryParams({ db: redisDb, pattern: redisPattern || '*', count: 100 })}`,
          redisFetchOpts()
        );
        redisKeys = res.keys || [];
      } else {
        redisKeys = [];
      }
    } catch (e) {
      errMsg = e.message;
    }
  }

  async function inspectRedisKey(key) {
    errMsg = '';
    try {
      selectedKey = await apiFetch(
        `/databases/redis/key?${redisQueryParams({ db: redisDb, key })}`,
        redisFetchOpts()
      );
    } catch (e) {
      errMsg = e.message;
    }
  }

  async function deleteRedisKey(key) {
    if (!confirm(`Hapus key Redis "${key}" dari DB ${redisDb}?`)) return;
    toast = '';
    errMsg = '';
    try {
      await apiFetch('/databases/redis/key/delete', {
        method: 'POST',
        body: JSON.stringify({
          port: Number(redisPort) || 6379,
          password: redisPass.trim() || null,
          db: Number(redisDb) || 0,
          key,
        }),
      });
      toast = `Key "${key}" dihapus.`;
      selectedKey = null;
      await loadRedis();
    } catch (e) {
      errMsg = e.message;
    }
  }

  async function flushRedisDb() {
    if (!confirm(`FLUSHDB pada Redis port ${redisPort} DB ${redisDb}? Semua key di DB ini akan dihapus permanen!`)) return;
    toast = '';
    errMsg = '';
    try {
      const res = await apiFetch('/databases/redis/flush', {
        method: 'POST',
        body: JSON.stringify({
          port: Number(redisPort) || 6379,
          password: redisPass.trim() || null,
          db: Number(redisDb) || 0,
        }),
      });
      toast = res.message || 'Redis DB dikosongkan.';
      selectedKey = null;
      await loadRedis();
    } catch (e) {
      errMsg = e.message;
    }
  }

  $effect(() => {
    const activeMode = mode;
    untrack(() => {
      if (activeMode === 'pg') loadPg();
      else if (activeMode === 'redis') loadRedis();
    });
  });
</script>

<div class="stack">
  {#if toast}<div class="alert-info">{toast}</div>{/if}
  {#if errMsg}<div class="alert-danger">{errMsg}</div>{/if}

  {#if mode === 'pg'}
    <div class="grid-2">
      <div class="card">
        <div class="row-between" style="margin-bottom: 10px;">
          <h2 class="section-title" style="margin: 0;">PostgreSQL Databases ({pg.databases?.length || 0})</h2>
          <button class="btn btn-sm" onclick={loadPg}>Refresh</button>
        </div>
        {#if pg.version}
          <div class="mono muted" style="font-size: 11px; margin-bottom: 10px;">{pg.version}</div>
        {/if}
        {#if !pg.supported}
          <div class="muted">{pg.message}</div>
        {:else if !pg.databases.length}
          <div class="muted">Belum ada database PostgreSQL.</div>
        {:else}
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Database</th>
                  <th>Owner</th>
                  <th>Ukuran</th>
                  <th>Aksi</th>
                </tr>
              </thead>
              <tbody>
                {#each pg.databases as db}
                  <tr>
                    <td class="mono"><strong>{db.name}</strong></td>
                    <td class="mono muted">{db.owner}</td>
                    <td class="mono">{formatBytes(db.size_bytes)}</td>
                    <td>
                      <div style="display: flex; gap: 5px;">
                        <button class="btn btn-sm" disabled={busy !== ''} onclick={() => backupPgDb(db.name)}>
                          {busy === `pg-bk:${db.name}` ? '...' : 'Backup'}
                        </button>
                        {#if db.name !== 'postgres'}
                          <button class="btn btn-sm btn-danger" disabled={busy !== ''} onclick={() => dropPgDb(db.name)}>
                            Hapus
                          </button>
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

      <div class="card">
        <h2 class="section-title">Buat Database &amp; Role PostgreSQL</h2>
        <form class="stack" onsubmit={createPgDb}>
          <label class="field">
            <span>Nama Database</span>
            <input class="input mono" placeholder="app_pg" bind:value={pgName} required />
          </label>
          <label class="field">
            <span>Role / Owner</span>
            <input class="input mono" placeholder="app_owner" bind:value={pgOwner} required />
          </label>
          <label class="field">
            <span>Password (min. 8 karakter)</span>
            <input class="input mono" type="password" bind:value={pgPass} required minlength="8" />
          </label>
          <button class="btn btn-primary" type="submit" disabled={busy !== '' || !pg.supported}>
            {busy === 'pg-create' ? 'Membuat...' : 'Buat Database PostgreSQL'}
          </button>
        </form>
      </div>
    </div>

    <!-- PostgreSQL SQL Console (CodeMirror 6) -->
    <div class="card stack">
      <div class="row-between" style="flex-wrap: wrap; gap: 8px;">
        <h2 class="section-title" style="margin: 0;">PostgreSQL SQL Console</h2>
        <div style="display: flex; gap: 8px; align-items: center;">
          <select class="input mono" style="width: auto;" bind:value={pgQueryDb}>
            {#each pg.databases as db}
              <option value={db.name}>{db.name}</option>
            {/each}
            {#if !pg.databases.length}
              <option value="postgres">postgres</option>
            {/if}
          </select>
          <button class="btn btn-primary btn-sm" disabled={busy !== '' || !pg.supported} onclick={runPgQuery}>
            {busy === 'pg-query' ? 'Menjalankan...' : 'Jalankan SQL (Ctrl+S)'}
          </button>
        </div>
      </div>

      <div style="height: 180px; border: 1px solid var(--border); border-radius: 6px; overflow: hidden;">
        <CodeEditor
          value={pgSql}
          filename="query.sql"
          onchange={(v) => { pgSql = v; }}
          onsave={runPgQuery}
        />
      </div>

      {#if pgResult}
        <div class="muted mono" style="font-size: 11.5px;">
          {pgResult.rows.length} baris dalam {pgResult.duration_ms} ms
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                {#each pgResult.columns as col}
                  <th class="mono">{col}</th>
                {/each}
              </tr>
            </thead>
            <tbody>
              {#each pgResult.rows as row}
                <tr>
                  {#each row as cell}
                    <td class="mono" style="font-size: 12px;">{cell}</td>
                  {/each}
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </div>

  {:else}
    <!-- REDIS EXPLORER -->
    <div class="card">
      <div class="row-between" style="flex-wrap: wrap; gap: 10px;">
        <div style="display: flex; gap: 8px; flex-wrap: wrap; align-items: flex-end;">
          <label class="field" style="width: 100px;">
            <span>Port Lokal</span>
            <input class="input mono" type="number" min="1" max="65535" bind:value={redisPort} />
          </label>
          <label class="field" style="width: 180px;">
            <span>Password (opsional)</span>
            <input class="input mono" type="password" placeholder="Auto /etc/redis" bind:value={redisPass} />
          </label>
          <label class="field" style="width: 85px;">
            <span>DB (0-15)</span>
            <select class="input mono" bind:value={redisDb}>
              {#each Array.from({ length: 16 }, (_, i) => i) as idx}
                <option value={idx}>DB {idx}</option>
              {/each}
            </select>
          </label>
          <label class="field" style="width: 180px;">
            <span>Filter Pattern</span>
            <input class="input mono" placeholder="*" bind:value={redisPattern} />
          </label>
          <button class="btn btn-primary btn-sm" onclick={loadRedis}>Hubungkan &amp; Scan</button>
        </div>
        <button class="btn btn-sm btn-danger" disabled={!redisOv?.connected} onclick={flushRedisDb}>
          Flush DB {redisDb}
        </button>
      </div>
    </div>

    {#if redisOv && !redisOv.connected}
      <div class="card muted">{redisOv.message || 'Redis tidak terhubung.'}</div>
    {:else if redisOv}
      <div class="stats-4">
        <div class="card">
          <div class="muted" style="font-size: 11.5px;">Versi Redis</div>
          <div class="mono" style="font-size: 17px; font-weight: 700;">{redisOv.version || '-'}</div>
        </div>
        <div class="card">
          <div class="muted" style="font-size: 11.5px;">Memori Terpakai</div>
          <div class="mono" style="font-size: 17px; font-weight: 700;">{redisOv.used_memory_human || '-'}</div>
        </div>
        <div class="card">
          <div class="muted" style="font-size: 11.5px;">Total Keys (DB0)</div>
          <div class="mono" style="font-size: 17px; font-weight: 700;">{redisOv.db_size}</div>
        </div>
        <div class="card">
          <div class="muted" style="font-size: 11.5px;">Connected Clients</div>
          <div class="mono" style="font-size: 17px; font-weight: 700;">{redisOv.connected_clients}</div>
        </div>
      </div>

      <div class="grid-2">
        <div class="card">
          <h2 class="section-title">Keys di DB {redisDb} ({redisKeys.length})</h2>
          {#if !redisKeys.length}
            <div class="muted" style="font-size: 12.5px;">Tidak ada key yang cocok dengan pattern "{redisPattern}".</div>
          {:else}
            <div class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Key</th>
                    <th>Tipe</th>
                    <th>TTL</th>
                    <th>Aksi</th>
                  </tr>
                </thead>
                <tbody>
                  {#each redisKeys as k}
                    <tr>
                      <td class="mono" style="font-size: 12px; word-break: break-all;">
                        <button class="link-btn mono" onclick={() => inspectRedisKey(k.key)}>{k.key}</button>
                      </td>
                      <td><span class="badge badge-muted">{k.key_type}</span></td>
                      <td class="mono muted">{k.ttl < 0 ? '∞' : `${k.ttl}s`}</td>
                      <td>
                        <button class="btn btn-sm btn-danger" onclick={() => deleteRedisKey(k.key)}>Hapus</button>
                      </td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            </div>
          {/if}
        </div>

        <div class="card">
          <h2 class="section-title">Inspeksi Nilai Key</h2>
          {#if !selectedKey}
            <div class="muted" style="font-size: 12.5px;">Klik salah satu key di sebelah kiri untuk melihat isinya (String / List / Set / Hash / ZSet).</div>
          {:else}
            <div class="row-between" style="margin-bottom: 8px;">
              <strong class="mono" style="word-break: break-all;">{selectedKey.key}</strong>
              <span class="badge badge-ok">{selectedKey.key_type} · TTL {selectedKey.ttl < 0 ? '∞' : `${selectedKey.ttl}s`}</span>
            </div>
            <pre class="val-box mono">{typeof selectedKey.value === 'string' ? selectedKey.value : JSON.stringify(selectedKey.value, null, 2)}</pre>
          {/if}
        </div>
      </div>
    {/if}
  {/if}
</div>

<style>
  .stack { display: flex; flex-direction: column; gap: 14px; }
  .grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 14px; }
  .stats-4 { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 12px; }
  .row-between { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .section-title { font-size: 15px; font-weight: 600; margin-bottom: 10px; }
  .field { display: flex; flex-direction: column; gap: 5px; font-size: 12.5px; color: var(--muted); }
  .muted { color: var(--muted); }
  .link-btn {
    background: none; border: none; color: var(--accent, #38bdf8); cursor: pointer; padding: 0; text-align: left;
  }
  .val-box {
    margin: 0; padding: 10px 12px; background: var(--code-bg); border: 1px solid var(--border);
    border-radius: 6px; font-size: 12px; max-height: 360px; overflow: auto; white-space: pre-wrap; word-break: break-word; color: var(--code-text);
  }
  .alert-danger {
    padding: 10px 12px; border-radius: 8px; font-size: 13px;
    background: rgba(248, 113, 113, 0.12); border: 1px solid rgba(248, 113, 113, 0.35); color: var(--danger);
  }
  .alert-info {
    padding: 10px 12px; border-radius: 8px; font-size: 13px;
    background: rgba(56, 189, 248, 0.12); border: 1px solid rgba(56, 189, 248, 0.35); color: var(--accent);
  }
</style>

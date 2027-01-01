<script>
  import { onMount } from 'svelte';
  import { apiFetch, apiUrl, copyToClipboard, formatBytes, triggerDownload } from '../lib/api.js';
  import DbExplorer from './DbExplorer.svelte';
  import PgRedisPanel from './PgRedisPanel.svelte';

  let data = $state({
    supported: true,
    mysql_bin: null,
    has_root_password: false,
    databases: [],
    backups: [],
    message: null,
  });
  let view = $state('vault'); // vault | explorer | backups | pg | redis | cloud
  let explorerDb = $state('');

  // Cloud Backup (S3/R2/MinIO)
  let cloudCfg = $state({
    enabled: false,
    endpoint: '',
    region: 'auto',
    bucket: '',
    prefix: 'lembara-backups/',
    access_key: '',
    secret_key: '',
    has_secret_key: false,
    allow_local_endpoint: false,
  });
  let cloudObjects = $state([]);
  let cloudLoading = $state(false);

  let toast = $state('');
  let errMsg = $state('');
  let busy = $state('');

  // Create DB form
  let dbName = $state('');
  let dbUser = $state('');
  let dbPass = $state('');
  let dbHost = $state('127.0.0.1');

  // Global Root Password state
  let rootPassVisible = $state('');
  let showRootChange = $state(false);
  let newRootPass = $state('');

  // Per-DB Credential Modal state
  let credModalDb = $state('');
  let credFound = $state(false);
  let credUser = $state('');
  let credPass = $state('');
  let credHost = $state('127.0.0.1');
  let credApplyMysql = $state(true);
  let credShowPlain = $state(true);

  function genPassword(len = 16) {
    const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#%^&*_-';
    let out = '';
    const arr = new Uint32Array(len);
    crypto.getRandomValues(arr);
    for (let i = 0; i < len; i++) out += chars[arr[i] % chars.length];
    return out;
  }

  export async function load() {
    try {
      data = await apiFetch('/databases/overview');
      if (!explorerDb && data.databases?.length) {
        explorerDb = data.databases[0].name;
      }
    } catch (e) {
      errMsg = e.message;
    }
  }

  async function revealRootPassword() {
    toast = '';
    errMsg = '';
    busy = 'rootview';
    try {
      const res = await apiFetch('/databases/root-password');
      rootPassVisible = res.password || '';
    } catch (e) {
      errMsg = e.message;
    } finally {
      busy = '';
    }
  }

  async function submitRootPasswordChange(e) {
    e.preventDefault();
    if (!confirm('Ubah password global MariaDB root & perbarui /root/.my.cnf?')) return;
    toast = '';
    errMsg = '';
    busy = 'rootchange';
    try {
      const res = await apiFetch('/databases/root-password', {
        method: 'POST',
        body: JSON.stringify({ new_password: newRootPass }),
      });
      toast = res.message;
      rootPassVisible = newRootPass;
      newRootPass = '';
      showRootChange = false;
      await load();
    } catch (err) {
      errMsg = err.message;
    } finally {
      busy = '';
    }
  }

  async function openCredModal(db) {
    toast = '';
    errMsg = '';
    credModalDb = db.name;
    credUser = db.username || db.name;
    credHost = db.host || '127.0.0.1';
    credPass = '';
    credFound = false;
    credApplyMysql = true;
    credShowPlain = true;
    try {
      const res = await apiFetch(`/databases/${encodeURIComponent(db.name)}/credential`);
      if (res.found) {
        credFound = true;
        credUser = res.username;
        credPass = res.password;
        credHost = res.host;
      }
    } catch (err) {
      errMsg = err.message;
    }
  }

  async function saveCredModal(e) {
    e.preventDefault();
    toast = '';
    errMsg = '';
    busy = 'cred';
    try {
      const res = await apiFetch('/databases/credential', {
        method: 'POST',
        body: JSON.stringify({
          db_name: credModalDb,
          username: credUser.trim(),
          password: credPass,
          host: credHost.trim(),
          apply_to_mysql: credApplyMysql,
        }),
      });
      toast = res.message;
      credModalDb = '';
      await load();
    } catch (err) {
      errMsg = err.message;
    } finally {
      busy = '';
    }
  }

  async function createDb(e) {
    e.preventDefault();
    toast = '';
    errMsg = '';
    busy = 'create';
    try {
      const res = await apiFetch('/databases/create', {
        method: 'POST',
        body: JSON.stringify({
          name: dbName.trim(),
          username: dbUser.trim(),
          password: dbPass,
          host: dbHost.trim(),
        }),
      });
      toast = res.message || 'Database berhasil dibuat.';
      dbName = '';
      dbUser = '';
      dbPass = '';
      await load();
    } catch (err) {
      errMsg = err.message;
    } finally {
      busy = '';
    }
  }

  async function dropDb(name) {
    if (!confirm(`HAPUS PERMANEN database "${name}"? Semua tabel dan data akan hilang!`)) return;
    toast = '';
    errMsg = '';
    busy = `drop:${name}`;
    try {
      const res = await apiFetch(`/databases/${encodeURIComponent(name)}/drop`, { method: 'POST' });
      toast = res.message;
      if (explorerDb === name) explorerDb = '';
      await load();
    } catch (err) {
      errMsg = err.message;
    } finally {
      busy = '';
    }
  }

  async function backupDb(name) {
    toast = '';
    errMsg = '';
    busy = `bk:${name}`;
    try {
      const res = await apiFetch(`/databases/${encodeURIComponent(name)}/backup`, { method: 'POST' });
      toast = `Backup selesai: ${res.backup?.name} (${formatBytes(res.backup?.size_bytes || 0)})`;
      await load();
    } catch (err) {
      errMsg = err.message;
    } finally {
      busy = '';
    }
  }

  function downloadBackup(filename) {
    triggerDownload(apiUrl(`/databases/backups/download?filename=${encodeURIComponent(filename)}`));
  }

  async function restoreBackup(filename) {
    const defaultDb = filename.replace(/_\d{8}_\d{6}\.sql\.gz$/, '') || explorerDb || '';
    const targetDb = prompt(`Restore "${filename}" ke database mana?\n(Peringatan: tabel yang sama akan ditimpa)`, defaultDb);
    if (!targetDb || !targetDb.trim()) return;
    toast = '';
    errMsg = '';
    busy = `rs:${filename}`;
    try {
      const res = await apiFetch('/databases/backups/restore', {
        method: 'POST',
        body: JSON.stringify({ filename, target_db: targetDb.trim() }),
      });
      toast = res.message || 'Restore berhasil.';
      await load();
    } catch (err) {
      errMsg = err.message;
    } finally {
      busy = '';
    }
  }

  async function deleteBackup(filename) {
    if (!confirm(`Hapus file backup ${filename}?`)) return;
    toast = '';
    errMsg = '';
    try {
      await apiFetch('/databases/backups/delete', {
        method: 'POST',
        body: JSON.stringify({ filename }),
      });
      toast = `Backup dihapus: ${filename}`;
      await load();
    } catch (err) {
      errMsg = err.message;
    }
  }

  function openInExplorer(name) {
    explorerDb = name;
    view = 'explorer';
  }

  async function copyVal(v, label) {
    const ok = await copyToClipboard(v);
    if (ok) {
      toast = `${label} disalin ke clipboard.`;
    } else {
      errMsg = `Gagal menyalin ${label}.`;
    }
  }

  async function loadCloud() {
    cloudLoading = true;
    errMsg = '';
    try {
      const cfg = await apiFetch('/cloud/config');
      cloudCfg = {
        enabled: !!cfg.enabled,
        endpoint: cfg.endpoint || '',
        region: cfg.region || 'auto',
        bucket: cfg.bucket || '',
        prefix: cfg.prefix ?? 'lembara-backups/',
        access_key: cfg.access_key || '',
        secret_key: '',
        has_secret_key: !!cfg.has_secret_key,
        allow_local_endpoint: !!cfg.allow_local_endpoint,
      };
      if (cfg.endpoint && cfg.bucket && cfg.access_key && cfg.has_secret_key) {
        const res = await apiFetch('/cloud/objects');
        cloudObjects = res.objects || [];
      } else {
        cloudObjects = [];
      }
    } catch (err) {
      errMsg = err.message;
    } finally {
      cloudLoading = false;
    }
  }

  async function saveCloudConfig(e) {
    e.preventDefault();
    toast = '';
    errMsg = '';
    busy = 'cloudsave';
    try {
      const res = await apiFetch('/cloud/config', {
        method: 'POST',
        body: JSON.stringify({
          enabled: cloudCfg.enabled,
          endpoint: cloudCfg.endpoint,
          region: cloudCfg.region,
          bucket: cloudCfg.bucket,
          prefix: cloudCfg.prefix,
          access_key: cloudCfg.access_key,
          secret_key: cloudCfg.secret_key,
          allow_local_endpoint: !!cloudCfg.allow_local_endpoint,
        }),
      });
      cloudCfg.has_secret_key = !!res.config?.has_secret_key;
      cloudCfg.secret_key = '';
      toast = 'Konfigurasi Cloud Backup S3/R2 berhasil disimpan.';
    } catch (err) {
      errMsg = err.message;
    } finally {
      busy = '';
    }
  }

  async function testCloudConnection() {
    toast = '';
    errMsg = '';
    busy = 'cloudtest';
    try {
      const res = await apiFetch('/cloud/test', { method: 'POST' });
      toast = res.message || 'Koneksi S3/R2 berhasil.';
      await loadCloud();
    } catch (err) {
      errMsg = err.message;
    } finally {
      busy = '';
    }
  }

  async function uploadBackupToCloud(filename) {
    toast = '';
    errMsg = '';
    busy = `up:${filename}`;
    try {
      const res = await apiFetch('/cloud/upload', {
        method: 'POST',
        body: JSON.stringify({ source: 'db', filename }),
      });
      toast = `Upload cloud dimulai (${res.task_id}). Pantau progres di Global Task Queue.`;
      window.dispatchEvent(new CustomEvent('lembara:open-tasks'));
    } catch (err) {
      errMsg = err.message;
    } finally {
      busy = '';
    }
  }

  async function deleteCloudObject(key) {
    if (!confirm(`Hapus objek cloud "${key}" secara permanen dari bucket S3/R2?`)) return;
    toast = '';
    errMsg = '';
    busy = `delcloud:${key}`;
    try {
      const res = await apiFetch('/cloud/objects/delete', {
        method: 'POST',
        body: JSON.stringify({ key }),
      });
      toast = res.message || `Objek ${key} dihapus.`;
      await loadCloud();
    } catch (err) {
      errMsg = err.message;
    } finally {
      busy = '';
    }
  }

  onMount(() => { load(); });
</script>

<div class="stack">
  <!-- Top View Switcher -->
  <div class="card top-bar">
    <div class="view-tabs">
      <button class={['vtab', view === 'vault' && 'active']} onclick={() => { view = 'vault'; }}>
        Databases & Vault ({data.databases?.length || 0})
      </button>
      <button class={['vtab', view === 'explorer' && 'active']} onclick={() => { view = 'explorer'; }} disabled={!data.supported}>
        DB Explorer (phpMyAdmin)
      </button>
      <button class={['vtab', view === 'backups' && 'active']} onclick={() => { view = 'backups'; }}>
        Arsip Backup ({data.backups?.length || 0})
      </button>
      <button class={['vtab', view === 'pg' && 'active']} onclick={() => { view = 'pg'; }}>
        PostgreSQL
      </button>
      <button class={['vtab', view === 'redis' && 'active']} onclick={() => { view = 'redis'; }}>
        Redis Explorer
      </button>
      <button class={['vtab', view === 'cloud' && 'active']} onclick={() => { view = 'cloud'; loadCloud(); }}>
        Cloud Backup (S3/R2)
      </button>
    </div>
    <button class="btn btn-sm" onclick={load}>Refresh</button>
  </div>

  {#if toast}<div class="alert-info">{toast}</div>{/if}
  {#if errMsg}<div class="alert-danger">{errMsg}</div>{/if}

  <!-- TAB 1: DATABASES & CREDENTIAL VAULT -->
  {#if view === 'vault'}
    <!-- Global Root Password Card -->
    {#if data.supported}
      <div class="card root-card">
        <div class="row-between" style="flex-wrap: wrap; gap: 10px;">
          <div>
            <div style="display: flex; align-items: center; gap: 8px;">
              <h2 class="section-title" style="margin: 0;">Password Global MariaDB Root</h2>
              <span class={data.has_root_password ? 'badge-ok' : 'badge-warn'}>
                {data.has_root_password ? 'Aktif (/root/.my.cnf)' : 'Belum diset'}
              </span>
            </div>
            <div class="muted" style="font-size: 12px; margin-top: 3px;">
              Akses penuh ke semua database MariaDB. Semua aksi lihat/ubah dicatat di Audit Log.
            </div>
          </div>
          <div style="display: flex; gap: 6px; flex-wrap: wrap; align-items: center;">
            {#if rootPassVisible}
              <code class="secret-pill mono">{rootPassVisible}</code>
              <button class="btn btn-sm" onclick={() => copyVal(rootPassVisible, 'Password root')}>Salin</button>
              <button class="btn btn-sm" onclick={() => { rootPassVisible = ''; }}>Sembunyikan</button>
            {:else}
              <button class="btn btn-sm" disabled={busy === 'rootview'} onclick={revealRootPassword}>
                {busy === 'rootview' ? 'Membaca...' : 'Lihat Password Root'}
              </button>
            {/if}
            <button class="btn btn-sm" onclick={() => { showRootChange = !showRootChange; }}>
              {showRootChange ? 'Batal' : 'Ubah Password Root'}
            </button>
          </div>
        </div>

        {#if showRootChange}
          <form class="root-form" onsubmit={submitRootPasswordChange}>
            <input
              class="input mono"
              placeholder="Password root baru (min. 8 karakter)"
              bind:value={newRootPass}
              required
              minlength="8"
            />
            <button class="btn btn-sm" type="button" onclick={() => { newRootPass = genPassword(18); }}>Generate</button>
            <button class="btn btn-primary btn-sm" type="submit" disabled={busy === 'rootchange'}>
              {busy === 'rootchange' ? 'Menyimpan...' : 'Simpan & Sinkronkan'}
            </button>
          </form>
        {/if}
      </div>
    {/if}

    <div class="grid-main">
      <!-- Database List -->
      <div class="card">
        <div class="row-between" style="margin-bottom: 12px;">
          <h2 class="section-title" style="margin: 0;">Daftar Database MariaDB / MySQL</h2>
        </div>
        {#if !data.supported}
          <div class="muted">{data.message}</div>
        {:else if !data.databases.length}
          <div class="muted">Belum ada database user.</div>
        {:else}
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Database</th>
                  <th>User & Host</th>
                  <th>Tabel</th>
                  <th>Ukuran</th>
                  <th>Aksi</th>
                </tr>
              </thead>
              <tbody>
                {#each data.databases as db}
                  <tr>
                    <td class="mono"><strong>{db.name}</strong></td>
                    <td class="mono" style="font-size: 12px;">
                      {#if db.has_saved_password}
                        <span>{db.username}@{db.host}</span>
                      {:else}
                        <span class="muted">Belum di vault</span>
                      {/if}
                    </td>
                    <td class="mono muted">{db.tables}</td>
                    <td class="mono">{formatBytes(db.size_bytes)}</td>
                    <td>
                      <div style="display: flex; gap: 5px; flex-wrap: wrap;">
                        <button class="btn btn-primary btn-sm" onclick={() => openInExplorer(db.name)}>
                          Explorer
                        </button>
                        <button class="btn btn-sm" onclick={() => openCredModal(db)}>
                          {db.has_saved_password ? 'Password' : 'Set Vault'}
                        </button>
                        <button class="btn btn-sm" disabled={busy !== ''} onclick={() => backupDb(db.name)}>
                          {busy === `bk:${db.name}` ? '...' : 'Backup'}
                        </button>
                        <button class="btn btn-sm btn-danger" disabled={busy !== ''} onclick={() => dropDb(db.name)}>
                          Hapus
                        </button>
                      </div>
                    </td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}
      </div>

      <!-- Create DB Card -->
      <div class="card">
        <h2 class="section-title">Buat Database & User Baru</h2>
        <form class="stack" onsubmit={createDb}>
          <label class="field">
            <span>Nama Database</span>
            <input class="input mono" placeholder="app_prod" bind:value={dbName} required />
          </label>
          <label class="field">
            <span>Username</span>
            <input class="input mono" placeholder="app_user" bind:value={dbUser} required />
          </label>
          <label class="field">
            <span>Host Akses</span>
            <select class="input mono" bind:value={dbHost}>
              <option value="127.0.0.1">127.0.0.1 (Lokal TCP)</option>
              <option value="localhost">localhost (Unix Socket)</option>
              <option value="%">% (Semua IP / Remote)</option>
            </select>
          </label>
          <label class="field">
            <span>Password (min. 8 karakter)</span>
            <div style="display: flex; gap: 6px;">
              <input class="input mono" type="text" bind:value={dbPass} required minlength="8" placeholder="Otomatis disimpan ke vault" />
              <button class="btn btn-sm" type="button" onclick={() => { dbPass = genPassword(16); }}>Gen</button>
            </div>
          </label>
          <button class="btn btn-primary" type="submit" disabled={busy !== ''}>
            {busy === 'create' ? 'Membuat...' : 'Buat Database'}
          </button>
        </form>
      </div>
    </div>

  <!-- TAB 2: DB EXPLORER (phpMyAdmin REPLACEMENT) -->
  {:else if view === 'explorer'}
    <DbExplorer databases={data.databases} initialDb={explorerDb} onDbChanged={load} />

  <!-- TAB 3: BACKUPS -->
  {:else if view === 'backups'}
    <div class="card">
      <h2 class="section-title">Arsip Backup Database ({data.backups?.length || 0})</h2>
      {#if !data.backups || !data.backups.length}
        <div class="muted">Belum ada file backup .sql.gz tersimpan.</div>
      {:else}
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>File</th>
                <th>Ukuran</th>
                <th>Dibuat (UTC)</th>
                <th>Aksi</th>
              </tr>
            </thead>
            <tbody>
              {#each data.backups as b}
                <tr>
                  <td class="mono">{b.name}</td>
                  <td class="mono">{formatBytes(b.size_bytes)}</td>
                  <td class="mono muted">{b.created}</td>
                  <td>
                    <div style="display: flex; gap: 6px; flex-wrap: wrap;">
                      <button class="btn btn-sm" onclick={() => downloadBackup(b.name)}>Unduh</button>
                      <button class="btn btn-sm btn-primary" disabled={busy !== ''} onclick={() => uploadBackupToCloud(b.name)}>
                        {busy === `up:${b.name}` ? '...' : '↑ Cloud'}
                      </button>
                      <button class="btn btn-sm" disabled={busy !== ''} onclick={() => restoreBackup(b.name)}>
                        {busy === `rs:${b.name}` ? 'Restoring...' : 'Restore'}
                      </button>
                      <button class="btn btn-sm btn-danger" onclick={() => deleteBackup(b.name)}>Hapus</button>
                    </div>
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </div>

  <!-- TAB: POSTGRESQL / REDIS EXPLORER -->
  {:else if view === 'pg'}
    <PgRedisPanel mode="pg" />
  {:else if view === 'redis'}
    <PgRedisPanel mode="redis" />

  <!-- TAB 4: OFF-SITE CLOUD BACKUP (S3 / R2 / MinIO) -->
  {:else if view === 'cloud'}
    <div class="grid-2">
      <div class="card">
        <div class="row-between" style="margin-bottom: 10px;">
          <h2 class="section-title" style="margin: 0;">Konfigurasi S3 / Cloudflare R2 / MinIO</h2>
          <span class={cloudCfg.enabled ? 'badge-ok' : 'badge-warn'}>
            {cloudCfg.enabled ? 'Aktif' : 'Nonaktif'}
          </span>
        </div>
        <form class="stack" onsubmit={saveCloudConfig}>
          <label style="display: flex; align-items: center; gap: 8px; font-size: 13px;">
            <input type="checkbox" bind:checked={cloudCfg.enabled} />
            <span>Aktifkan Off-Site Cloud Backup (Streaming AWS SigV4)</span>
          </label>
          <label style="display: flex; align-items: center; gap: 8px; font-size: 12.5px;" class="muted">
            <input type="checkbox" bind:checked={cloudCfg.allow_local_endpoint} />
            <span>Izinkan Endpoint Lokal / LAN (khusus MinIO lokal, mis. 127.0.0.1:9000 / 192.168.x.x)</span>
          </label>
          <label class="field">
            <span>Endpoint URL</span>
            <input class="input mono" placeholder="https://&lt;account&gt;.r2.cloudflarestorage.com" bind:value={cloudCfg.endpoint} />
          </label>
          <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 8px;">
            <label class="field">
              <span>Bucket</span>
              <input class="input mono" placeholder="my-backups" bind:value={cloudCfg.bucket} />
            </label>
            <label class="field">
              <span>Region</span>
              <input class="input mono" placeholder="auto / ap-southeast-1" bind:value={cloudCfg.region} />
            </label>
          </div>
          <label class="field">
            <span>Prefix Folder</span>
            <input class="input mono" placeholder="lembara-backups/" bind:value={cloudCfg.prefix} />
          </label>
          <label class="field">
            <span>Access Key ID</span>
            <input class="input mono" placeholder="AKIA..." bind:value={cloudCfg.access_key} />
          </label>
          <label class="field">
            <span>Secret Access Key {cloudCfg.has_secret_key ? '(tersimpan terenkripsi — kosongkan jika tidak diubah)' : ''}</span>
            <input class="input mono" type="password" placeholder={cloudCfg.has_secret_key ? '••••••••••••' : 'Masukkan Secret Key'} bind:value={cloudCfg.secret_key} />
          </label>
          <div style="display: flex; gap: 8px; flex-wrap: wrap;">
            <button class="btn btn-primary" type="submit" disabled={busy !== ''}>
              {busy === 'cloudsave' ? 'Menyimpan...' : 'Simpan Konfigurasi'}
            </button>
            <button class="btn" type="button" disabled={busy !== ''} onclick={testCloudConnection}>
              {busy === 'cloudtest' ? 'Menguji...' : 'Test Koneksi S3/R2'}
            </button>
          </div>
        </form>
      </div>

      <div class="card">
        <div class="row-between" style="margin-bottom: 10px;">
          <h2 class="section-title" style="margin: 0;">Objek Backup di Cloud ({cloudObjects.length})</h2>
          <button class="btn btn-sm" onclick={loadCloud} disabled={cloudLoading}>
            {cloudLoading ? 'Memuat...' : 'Refresh Objek'}
          </button>
        </div>
        {#if !cloudObjects.length}
          <div class="muted" style="font-size: 12.5px;">
            Belum ada objek backup di bucket (atau konfigurasi S3/R2 belum diisi). Gunakan tombol <strong>↑ Cloud</strong> di tab <strong>Arsip Backup</strong> untuk mengunggah backup secara streaming.
          </div>
        {:else}
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Object Key</th>
                  <th>Ukuran</th>
                  <th>Terakhir Diubah</th>
                  <th>Aksi</th>
                </tr>
              </thead>
              <tbody>
                {#each cloudObjects as obj}
                  <tr>
                    <td class="mono" style="font-size: 12px; word-break: break-all;">{obj.key}</td>
                    <td class="mono">{formatBytes(obj.size_bytes)}</td>
                    <td class="mono muted" style="font-size: 11.5px;">{obj.last_modified}</td>
                    <td>
                      <button
                        class="btn btn-sm btn-danger"
                        disabled={busy !== ''}
                        onclick={() => deleteCloudObject(obj.key)}
                      >
                        {busy === `delcloud:${obj.key}` ? '...' : 'Hapus'}
                      </button>
                    </td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}
      </div>
    </div>
  {/if}
</div>

<!-- PER-DB PASSWORD VAULT MODAL -->
{#if credModalDb}
  <div class="modal-backdrop">
    <div class="modal card">
      <div class="row-between" style="margin-bottom: 12px;">
        <h3 style="margin: 0; font-size: 14.5px;">Vault Kredensial: <span class="mono">{credModalDb}</span></h3>
        <button class="btn btn-sm" onclick={() => { credModalDb = ''; }}>Tutup</button>
      </div>
      {#if !credFound}
        <div class="muted" style="font-size: 12px; margin-bottom: 10px;">
          Database ini dibuat di luar LEMBARA sehingga password lamanya belum ada di vault. Anda bisa menyimpan catatan passwordnya di sini, atau langsung reset & sinkronkan ke MariaDB.
        </div>
      {/if}
      <form class="stack" onsubmit={saveCredModal}>
        <label class="field">
          <span>Username Database</span>
          <input class="input mono" bind:value={credUser} required />
        </label>
        <label class="field">
          <span>Host Akses</span>
          <select class="input mono" bind:value={credHost}>
            <option value="127.0.0.1">127.0.0.1</option>
            <option value="localhost">localhost</option>
            <option value="%">% (Remote)</option>
          </select>
        </label>
        <label class="field">
          <span>Password</span>
          <div style="display: flex; gap: 6px;">
            <input
              class="input mono"
              type={credShowPlain ? 'text' : 'password'}
              bind:value={credPass}
              required
            />
            <button class="btn btn-sm" type="button" onclick={() => { credShowPlain = !credShowPlain; }}>
              {credShowPlain ? 'Hide' : 'Show'}
            </button>
            <button class="btn btn-sm" type="button" onclick={() => copyVal(credPass, 'Password DB')}>Salin</button>
            <button class="btn btn-sm" type="button" onclick={() => { credPass = genPassword(16); }}>Gen</button>
          </div>
        </label>
        <label class="chk">
          <input type="checkbox" bind:checked={credApplyMysql} />
          <span>Terapkan juga ke MariaDB (<code>ALTER USER</code> & <code>GRANT ALL</code>)</span>
        </label>
        <div style="display: flex; justify-content: flex-end; gap: 8px;">
          <button class="btn" type="button" onclick={() => { credModalDb = ''; }}>Batal</button>
          <button class="btn btn-primary" type="submit" disabled={busy === 'cred'}>
            {busy === 'cred' ? 'Menyimpan...' : 'Simpan Kredensial'}
          </button>
        </div>
      </form>
    </div>
  </div>
{/if}

<style>
  .stack { display: flex; flex-direction: column; gap: 14px; }
  .top-bar { display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap; padding: 10px 14px; }
  .view-tabs { display: flex; gap: 6px; flex-wrap: wrap; }
  .vtab {
    padding: 6px 12px; border-radius: 6px; font-size: 12.5px; font-weight: 500;
    background: transparent; color: var(--muted); border: 1px solid transparent; cursor: pointer;
  }
  .vtab:hover:not(:disabled) { color: var(--text); background: rgba(255, 255, 255, 0.04); }
  .vtab.active { color: var(--code-text); background: #1e1e24; border-color: var(--border-strong); }
  .vtab:disabled { opacity: 0.45; cursor: not-allowed; }

  .root-card { padding: 14px 16px; }
  .badge-ok { font-size: 11px; padding: 2px 7px; border-radius: 999px; background: rgba(16, 185, 129, 0.14); color: #34d399; }
  .badge-warn { font-size: 11px; padding: 2px 7px; border-radius: 999px; background: rgba(245, 158, 11, 0.15); color: #fbbf24; }
  .secret-pill {
    padding: 5px 10px; border-radius: 6px; background: var(--code-bg); border: 1px solid var(--border-strong);
    color: #34d399; font-size: 12.5px; user-select: all;
  }
  .root-form { display: flex; gap: 8px; margin-top: 12px; flex-wrap: wrap; }
  .root-form .input { flex: 1; min-width: 220px; }

  .grid-main { display: grid; grid-template-columns: minmax(0, 1.55fr) minmax(290px, 0.85fr); gap: 14px; align-items: start; }
  @media (max-width: 960px) { .grid-main { grid-template-columns: 1fr; } }

  .row-between { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .section-title { font-size: 14.5px; font-weight: 600; margin-bottom: 12px; }
  .field { display: flex; flex-direction: column; gap: 6px; font-size: 12.5px; color: var(--muted); }
  .chk { display: flex; align-items: center; gap: 7px; font-size: 12.5px; color: var(--text); }
  .muted { color: var(--muted); }

  .modal-backdrop {
    position: fixed; inset: 0; background: rgba(0, 0, 0, 0.72); z-index: 60;
    display: flex; align-items: center; justify-content: center; padding: 16px;
  }
  .modal { width: 100%; max-width: 480px; }

  .alert-danger {
    padding: 9px 12px; border-radius: 7px; font-size: 12.5px;
    background: rgba(239, 68, 68, 0.1); border: 1px solid rgba(239, 68, 68, 0.3); color: #f87171;
  }
  .alert-info {
    padding: 9px 12px; border-radius: 7px; font-size: 12.5px;
    background: rgba(16, 185, 129, 0.1); border: 1px solid rgba(16, 185, 129, 0.3); color: #34d399;
  }
</style>

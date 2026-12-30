<script>
  import { onMount } from 'svelte';
  import { apiFetch, apiUrl, copyToClipboard, triggerDownload } from '../lib/api.js';

  let { user, onUserRefresh } = $props();
  let subTab = $state('account'); // account | sftp

  // SFTP Chroot Accounts
  let sftpAccounts = $state([]);
  let sftpUser = $state('sftp_');
  let sftpPass = $state('');
  let sftpRoot = $state('/www/wwwroot/');
  let sftpReadonly = $state(false);
  let sftpMsg = $state('');
  let sftpErr = $state('');
  let sftpBusy = $state(false);

  async function loadSftp() {
    sftpErr = '';
    try {
      const res = await apiFetch('/sftp/accounts');
      sftpAccounts = res.accounts || [];
    } catch (e) {
      sftpErr = e.message;
    }
  }

  async function createSftp(e) {
    e.preventDefault();
    sftpMsg = '';
    sftpErr = '';
    sftpBusy = true;
    try {
      const res = await apiFetch('/sftp/accounts', {
        method: 'POST',
        body: JSON.stringify({
          username: sftpUser.trim(),
          password: sftpPass,
          root_dir: sftpRoot.trim(),
          readonly: sftpReadonly,
        }),
      });
      sftpMsg = `Akun SFTP "${res.account?.username}" berhasil dibuat & terkunci ke ${res.account?.root_dir}.`;
      sftpUser = 'sftp_';
      sftpPass = '';
      await loadSftp();
    } catch (err) {
      sftpErr = err.message;
    } finally {
      sftpBusy = false;
    }
  }

  async function resetSftpPass(acc) {
    const np = prompt(`Masukkan password baru untuk akun SFTP "${acc.username}" (min. 8 karakter):`);
    if (!np) return;
    sftpMsg = '';
    sftpErr = '';
    try {
      const res = await apiFetch(`/sftp/accounts/${acc.id}/password`, {
        method: 'POST',
        body: JSON.stringify({ password: np }),
      });
      sftpMsg = res.message || 'Password SFTP diperbarui.';
    } catch (err) {
      sftpErr = err.message;
    }
  }

  async function deleteSftp(acc) {
    if (!confirm(`Hapus akun SFTP "${acc.username}" dari Linux & sshd_config?`)) return;
    sftpMsg = '';
    sftpErr = '';
    try {
      const res = await apiFetch(`/sftp/accounts/${acc.id}/delete`, { method: 'POST' });
      sftpMsg = res.message || 'Akun SFTP dihapus.';
      await loadSftp();
    } catch (err) {
      sftpErr = err.message;
    }
  }

  async function copySftpCmd(acc) {
    const host = window.location.hostname || 'SERVER_IP';
    const ok = await copyToClipboard(`sftp ${acc.username}@${host}`);
    sftpMsg = ok ? `Perintah "sftp ${acc.username}@${host}" disalin.` : 'Gagal menyalin.';
  }

  let currentPassword = $state('');
  let newPassword = $state('');
  let passMsg = $state('');
  let passErr = $state('');

  // 2FA TOTP
  let totpSetupData = $state(null);
  let totpCode = $state('');
  let disablePass = $state('');
  let totpMsg = $state('');
  let totpErr = $state('');

  // Users RBAC
  let users = $state([]);
  let newUsername = $state('');
  let newUserPass = $state('');
  let newUserRole = $state('operator');
  let userMsg = $state('');
  let userErr = $state('');
  let importInputEl = $state(null);

  async function handleImportJson(e) {
    const file = e.target.files?.[0];
    if (!file) return;
    userMsg = '';
    userErr = '';
    try {
      const text = await file.text();
      const parsed = JSON.parse(text);
      const res = await apiFetch('/panel/import', {
        method: 'POST',
        body: JSON.stringify(parsed),
      });
      userMsg = `Backup berhasil diimpor (${res.imported || 0} item dipulihkan).`;
    } catch (err) {
      userErr = `Gagal import JSON: ${err.message}`;
    } finally {
      e.target.value = '';
    }
  }

  async function loadUsers() {
    if (user?.role !== 'admin') return;
    try {
      const res = await apiFetch('/users');
      users = res.users || [];
    } catch (err) {
      userErr = err.message;
    }
  }

  async function handleChangePassword(e) {
    e.preventDefault();
    passMsg = '';
    passErr = '';
    try {
      await apiFetch('/auth/password', {
        method: 'POST',
        body: JSON.stringify({
          current_password: currentPassword,
          new_password: newPassword,
        }),
      });
      currentPassword = '';
      newPassword = '';
      passMsg = 'Password berhasil diperbarui.';
    } catch (err) {
      passErr = err.message;
    }
  }

  async function startTotpSetup() {
    totpMsg = '';
    totpErr = '';
    try {
      totpSetupData = await apiFetch('/auth/totp/setup', { method: 'POST' });
    } catch (err) {
      totpErr = err.message;
    }
  }

  async function verifyTotp(e) {
    e.preventDefault();
    totpMsg = '';
    totpErr = '';
    try {
      await apiFetch('/auth/totp/verify', {
        method: 'POST',
        body: JSON.stringify({ code: totpCode }),
      });
      totpSetupData = null;
      totpCode = '';
      totpMsg = '2FA Authenticator berhasil diaktifkan!';
      await onUserRefresh?.();
      await loadUsers();
    } catch (err) {
      totpErr = err.message;
    }
  }

  async function disableTotp(e) {
    e.preventDefault();
    totpMsg = '';
    totpErr = '';
    try {
      await apiFetch('/auth/totp/disable', {
        method: 'POST',
        body: JSON.stringify({ password: disablePass }),
      });
      disablePass = '';
      totpMsg = '2FA dinonaktifkan.';
      await onUserRefresh?.();
      await loadUsers();
    } catch (err) {
      totpErr = err.message;
    }
  }

  async function createUser(e) {
    e.preventDefault();
    userMsg = '';
    userErr = '';
    try {
      await apiFetch('/users', {
        method: 'POST',
        body: JSON.stringify({
          username: newUsername,
          password: newUserPass,
          role: newUserRole,
        }),
      });
      userMsg = `User "${newUsername}" (${newUserRole}) berhasil dibuat.`;
      newUsername = '';
      newUserPass = '';
      await loadUsers();
    } catch (err) {
      userErr = err.message;
    }
  }

  async function deleteUser(u) {
    if (!confirm(`Hapus user "${u.username}"?`)) return;
    userMsg = '';
    userErr = '';
    try {
      await apiFetch(`/users/${u.id}/delete`, { method: 'POST' });
      userMsg = `User "${u.username}" dihapus.`;
      await loadUsers();
    } catch (err) {
      userErr = err.message;
    }
  }

  onMount(() => { loadUsers(); });
</script>

<div class="stack">
  <div class="card" style="padding: 10px 14px;">
    <div style="display: flex; gap: 6px; flex-wrap: wrap;">
      <button class={['vtab', subTab === 'account' && 'active']} onclick={() => { subTab = 'account'; }}>
        Account &amp; RBAC
      </button>
      <button class={['vtab', subTab === 'sftp' && 'active']} onclick={() => { subTab = 'sftp'; loadSftp(); }}>
        SFTP Chroot Accounts
      </button>
    </div>
  </div>

  {#if subTab === 'sftp'}
    {#if sftpMsg}<div class="alert-info">{sftpMsg}</div>{/if}
    {#if sftpErr}<div class="alert-danger">{sftpErr}</div>{/if}

    <div class="grid-2">
      <div class="card">
        <div class="row-between" style="margin-bottom: 12px;">
          <h2 class="section-title" style="margin: 0;">Akun SFTP Chroot ({sftpAccounts.length})</h2>
          <button class="btn btn-sm" onclick={loadSftp}>Refresh</button>
        </div>
        {#if !sftpAccounts.length}
          <div class="muted" style="font-size: 12.5px;">
            Belum ada akun SFTP Chroot. Akun SFTP terkunci pada folder website tanpa akses shell SSH.
          </div>
        {:else}
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Username</th>
                  <th>Chroot Dir</th>
                  <th>Mode</th>
                  <th>Aksi</th>
                </tr>
              </thead>
              <tbody>
                {#each sftpAccounts as acc}
                  <tr>
                    <td class="mono"><strong>{acc.username}</strong></td>
                    <td class="mono muted" style="font-size: 12px;">{acc.root_dir}</td>
                    <td>
                      <span class={acc.readonly ? 'badge-warn' : 'badge-ok'}>
                        {acc.readonly ? 'Read-Only' : 'Read/Write'}
                      </span>
                    </td>
                    <td>
                      <div style="display: flex; gap: 5px; flex-wrap: wrap;">
                        <button class="btn btn-sm" onclick={() => copySftpCmd(acc)}>Copy sftp</button>
                        <button class="btn btn-sm" onclick={() => resetSftpPass(acc)}>Password</button>
                        <button class="btn btn-sm btn-danger" onclick={() => deleteSftp(acc)}>Hapus</button>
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
        <h2 class="section-title">Buat Akun SFTP Chroot Baru</h2>
        <form class="stack" onsubmit={createSftp}>
          <label class="field">
            <span>Username (mis. sftp_client1)</span>
            <input class="input mono" bind:value={sftpUser} required minlength="3" />
          </label>
          <label class="field">
            <span>Password (min. 8 karakter)</span>
            <input class="input mono" type="password" bind:value={sftpPass} required minlength="8" />
          </label>
          <label class="field">
            <span>Chroot Directory (/www/wwwroot/..., /var/www/..., /opt/...)</span>
            <input class="input mono" placeholder="/www/wwwroot/example.com" bind:value={sftpRoot} required />
          </label>
          <label style="display: flex; align-items: center; gap: 8px; font-size: 13px;">
            <input type="checkbox" bind:checked={sftpReadonly} />
            <span>Mode Read-Only (`internal-sftp -R`)</span>
          </label>
          <button class="btn btn-primary" type="submit" disabled={sftpBusy}>
            {sftpBusy ? 'Membuat...' : 'Buat Akun SFTP'}
          </button>
        </form>
      </div>
    </div>
  {:else}
  <div class="grid-2">
    <div class="card">
      <h2 class="section-title">2FA Authenticator (TOTP RFC 6238)</h2>
      {#if totpMsg}<div class="alert-info">{totpMsg}</div>{/if}
      {#if totpErr}<div class="alert-danger">{totpErr}</div>{/if}

      <div class="row-between" style="margin-bottom: 14px;">
        <span class="muted">Status 2FA Akun Anda</span>
        <span class="badge {user?.totp_enabled ? 'badge-ok' : 'badge-warn'}">
          {user?.totp_enabled ? 'Aktif' : 'Belum Aktif'}
        </span>
      </div>

      {#if user?.totp_enabled}
        <form class="stack" onsubmit={disableTotp}>
          <label class="field">
            <span>Konfirmasi Password untuk Menonaktifkan 2FA</span>
            <input class="input" type="password" bind:value={disablePass} required />
          </label>
          <button class="btn btn-danger" type="submit">Nonaktifkan 2FA</button>
        </form>
      {:else if !totpSetupData}
        <p class="muted" style="font-size: 13px; margin-bottom: 14px;">
          Lindungi login LEMBARA dengan kode 6 digit dari Google Authenticator, Apple Passwords, atau Authy.
        </p>
        <button class="btn btn-primary" onclick={startTotpSetup}>Aktifkan 2FA Sekarang</button>
      {:else}
        <div class="stack">
          <div class="muted" style="font-size: 12.5px;">
            1. Tambahkan secret ini ke aplikasi Authenticator Anda (atau klik tautan langsung di iOS/macOS):
          </div>
          <div class="secret-box mono">{totpSetupData.secret}</div>
          <div style="display: flex; gap: 8px; flex-wrap: wrap;">
            <button
              type="button"
              class="btn btn-sm"
              onclick={() => { navigator.clipboard?.writeText(totpSetupData.secret); totpMsg = 'Secret disalin.'; }}
            >
              Salin Secret
            </button>
            <a class="btn btn-sm" href={totpSetupData.otpauth_uri} style="text-decoration: none;">
              Buka di Authenticator
            </a>
          </div>
          <form class="stack" onsubmit={verifyTotp}>
            <label class="field">
              <span>2. Masukkan Kode 6 Digit untuk Verifikasi</span>
              <input class="input mono" placeholder="123456" maxlength="6" bind:value={totpCode} required />
            </label>
            <div style="display: flex; gap: 8px;">
              <button class="btn btn-primary" type="submit">Verifikasi & Aktifkan</button>
              <button class="btn" type="button" onclick={() => (totpSetupData = null)}>Batal</button>
            </div>
          </form>
        </div>
      {/if}
    </div>

    <div class="card">
      <h2 class="section-title">Ubah Password</h2>
      <form class="stack" onsubmit={handleChangePassword}>
        {#if passMsg}<div class="alert-info">{passMsg}</div>{/if}
        {#if passErr}<div class="alert-danger">{passErr}</div>{/if}
        <label class="field">
          <span>Password Saat Ini</span>
          <input class="input" type="password" bind:value={currentPassword} required />
        </label>
        <label class="field">
          <span>Password Baru (min. 10 karakter)</span>
          <input class="input" type="password" bind:value={newPassword} required minlength="10" />
        </label>
        <button class="btn btn-primary" type="submit">Simpan Password Baru</button>
      </form>
    </div>
  </div>

  {#if user?.role === 'admin'}
    <div class="card">
      <div class="row-between" style="margin-bottom: 12px; flex-wrap: wrap; gap: 8px;">
        <h2 class="section-title" style="margin: 0;">Multi-User RBAC Management</h2>
        <div style="display: flex; gap: 8px; flex-wrap: wrap;">
          <input type="file" accept=".json,application/json" bind:this={importInputEl} onchange={handleImportJson} style="display: none;" />
          <button class="btn btn-sm" onclick={() => importInputEl?.click()}>
            Import Backup (.json)
          </button>
          <button class="btn btn-sm" onclick={() => triggerDownload(apiUrl('/panel/export'))}>
            Export Backup (.json)
          </button>
        </div>
      </div>
      {#if userMsg}<div class="alert-info">{userMsg}</div>{/if}
      {#if userErr}<div class="alert-danger">{userErr}</div>{/if}

      <form class="grid-form" onsubmit={createUser} style="margin-bottom: 18px;">
        <label class="field">
          <span>Username Baru</span>
          <input class="input mono" placeholder="devops_budi" bind:value={newUsername} required />
        </label>
        <label class="field">
          <span>Password (min. 10 karakter)</span>
          <input class="input" type="password" bind:value={newUserPass} required minlength="10" />
        </label>
        <label class="field">
          <span>Role RBAC</span>
          <select class="input" bind:value={newUserRole}>
            <option value="admin">admin (Akses Penuh)</option>
            <option value="operator">operator (Kelola Service/Deploy)</option>
            <option value="viewer">viewer (Read-Only Monitoring)</option>
          </select>
        </label>
        <div style="display: flex; align-items: flex-end;">
          <button class="btn btn-primary" type="submit">+ Tambah User</button>
        </div>
      </form>

      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Username</th>
              <th>Role</th>
              <th>2FA</th>
              <th>Dibuat</th>
              <th>Aksi</th>
            </tr>
          </thead>
          <tbody>
            {#each users as u}
              <tr>
                <td class="mono" style="font-weight: 600;">{u.username}</td>
                <td>
                  <span class="badge {u.role === 'admin' ? 'badge-ok' : u.role === 'operator' ? 'badge-warn' : 'badge-muted'}">
                    {u.role}
                  </span>
                </td>
                <td>
                  <span class="badge {u.totp_enabled ? 'badge-ok' : 'badge-muted'}">
                    {u.totp_enabled ? 'TOTP ON' : 'OFF'}
                  </span>
                </td>
                <td class="mono muted">{u.created_at.slice(0, 10)}</td>
                <td>
                  {#if u.username !== user.username}
                    <button class="btn btn-sm btn-danger" onclick={() => deleteUser(u)}>Hapus</button>
                  {:else}
                    <span class="muted" style="font-size: 12px;">Aktif</span>
                  {/if}
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    </div>
  {/if}
  {/if}
</div>

<style>
  .vtab {
    background: transparent; border: 1px solid var(--border); color: var(--muted);
    padding: 6px 12px; border-radius: 7px; font-size: 12.5px; cursor: pointer;
  }
  .vtab.active {
    background: var(--bg-elev, #27272a); color: var(--text, #fafafa); border-color: var(--accent, #38bdf8);
  }
  .stack { display: flex; flex-direction: column; gap: 14px; }
  .grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 14px; }
  .grid-form { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 12px; }
  .row-between { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .section-title { font-size: 14.5px; font-weight: 600; margin-bottom: 12px; letter-spacing: -0.01em; }
  .field { display: flex; flex-direction: column; gap: 6px; font-size: 12.5px; color: var(--muted); }
  .muted { color: var(--muted); }
  .secret-box {
    background: #09090b; border: 1px solid var(--border-strong); border-radius: 7px;
    padding: 10px 12px; font-size: 14px; letter-spacing: 0.14em; color: #34d399; word-break: break-all;
  }
  .alert-danger {
    padding: 9px 12px; border-radius: 7px; font-size: 12.5px; margin-bottom: 10px;
    background: rgba(239, 68, 68, 0.1); border: 1px solid rgba(239, 68, 68, 0.3); color: #f87171;
  }
  .alert-info {
    padding: 9px 12px; border-radius: 7px; font-size: 12.5px; margin-bottom: 10px;
    background: rgba(16, 185, 129, 0.1); border: 1px solid rgba(16, 185, 129, 0.3); color: #34d399;
  }
</style>

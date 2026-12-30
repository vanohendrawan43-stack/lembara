<script>
  import { onMount } from 'svelte';
  import { apiFetch } from '../lib/api.js';

  let subTab = $state('vhosts'); // vhosts | ssl | traffic
  let data = $state({ supported: true, nginx_bin: null, vhost_dir: null, vhosts: [], listening_ports: [], message: null });
  let traffic = $state(null);
  let certs = $state([]);
  let renewOut = $state('');
  let renewing = $state(false);
  let loading = $state(false);
  let toast = $state('');
  let errMsg = $state('');

  let domain = $state('');
  let upstreamPort = $state(3000);
  let websocket = $state(true);
  let securityHeaders = $state(true);
  let rateLimit = $state(false);
  let busy = $state(false);

  let sslDomain = $state('');
  let sslEmail = $state('');
  let sslBusy = $state(false);

  let editor = $state({ open: false, file: '', content: '', saving: false });

  export async function load() {
    loading = true;
    try {
      data = await apiFetch('/nginx/overview');
    } catch (e) {
      errMsg = e.message;
    } finally {
      loading = false;
    }
  }

  async function loadTraffic() {
    loading = true;
    try {
      traffic = await apiFetch('/nginx/traffic');
    } catch (e) {
      errMsg = e.message;
    } finally {
      loading = false;
    }
  }

  async function loadCerts() {
    loading = true;
    try {
      const res = await apiFetch('/nginx/ssl/certs');
      certs = res.certs || [];
    } catch (e) {
      errMsg = e.message;
    } finally {
      loading = false;
    }
  }

  async function renewAllSsl() {
    if (!confirm('Jalankan `certbot renew --non-interactive` dan reload Nginx?')) return;
    renewing = true;
    toast = '';
    errMsg = '';
    renewOut = '';
    try {
      const res = await apiFetch('/nginx/ssl/renew', { method: 'POST' });
      toast = 'Certbot renew selesai & Nginx di-reload.';
      renewOut = res.output || '';
      await loadCerts();
    } catch (e) {
      errMsg = e.message;
    } finally {
      renewing = false;
    }
  }

  function pickPort(p) {
    upstreamPort = p.port;
    if (!domain) {
      domain = `${p.process.replace(/[^a-zA-Z0-9-]/g, '').toLowerCase()}.example.com`;
    }
  }

  async function createProxy(e) {
    e.preventDefault();
    toast = '';
    errMsg = '';
    busy = true;
    try {
      const res = await apiFetch('/nginx/proxy', {
        method: 'POST',
        body: JSON.stringify({
          domain,
          upstream_port: Number(upstreamPort),
          websocket,
          security_headers: securityHeaders,
          rate_limit: rateLimit,
        }),
      });
      toast = res.message || 'Reverse proxy berhasil dibuat.';
      domain = '';
      await load();
    } catch (err) {
      errMsg = err.message;
    } finally {
      busy = false;
    }
  }

  async function requestSsl(e) {
    e.preventDefault();
    toast = '';
    errMsg = '';
    sslBusy = true;
    try {
      const res = await apiFetch('/nginx/ssl', {
        method: 'POST',
        body: JSON.stringify({ domain: sslDomain, email: sslEmail }),
      });
      toast = res.message || 'SSL berhasil diterbitkan.';
      await load();
    } catch (err) {
      errMsg = err.message;
    } finally {
      sslBusy = false;
    }
  }

  async function openVhostEditor(file) {
    errMsg = '';
    try {
      const res = await apiFetch(`/nginx/vhost/read?file=${encodeURIComponent(file)}`);
      editor = { open: true, file: res.file, content: res.content, saving: false };
    } catch (err) {
      errMsg = err.message;
    }
  }

  async function saveVhostEditor() {
    editor.saving = true;
    toast = '';
    errMsg = '';
    try {
      const res = await apiFetch('/nginx/vhost/save', {
        method: 'POST',
        body: JSON.stringify({ file: editor.file, content: editor.content }),
      });
      toast = res.message || 'Vhost disimpan & Nginx di-reload.';
      editor.open = false;
      await load();
    } catch (err) {
      errMsg = err.message;
    } finally {
      editor.saving = false;
    }
  }

  async function deleteVhost(file) {
    if (!confirm(`Yakin ingin menghapus vhost ${file} dan reload Nginx?`)) return;
    toast = '';
    errMsg = '';
    try {
      const res = await apiFetch('/nginx/vhost/delete', {
        method: 'POST',
        body: JSON.stringify({ file }),
      });
      toast = res.message || `Vhost ${file} dihapus.`;
      await load();
    } catch (err) {
      errMsg = err.message;
    }
  }

  async function banIp(ip) {
    if (!confirm(`Blokir permanen IP ${ip} di UFW Firewall?`)) return;
    toast = '';
    errMsg = '';
    try {
      const res = await apiFetch('/firewall/ban', {
        method: 'POST',
        body: JSON.stringify({ ip, reason: 'LEMBARA WAF Scanner' }),
      });
      toast = res.message || `IP ${ip} diblokir di UFW.`;
    } catch (err) {
      errMsg = err.message;
    }
  }

  onMount(() => { load(); loadCerts(); });
</script>

<div class="stack">
  <div class="subtabs">
    <button class="btn btn-sm {subTab === 'vhosts' ? 'btn-primary' : ''}" onclick={() => { subTab = 'vhosts'; load(); }}>
      Vhosts & Reverse Proxy ({data.vhosts?.length || 0})
    </button>
    <button class="btn btn-sm {subTab === 'ssl' ? 'btn-primary' : ''}" onclick={() => { subTab = 'ssl'; loadCerts(); }}>
      SSL Monitor ({certs.length})
    </button>
    <button class="btn btn-sm {subTab === 'traffic' ? 'btn-primary' : ''}" onclick={() => { subTab = 'traffic'; loadTraffic(); }}>
      Traffic & WAF Monitor
    </button>
  </div>

  {#if toast}<div class="alert-info">{toast}</div>{/if}
  {#if errMsg}<div class="alert-danger" style="white-space: pre-wrap;">{errMsg}</div>{/if}

  {#if subTab === 'vhosts'}
    <div class="grid-2">
      <div class="card">
        <div class="row-between" style="margin-bottom: 12px;">
          <h2 class="section-title" style="margin: 0;">1-Klik Reverse Proxy (Nginx)</h2>
          <button class="btn btn-sm" onclick={load} disabled={loading}>Refresh</button>
        </div>

        {#if data.listening_ports && data.listening_ports.length > 0}
          <div style="margin-bottom: 14px;">
            <div class="muted" style="font-size: 12px; margin-bottom: 6px;">
              Port Lokal Terdeteksi (klik untuk isi otomatis):
            </div>
            <div class="chips">
              {#each data.listening_ports as p}
                <button type="button" class="chip mono" onclick={() => pickPort(p)}>
                  :{p.port} <span class="muted">{p.process}</span>
                </button>
              {/each}
            </div>
          </div>
        {/if}

        <form class="stack" onsubmit={createProxy}>
          <label class="field">
            <span>Domain</span>
            <input class="input" placeholder="app.example.com" bind:value={domain} required />
          </label>
          <label class="field">
            <span>Upstream Local Port (127.0.0.1)</span>
            <input class="input mono" type="number" min="1" max="65535" bind:value={upstreamPort} required />
          </label>
          <div style="display: flex; gap: 14px; flex-wrap: wrap; font-size: 12.5px; color: var(--muted);">
            <label style="display: flex; align-items: center; gap: 6px; cursor: pointer;">
              <input type="checkbox" bind:checked={websocket} /> WebSocket
            </label>
            <label style="display: flex; align-items: center; gap: 6px; cursor: pointer;">
              <input type="checkbox" bind:checked={securityHeaders} /> Security Headers
            </label>
            <label style="display: flex; align-items: center; gap: 6px; cursor: pointer;">
              <input type="checkbox" bind:checked={rateLimit} /> Rate Limit
            </label>
          </div>
          <button class="btn btn-primary" type="submit" disabled={busy}>
            {busy ? 'Memvalidasi nginx -t...' : 'Buat Vhost & Reload Nginx'}
          </button>
        </form>
      </div>

      <div class="card">
        <h2 class="section-title">Auto SSL (Let's Encrypt)</h2>
        <p class="muted" style="font-size: 13px; margin-bottom: 14px;">
          Terbitkan sertifikat HTTPS otomatis untuk domain yang sudah diarahkan (A Record) ke IP VPS ini.
        </p>
        <form class="stack" onsubmit={requestSsl}>
          <label class="field">
            <span>Domain</span>
            <input class="input" placeholder="app.example.com" bind:value={sslDomain} required />
          </label>
          <label class="field">
            <span>Email Let's Encrypt</span>
            <input class="input" type="email" placeholder="admin@example.com" bind:value={sslEmail} required />
          </label>
          <button class="btn" type="submit" disabled={sslBusy}>
            {sslBusy ? 'Menerbitkan SSL...' : 'Terbitkan SSL Certbot'}
          </button>
        </form>
        {#if data.vhost_dir}
          <div class="muted mono" style="font-size: 11px; margin-top: 14px;">
            Nginx: {data.nginx_bin || '-'}<br />
            Vhost Dir: {data.vhost_dir}
          </div>
        {/if}
      </div>
    </div>

    <div class="card">
      <h2 class="section-title">Daftar Nginx Vhosts ({data.vhosts?.length || 0})</h2>
      {#if !data.supported}
        <div class="muted">{data.message}</div>
      {:else if !data.vhosts.length}
        <div class="muted">Belum ada vhost .conf ditemukan.</div>
      {:else}
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>File</th>
                <th>Domain</th>
                <th>Upstream / Proxy</th>
                <th>SSL</th>
                <th>Aksi</th>
              </tr>
            </thead>
            <tbody>
              {#each data.vhosts as v}
                <tr>
                  <td class="mono">{v.file}</td>
                  <td class="mono">{v.server_names.join(', ') || '-'}</td>
                  <td class="mono muted">{v.proxy_targets.join(', ') || 'Static / PHP'}</td>
                  <td>
                    <span class="badge {v.ssl_enabled ? 'badge-ok' : 'badge-warn'}">
                      {v.ssl_enabled ? 'HTTPS' : 'HTTP'}
                    </span>
                  </td>
                  <td>
                    <div style="display: flex; gap: 6px;">
                      <button class="btn btn-sm" onclick={() => openVhostEditor(v.file)}>Edit Conf</button>
                      <button class="btn btn-sm btn-danger" onclick={() => deleteVhost(v.file)}>Hapus</button>
                    </div>
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </div>
  {:else if subTab === 'ssl'}
    <div class="card">
      <div class="row-between" style="margin-bottom: 14px; flex-wrap: wrap; gap: 8px;">
        <div>
          <h2 class="section-title" style="margin: 0;">SSL Certificate Expiry Monitor ({certs.length})</h2>
          <div class="muted" style="font-size: 12px;">
            Memindai `/www/vhost/cert/` & `/etc/letsencrypt/live/` — diurutkan dari yang paling cepat kedaluwarsa
          </div>
        </div>
        <div style="display: flex; gap: 8px;">
          <button class="btn btn-primary btn-sm" disabled={renewing} onclick={renewAllSsl}>
            {renewing ? 'Memperpanjang...' : 'Renew All (Certbot)'}
          </button>
          <button class="btn btn-sm" onclick={loadCerts} disabled={loading}>Refresh</button>
        </div>
      </div>

      {#if renewOut}
        <pre class="renew-box mono">{renewOut}</pre>
      {/if}

      {#if !certs.length}
        <div class="muted">Belum ada sertifikat SSL ditemukan.</div>
      {:else}
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Domain</th>
                <th>Sisa Hari</th>
                <th>Status</th>
                <th>Kedaluwarsa (GMT)</th>
              </tr>
            </thead>
            <tbody>
              {#each certs as c}
                <tr>
                  <td class="mono" style="font-weight: 600;">{c.domain}</td>
                  <td class="mono">{c.days_left < 0 ? `Lewat ${Math.abs(c.days_left)} hari` : `${c.days_left} hari`}</td>
                  <td>
                    <span class="badge {c.status === 'ok' ? 'badge-ok' : c.status === 'warn' ? 'badge-warn' : 'badge-danger'}">
                      {c.status.toUpperCase()}
                    </span>
                  </td>
                  <td class="mono muted">{c.not_after}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </div>
  {:else if subTab === 'traffic'}
    <div class="card">
      <div class="row-between" style="margin-bottom: 14px;">
        <div>
          <h2 class="section-title" style="margin: 0;">Nginx Traffic & WAF Monitor</h2>
          <div class="muted" style="font-size: 12px;">
            {traffic?.log_source || 'Analisa access log Nginx & deteksi otomatis scanner (.env, wp-login, .git)'}
          </div>
        </div>
        <button class="btn btn-sm" onclick={loadTraffic} disabled={loading}>Refresh</button>
      </div>

      {#if !traffic}
        <div class="muted">Memuat analisa log Nginx...</div>
      {:else if !traffic.supported}
        <div class="muted">{traffic.message}</div>
      {:else}
        <div class="grid-4" style="margin-bottom: 16px;">
          <div class="mini-stat">
            <div class="muted" style="font-size: 11px;">TOTAL REQUESTS</div>
            <div class="mono" style="font-size: 22px; font-weight: 700;">{traffic.total_requests}</div>
          </div>
          <div class="mini-stat">
            <div class="muted" style="font-size: 11px;">2XX / 3XX OK</div>
            <div class="mono" style="font-size: 22px; font-weight: 700; color: var(--ok);">{traffic.status_2xx + traffic.status_3xx}</div>
          </div>
          <div class="mini-stat">
            <div class="muted" style="font-size: 11px;">4XX CLIENT ERR</div>
            <div class="mono" style="font-size: 22px; font-weight: 700; color: var(--warn);">{traffic.status_4xx}</div>
          </div>
          <div class="mini-stat">
            <div class="muted" style="font-size: 11px;">5XX SERVER ERR</div>
            <div class="mono" style="font-size: 22px; font-weight: 700; color: var(--danger);">{traffic.status_5xx}</div>
          </div>
        </div>

        <h3 class="section-title">Top Client IPs & 1-Klik Ban UFW</h3>
        <div class="table-wrap" style="margin-bottom: 18px;">
          <table>
            <thead>
              <tr>
                <th>Client IP</th>
                <th>Requests</th>
                <th>4xx/5xx</th>
                <th>Suspicious Hits</th>
                <th>Threat</th>
                <th>Aksi</th>
              </tr>
            </thead>
            <tbody>
              {#each traffic.top_ips as item}
                <tr>
                  <td class="mono">{item.ip}</td>
                  <td class="mono">{item.requests}</td>
                  <td class="mono muted">{item.errors_4xx_5xx}</td>
                  <td class="mono">{item.suspicious_hits}</td>
                  <td>
                    <span class="badge {item.threat_level === 'high' ? 'badge-danger' : item.threat_level === 'suspicious' ? 'badge-warn' : 'badge-ok'}">
                      {item.threat_level.toUpperCase()}
                    </span>
                  </td>
                  <td>
                    <button class="btn btn-sm btn-danger" onclick={() => banIp(item.ip)}>Ban UFW</button>
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>

        {#if traffic.recent_threats && traffic.recent_threats.length > 0}
          <h3 class="section-title">Aktivitas Scanner / WAF Mencurigakan</h3>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>IP</th>
                  <th>Method</th>
                  <th>Target Path</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {#each traffic.recent_threats as t}
                  <tr>
                    <td class="mono">{t.ip}</td>
                    <td class="mono muted">{t.method}</td>
                    <td class="mono" style="color: #f87171;">{t.path}</td>
                    <td class="mono">{t.status}</td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}
      {/if}
    </div>
  {/if}
</div>

{#if editor.open}
  <div class="modal-backdrop" role="presentation">
    <div class="card modal" role="dialog" aria-modal="true" tabindex="-1">
      <div class="row-between" style="margin-bottom: 10px;">
        <div class="mono" style="font-size: 13px;">Vhost Editor (auto nginx -t): {editor.file}</div>
        <div style="display: flex; gap: 8px;">
          <button class="btn btn-primary btn-sm" disabled={editor.saving} onclick={saveVhostEditor}>
            {editor.saving ? 'Validasi nginx -t...' : 'Simpan & Reload'}
          </button>
          <button class="btn btn-sm" onclick={() => (editor.open = false)}>Tutup</button>
        </div>
      </div>
      <textarea class="editor mono" bind:value={editor.content} spellcheck="false"></textarea>
    </div>
  </div>
{/if}

<style>
  .stack { display: flex; flex-direction: column; gap: 14px; }
  .subtabs { display: flex; gap: 8px; flex-wrap: wrap; }
  .grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 14px; }
  .grid-4 { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px; }
  .mini-stat { background: var(--surface-2); border: 1px solid var(--border); border-radius: 8px; padding: 12px; }
  .row-between { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .section-title { font-size: 14.5px; font-weight: 600; margin-bottom: 12px; }
  .field { display: flex; flex-direction: column; gap: 6px; font-size: 12.5px; color: var(--muted); }
  .muted { color: var(--muted); }
  .chips { display: flex; flex-wrap: wrap; gap: 6px; }
  .chip {
    background: var(--surface-2); border: 1px solid var(--border); color: var(--text);
    padding: 4px 9px; border-radius: 999px; font-size: 12px; cursor: pointer;
  }
  .chip:hover { border-color: var(--accent); }
  .alert-danger {
    padding: 9px 12px; border-radius: 7px; font-size: 12.5px;
    background: rgba(239, 68, 68, 0.1); border: 1px solid rgba(239, 68, 68, 0.3); color: #f87171;
  }
  .alert-info {
    padding: 9px 12px; border-radius: 7px; font-size: 12.5px;
    background: rgba(16, 185, 129, 0.1); border: 1px solid rgba(16, 185, 129, 0.3); color: #34d399;
  }
  .modal-backdrop {
    position: fixed; inset: 0; background: rgba(0, 0, 0, 0.78);
    display: flex; align-items: center; justify-content: center; padding: 18px; z-index: 60;
  }
  .modal { width: 100%; max-width: 920px; height: 80vh; display: flex; flex-direction: column; }
  .editor {
    flex: 1; width: 100%; background: #09090b; color: #e4e4e7;
    border: 1px solid var(--border); border-radius: 8px; padding: 12px;
    font-size: 12.5px; line-height: 1.5; resize: none; outline: none;
  }
  .renew-box {
    background: #09090b; border: 1px solid var(--border); border-radius: 8px;
    padding: 10px 12px; font-size: 12px; max-height: 200px; overflow: auto;
    white-space: pre-wrap; color: #d4d4d8; margin-bottom: 14px;
  }
</style>

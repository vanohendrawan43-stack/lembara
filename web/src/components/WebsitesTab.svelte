<script>
  import { onMount } from 'svelte';
  import { apiFetch } from '../lib/api.js';
  import CodeEditor from './CodeEditor.svelte';

  let subTab = $state('vhosts'); // vhosts | ssl | traffic
  let data = $state({ supported: true, nginx_bin: null, vhost_dir: null, vhosts: [], listening_ports: [], message: null });
  let phpVersions = $state([]);
  let traffic = $state(null);
  let certs = $state([]);
  let renewOut = $state('');
  let renewing = $state(false);
  let loading = $state(false);
  let toast = $state('');
  let errMsg = $state('');

  // 4-Type Create Website Wizard
  let showWizard = $state(false);
  let wizType = $state('proxy'); // proxy | spa | static | php
  let wizDomain = $state('');
  let wizHost = $state('127.0.0.1');
  let wizPort = $state(3000);
  let wizExtraUpstreams = $state('');
  let wizRoot = $state('');
  let wizPhpSocket = $state('');
  let wizRewrite = $state('none');
  let wizWebsocket = $state(true);
  let wizSecHeaders = $state(true);
  let wizGzip = $state(true);
  let wizRateLimit = $state(false);
  let wizMaxBody = $state(50);
  let wizTimeout = $state(120);
  let wizBusy = $state(false);

  // 5-Tab Manage Website Modal
  let manageOpen = $state(false);
  let manageTab = $state('general'); // general | rewrite | security | logs | raw
  let manageFile = $state('');
  let settings = $state(null);
  let savingSettings = $state(false);
  let basicAuthPass = $state('');
  let hotlinkInput = $state('');
  let newRedirFrom = $state('');
  let newRedirTo = $state('');
  let newRedirCode = $state(301);

  // Site SSL inside Manage modal
  let sslEmail = $state('');
  let sslBusy = $state(false);

  // Per-site Logs inside Manage modal
  let logKind = $state('access'); // access | error
  let logPath = $state('');
  let logContent = $state('');
  let logFilter = $state('');
  let loadingLogs = $state(false);

  // Raw Config CodeMirror 6 inside Manage modal
  let rawContent = $state('');
  let rawSaving = $state(false);

  let filteredLogLines = $derived.by(() => {
    if (!logContent) return '';
    if (!logFilter.trim()) return logContent;
    const q = logFilter.trim().toLowerCase();
    return logContent
      .split('\n')
      .filter((l) => l.toLowerCase().includes(q))
      .join('\n');
  });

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

  async function loadPhpVersions() {
    try {
      const res = await apiFetch('/nginx/php-versions');
      phpVersions = res.versions || [];
      if (phpVersions.length && !wizPhpSocket) {
        wizPhpSocket = phpVersions[0].socket_path;
      }
    } catch {
      phpVersions = [];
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

  function pickPort(p) {
    wizPort = p.port;
    if (!wizDomain) {
      wizDomain = `${p.process.replace(/[^a-zA-Z0-9-]/g, '').toLowerCase()}.example.com`;
    }
  }

  async function submitCreateSite(e) {
    e.preventDefault();
    toast = '';
    errMsg = '';
    wizBusy = true;
    try {
      const extras = wizExtraUpstreams
        .split(/[\n,]/)
        .map((s) => s.trim())
        .filter(Boolean);
      const selectedPhp = phpVersions.find((p) => p.socket_path === wizPhpSocket);
      const res = await apiFetch('/nginx/sites/create', {
        method: 'POST',
        body: JSON.stringify({
          domain: wizDomain.trim(),
          site_type: wizType,
          upstream_host: wizHost.trim() || '127.0.0.1',
          upstream_port: wizType === 'proxy' ? Number(wizPort) : null,
          extra_upstreams: wizType === 'proxy' ? extras : [],
          root_path: wizRoot.trim() || null,
          php_socket: wizType === 'php' ? wizPhpSocket || null : null,
          php_version: wizType === 'php' ? selectedPhp?.version || null : null,
          rewrite_preset: wizType === 'php' ? wizRewrite : 'none',
          websocket: wizWebsocket,
          security_headers: wizSecHeaders,
          gzip_enabled: wizGzip,
          rate_limit: wizRateLimit,
          client_max_body_mb: Number(wizMaxBody) || 50,
          proxy_read_timeout_secs: Number(wizTimeout) || 120,
        }),
      });
      toast = res.message || 'Website berhasil dibuat.';
      showWizard = false;
      wizDomain = '';
      wizExtraUpstreams = '';
      wizRoot = '';
      await load();
    } catch (err) {
      errMsg = err.message;
    } finally {
      wizBusy = false;
    }
  }

  async function openManageModal(file, initialTab = 'general') {
    errMsg = '';
    toast = '';
    manageFile = file;
    manageTab = initialTab;
    basicAuthPass = '';
    try {
      const [st, raw] = await Promise.all([
        apiFetch(`/nginx/sites/${encodeURIComponent(file)}/settings`),
        apiFetch(`/nginx/vhost/read?file=${encodeURIComponent(file)}`),
      ]);
      settings = st;
      hotlinkInput = (st.hotlink_domains || []).join(', ');
      rawContent = raw.content || '';
      manageOpen = true;
      if (initialTab === 'logs') {
        await loadSiteLogs();
      }
    } catch (err) {
      errMsg = err.message;
    }
  }

  function addRedirectRule() {
    if (!newRedirFrom.trim() || !newRedirTo.trim() || !settings) return;
    settings = {
      ...settings,
      redirects: [
        ...(settings.redirects || []),
        { from_path: newRedirFrom.trim(), to_url: newRedirTo.trim(), code: Number(newRedirCode) || 301 },
      ],
    };
    newRedirFrom = '';
    newRedirTo = '';
  }

  function removeRedirectRule(idx) {
    if (!settings) return;
    settings = {
      ...settings,
      redirects: settings.redirects.filter((_, i) => i !== idx),
    };
  }

  async function saveSettings(e) {
    if (e) e.preventDefault();
    if (!settings) return;
    savingSettings = true;
    toast = '';
    errMsg = '';
    try {
      const hotlinkDomains = hotlinkInput
        .split(/[\s,]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await apiFetch(`/nginx/sites/${encodeURIComponent(manageFile)}/settings`, {
        method: 'POST',
        body: JSON.stringify({
          site_type: settings.site_type,
          root_path: settings.root_path,
          upstream: settings.upstream,
          php_version: settings.php_version,
          rewrite_preset: settings.rewrite_preset,
          force_https: settings.force_https,
          gzip_enabled: settings.gzip_enabled,
          anti_hotlink: settings.anti_hotlink,
          hotlink_domains: hotlinkDomains,
          basic_auth_enabled: settings.basic_auth_enabled,
          basic_auth_user: settings.basic_auth_user || '',
          basic_auth_password: basicAuthPass,
          redirects: settings.redirects || [],
          client_max_body_mb: Number(settings.client_max_body_mb) || 50,
          proxy_read_timeout_secs: Number(settings.proxy_read_timeout_secs) || 120,
          websocket: settings.websocket,
          security_headers: settings.security_headers,
        }),
      });
      toast = res.message || 'Pengaturan website disimpan & Nginx di-reload.';
      basicAuthPass = '';
      const raw = await apiFetch(`/nginx/vhost/read?file=${encodeURIComponent(manageFile)}`);
      rawContent = raw.content || '';
      await load();
    } catch (err) {
      errMsg = err.message;
    } finally {
      savingSettings = false;
    }
  }

  async function saveRawConfig() {
    rawSaving = true;
    toast = '';
    errMsg = '';
    try {
      const res = await apiFetch('/nginx/vhost/save', {
        method: 'POST',
        body: JSON.stringify({ file: manageFile, content: rawContent }),
      });
      toast = res.message || 'Raw config disimpan & Nginx di-reload.';
      await load();
    } catch (err) {
      errMsg = err.message;
    } finally {
      rawSaving = false;
    }
  }

  async function loadSiteLogs(kind = logKind) {
    logKind = kind;
    loadingLogs = true;
    errMsg = '';
    try {
      const res = await apiFetch(
        `/nginx/sites/${encodeURIComponent(manageFile)}/logs?kind=${encodeURIComponent(kind)}&lines=200`
      );
      logPath = res.path || '';
      logContent = res.content || '';
    } catch (err) {
      errMsg = err.message;
    } finally {
      loadingLogs = false;
    }
  }

  async function issueSiteSsl(e) {
    e.preventDefault();
    if (!settings?.domain || !sslEmail.trim()) return;
    sslBusy = true;
    toast = '';
    errMsg = '';
    try {
      const res = await apiFetch('/nginx/ssl', {
        method: 'POST',
        body: JSON.stringify({ domain: settings.domain, email: sslEmail.trim() }),
      });
      toast = res.message || 'SSL berhasil diterbitkan.';
      await Promise.all([load(), loadCerts()]);
      const st = await apiFetch(`/nginx/sites/${encodeURIComponent(manageFile)}/settings`);
      settings = st;
    } catch (err) {
      errMsg = err.message;
    } finally {
      sslBusy = false;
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

  onMount(() => {
    load();
    loadCerts();
    loadPhpVersions();
  });
</script>

<div class="stack">
  <!-- Top Bar -->
  <div class="card top-bar">
    <div class="subtabs">
      <button
        type="button"
        class={['stab', subTab === 'vhosts' && 'active']}
        onclick={() => { subTab = 'vhosts'; load(); }}
      >
        Daftar Websites ({data.vhosts?.length || 0})
      </button>
      <button
        type="button"
        class={['stab', subTab === 'ssl' && 'active']}
        onclick={() => { subTab = 'ssl'; loadCerts(); }}
      >
        SSL Certificates ({certs.length})
      </button>
      <button
        type="button"
        class={['stab', subTab === 'traffic' && 'active']}
        onclick={() => { subTab = 'traffic'; loadTraffic(); }}
      >
        Traffic & WAF Monitor
      </button>
    </div>
    <div style="display: flex; gap: 8px;">
      <button class="btn btn-primary btn-sm" onclick={() => { showWizard = true; loadPhpVersions(); }}>
        + Buat Website
      </button>
      <button class="btn btn-sm" onclick={load} disabled={loading}>Refresh</button>
    </div>
  </div>

  {#if toast}<div class="alert-info">{toast}</div>{/if}
  {#if errMsg}<div class="alert-danger" style="white-space: pre-wrap;">{errMsg}</div>{/if}

  <!-- SUB-TAB 1: WEBSITES LIST -->
  {#if subTab === 'vhosts'}
    <div class="card">
      <div class="row-between" style="margin-bottom: 12px; flex-wrap: wrap;">
        <div>
          <h2 class="section-title" style="margin: 0;">Nginx Websites & Reverse Proxy</h2>
          {#if data.vhost_dir}
            <div class="muted mono" style="font-size: 11px; margin-top: 2px;">
              {data.nginx_bin || 'nginx'} · {data.vhost_dir}
            </div>
          {/if}
        </div>
      </div>

      {#if !data.supported}
        <div class="muted">{data.message}</div>
      {:else if !data.vhosts || !data.vhosts.length}
        <div class="muted">Belum ada vhost ditemukan. Klik <strong>+ Buat Website</strong> untuk memulai.</div>
      {:else}
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Domain</th>
                <th>File Vhost</th>
                <th>Target Upstream / Mode</th>
                <th>SSL</th>
                <th>Aksi</th>
              </tr>
            </thead>
            <tbody>
              {#each data.vhosts as v}
                <tr>
                  <td class="mono"><strong>{v.server_names?.join(', ') || v.file}</strong></td>
                  <td class="mono muted">{v.file}</td>
                  <td class="mono" style="font-size: 12px;">
                    {v.proxy_targets?.length ? v.proxy_targets.join(', ') : 'Static / SPA / PHP'}
                  </td>
                  <td>
                    <span class={['badge', v.ssl_enabled ? 'badge-ok' : 'badge-muted']}>
                      {v.ssl_enabled ? 'HTTPS' : 'HTTP'}
                    </span>
                  </td>
                  <td>
                    <div style="display: flex; gap: 5px; flex-wrap: wrap;">
                      <button class="btn btn-primary btn-sm" onclick={() => openManageModal(v.file, 'general')}>
                        Kelola
                      </button>
                      <button class="btn btn-sm" onclick={() => openManageModal(v.file, 'security')}>
                        SSL
                      </button>
                      <button class="btn btn-sm" onclick={() => openManageModal(v.file, 'logs')}>
                        Logs
                      </button>
                      <button class="btn btn-sm btn-danger" onclick={() => deleteVhost(v.file)}>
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

  <!-- SUB-TAB 2: SSL CERTIFICATES -->
  {:else if subTab === 'ssl'}
    <div class="card">
      <div class="row-between" style="margin-bottom: 12px; flex-wrap: wrap;">
        <h2 class="section-title" style="margin: 0;">SSL Expiry Monitor (Let's Encrypt)</h2>
        <div style="display: flex; gap: 8px;">
          <button class="btn btn-primary btn-sm" onclick={renewAllSsl} disabled={renewing}>
            {renewing ? 'Memperpanjang...' : 'Renew Semua SSL'}
          </button>
          <button class="btn btn-sm" onclick={loadCerts} disabled={loading}>Refresh</button>
        </div>
      </div>

      {#if renewOut}
        <pre class="log-box mono" style="margin-bottom: 12px;">{renewOut}</pre>
      {/if}

      {#if !certs.length}
        <div class="muted">Belum ada sertifikat Let's Encrypt terdeteksi di `/etc/letsencrypt/live/`.</div>
      {:else}
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Domain</th>
                <th>Kedaluwarsa</th>
                <th>Sisa Hari</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {#each certs as c}
                <tr>
                  <td class="mono">{c.domain}</td>
                  <td class="mono muted">{c.not_after}</td>
                  <td class="mono">{c.days_left} hari</td>
                  <td>
                    <span class={['badge', c.status === 'ok' ? 'badge-ok' : c.status === 'warn' ? 'badge-warn' : 'badge-danger']}>
                      {c.status.toUpperCase()}
                    </span>
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </div>

  <!-- SUB-TAB 3: TRAFFIC & WAF MONITOR -->
  {:else if subTab === 'traffic'}
    <div class="card">
      <div class="row-between" style="margin-bottom: 12px;">
        <h2 class="section-title" style="margin: 0;">Traffic & Threat Monitor (Nginx Access Log)</h2>
        <button class="btn btn-sm" onclick={loadTraffic} disabled={loading}>Refresh</button>
      </div>
      {#if !traffic}
        <div class="muted">Memuat analisis trafik...</div>
      {:else if !traffic.supported}
        <div class="muted">{traffic.message}</div>
      {:else}
        <div class="kpi-row">
          <div class="kpi"><span class="muted">Total Req</span><strong class="mono">{traffic.total_requests}</strong></div>
          <div class="kpi"><span class="muted">2xx</span><strong class="mono" style="color: #34d399;">{traffic.status_2xx}</strong></div>
          <div class="kpi"><span class="muted">3xx</span><strong class="mono">{traffic.status_3xx}</strong></div>
          <div class="kpi"><span class="muted">4xx</span><strong class="mono" style="color: #fbbf24;">{traffic.status_4xx}</strong></div>
          <div class="kpi"><span class="muted">5xx</span><strong class="mono" style="color: #f87171;">{traffic.status_5xx}</strong></div>
        </div>

        {#if traffic.top_ips?.length}
          <h3 class="sub-h" style="margin-top: 14px;">Top IP Pengunjung</h3>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>IP</th>
                  <th>Requests</th>
                  <th>4xx/5xx</th>
                  <th>Suspicious</th>
                  <th>Level</th>
                  <th>Aksi</th>
                </tr>
              </thead>
              <tbody>
                {#each traffic.top_ips as row}
                  <tr>
                    <td class="mono">{row.ip}</td>
                    <td class="mono">{row.requests}</td>
                    <td class="mono muted">{row.errors_4xx_5xx}</td>
                    <td class="mono">{row.suspicious_hits}</td>
                    <td>
                      <span class={['badge', row.threat_level === 'high' ? 'badge-danger' : row.threat_level === 'suspicious' ? 'badge-warn' : 'badge-ok']}>
                        {row.threat_level}
                      </span>
                    </td>
                    <td>
                      <button class="btn btn-sm btn-danger" onclick={() => banIp(row.ip)}>Ban UFW</button>
                    </td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}

        {#if traffic.recent_threats?.length}
          <h3 class="sub-h" style="margin-top: 14px;">Aktivitas Mencurigakan Terbaru</h3>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>IP</th>
                  <th>Method</th>
                  <th>Path</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {#each traffic.recent_threats as t}
                  <tr>
                    <td class="mono">{t.ip}</td>
                    <td class="mono muted">{t.method}</td>
                    <td class="mono" style="font-size: 12px; word-break: break-all;">{t.path}</td>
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

<!-- 4-TYPE CREATE WEBSITE WIZARD MODAL -->
{#if showWizard}
  <div class="modal-backdrop" role="presentation">
    <div class="card wizard-modal" role="dialog" aria-modal="true">
      <div class="row-between" style="margin-bottom: 12px;">
        <h3 style="margin: 0; font-size: 15px;">Buat Website Baru</h3>
        <button class="btn btn-sm" onclick={() => { showWizard = false; }}>Tutup</button>
      </div>

      <!-- 4-Type Selector -->
      <div class="type-grid">
        <button type="button" class={['type-card', wizType === 'proxy' && 'active']} onclick={() => { wizType = 'proxy'; }}>
          <strong>Reverse Proxy</strong>
          <span class="muted">Node.js / Go / Rust</span>
        </button>
        <button type="button" class={['type-card', wizType === 'spa' && 'active']} onclick={() => { wizType = 'spa'; }}>
          <strong>SPA App</strong>
          <span class="muted">React / Vue / Svelte</span>
        </button>
        <button type="button" class={['type-card', wizType === 'static' && 'active']} onclick={() => { wizType = 'static'; }}>
          <strong>Static HTML</strong>
          <span class="muted">Landing / Assets</span>
        </button>
        <button type="button" class={['type-card', wizType === 'php' && 'active']} onclick={() => { wizType = 'php'; }}>
          <strong>PHP-FPM</strong>
          <span class="muted">Laravel / WordPress</span>
        </button>
      </div>

      <form class="stack" onsubmit={submitCreateSite}>
        <label class="field">
          <span>Domain</span>
          <input class="input mono" placeholder="app.example.com" bind:value={wizDomain} required />
        </label>

        {#if wizType === 'proxy'}
          {#if data.listening_ports?.length}
            <div>
              <div class="muted" style="font-size: 11.5px; margin-bottom: 5px;">
                Listening Ports Aktif (1-klik isi otomatis):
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

          <div class="grid-2">
            <label class="field">
              <span>Upstream Host</span>
              <input class="input mono" bind:value={wizHost} placeholder="127.0.0.1" />
            </label>
            <label class="field">
              <span>Upstream Port</span>
              <input class="input mono" type="number" min="1" max="65535" bind:value={wizPort} required />
            </label>
          </div>

          <label class="field">
            <span>Extra Upstreams (opsional — pisahkan koma/baris untuk Load Balancing)</span>
            <input class="input mono" bind:value={wizExtraUpstreams} placeholder="127.0.0.1:3001, 127.0.0.1:3002" />
          </label>
        {:else}
          <label class="field">
            <span>Root Directory (kosongkan untuk otomatis `/www/wwwroot/{wizDomain || 'domain'}`)</span>
            <input class="input mono" bind:value={wizRoot} placeholder="/www/wwwroot/example.com" />
          </label>
        {/if}

        {#if wizType === 'php'}
          <div class="grid-2">
            <label class="field">
              <span>PHP-FPM Socket</span>
              {#if phpVersions.length}
                <select class="input mono" bind:value={wizPhpSocket}>
                  {#each phpVersions as pv}
                    <option value={pv.socket_path}>PHP {pv.version} ({pv.socket_path})</option>
                  {/each}
                </select>
              {:else}
                <input class="input mono" bind:value={wizPhpSocket} placeholder="/run/php/php8.3-fpm.sock" />
              {/if}
            </label>
            <label class="field">
              <span>URL Rewrite Preset</span>
              <select class="input" bind:value={wizRewrite}>
                <option value="none">Default (Standard)</option>
                <option value="laravel">Laravel</option>
                <option value="wordpress">WordPress</option>
                <option value="codeigniter">CodeIgniter</option>
                <option value="thinkphp">ThinkPHP</option>
                <option value="spa">SPA Fallback</option>
              </select>
            </label>
          </div>
        {/if}

        <div class="grid-2">
          <label class="field">
            <span>Max Upload (MB)</span>
            <input class="input mono" type="number" min="1" max="2048" bind:value={wizMaxBody} />
          </label>
          <label class="field">
            <span>Read Timeout (detik)</span>
            <input class="input mono" type="number" min="5" max="3600" bind:value={wizTimeout} />
          </label>
        </div>

        <div class="checks-row">
          {#if wizType === 'proxy'}
            <label class="chk"><input type="checkbox" bind:checked={wizWebsocket} /> WebSocket</label>
            <label class="chk"><input type="checkbox" bind:checked={wizRateLimit} /> Rate Limit</label>
          {/if}
          <label class="chk"><input type="checkbox" bind:checked={wizGzip} /> Gzip</label>
          <label class="chk"><input type="checkbox" bind:checked={wizSecHeaders} /> Security Headers</label>
        </div>

        <div style="display: flex; justify-content: flex-end; gap: 8px;">
          <button class="btn" type="button" onclick={() => { showWizard = false; }}>Batal</button>
          <button class="btn btn-primary" type="submit" disabled={wizBusy}>
            {wizBusy ? 'Memvalidasi nginx -t...' : 'Buat Website & Reload Nginx'}
          </button>
        </div>
      </form>
    </div>
  </div>
{/if}

<!-- 5-TAB SITE SETTINGS MODAL -->
{#if manageOpen && settings}
  <div class="modal-backdrop" role="presentation">
    <div class="card manage-modal" role="dialog" aria-modal="true">
      <div class="row-between" style="border-bottom: 1px solid var(--border); padding-bottom: 10px; margin-bottom: 12px; flex-wrap: wrap;">
        <div>
          <strong class="mono" style="font-size: 14px;">{settings.domain}</strong>
          <span class="muted mono" style="font-size: 11.5px; margin-left: 8px;">({manageFile})</span>
        </div>
        <button class="btn btn-sm" onclick={() => { manageOpen = false; }}>Tutup</button>
      </div>

      <!-- 5 Tabs -->
      <div class="subtabs" style="margin-bottom: 12px;">
        <button type="button" class={['stab', manageTab === 'general' && 'active']} onclick={() => { manageTab = 'general'; }}>
          Umum & Upstream
        </button>
        <button type="button" class={['stab', manageTab === 'rewrite' && 'active']} onclick={() => { manageTab = 'rewrite'; }}>
          Rewrite & Redirect
        </button>
        <button type="button" class={['stab', manageTab === 'security' && 'active']} onclick={() => { manageTab = 'security'; }}>
          SSL & Keamanan
        </button>
        <button type="button" class={['stab', manageTab === 'logs' && 'active']} onclick={() => { manageTab = 'logs'; loadSiteLogs(); }}>
          Logs
        </button>
        <button type="button" class={['stab', manageTab === 'raw' && 'active']} onclick={() => { manageTab = 'raw'; }}>
          Raw Config
        </button>
      </div>

      <!-- TAB 1: GENERAL -->
      {#if manageTab === 'general'}
        <form class="stack" onsubmit={saveSettings}>
          <div class="grid-2">
            <label class="field">
              <span>Tipe Situs</span>
              <select class="input" bind:value={settings.site_type}>
                <option value="proxy">Reverse Proxy (Node/Go/Rust)</option>
                <option value="spa">SPA (React/Vue/Svelte)</option>
                <option value="static">Static HTML</option>
                <option value="php">PHP-FPM</option>
              </select>
            </label>
            <label class="field">
              <span>{settings.site_type === 'proxy' ? 'Upstream Target' : 'Root Path'}</span>
              {#if settings.site_type === 'proxy'}
                <input class="input mono" bind:value={settings.upstream} placeholder="127.0.0.1:3000" />
              {:else}
                <input class="input mono" bind:value={settings.root_path} placeholder="/www/wwwroot/site" />
              {/if}
            </label>
          </div>

          <div class="grid-2">
            <label class="field">
              <span>Client Max Body Size (MB)</span>
              <input class="input mono" type="number" min="1" max="2048" bind:value={settings.client_max_body_mb} />
            </label>
            <label class="field">
              <span>Proxy Read Timeout (detik)</span>
              <input class="input mono" type="number" min="5" max="3600" bind:value={settings.proxy_read_timeout_secs} />
            </label>
          </div>

          <div class="checks-row">
            <label class="chk"><input type="checkbox" bind:checked={settings.gzip_enabled} /> Gzip Compression</label>
            <label class="chk"><input type="checkbox" bind:checked={settings.websocket} /> WebSocket Support</label>
            <label class="chk"><input type="checkbox" bind:checked={settings.security_headers} /> Security Headers</label>
          </div>

          <div style="display: flex; justify-content: flex-end;">
            <button class="btn btn-primary" type="submit" disabled={savingSettings}>
              {savingSettings ? 'Menyimpan...' : 'Simpan & Validasi Nginx'}
            </button>
          </div>
        </form>

      <!-- TAB 2: REWRITE & REDIRECT -->
      {:else if manageTab === 'rewrite'}
        <div class="stack">
          <label class="field">
            <span>URL Rewrite Preset</span>
            <select class="input" bind:value={settings.rewrite_preset}>
              <option value="none">Tidak ada (Manual)</option>
              <option value="wordpress">WordPress</option>
              <option value="laravel">Laravel</option>
              <option value="codeigniter">CodeIgniter</option>
              <option value="thinkphp">ThinkPHP</option>
              <option value="spa">SPA (History API Fallback)</option>
            </select>
          </label>

          <div>
            <h4 class="sub-h">Aturan Redirect (301 / 302)</h4>
            {#if settings.redirects?.length}
              <div class="table-wrap" style="margin-bottom: 10px;">
                <table>
                  <thead>
                    <tr>
                      <th>Kode</th>
                      <th>Dari Path</th>
                      <th>Tujuan URL</th>
                      <th></th>
                    </tr>
                  </thead>
                  <tbody>
                    {#each settings.redirects as r, idx}
                      <tr>
                        <td class="mono">{r.code}</td>
                        <td class="mono">{r.from_path}</td>
                        <td class="mono">{r.to_url}</td>
                        <td><button class="btn btn-sm btn-danger" type="button" onclick={() => removeRedirectRule(idx)}>×</button></td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
              </div>
            {/if}

            <div class="inline-form">
              <select class="input mono" style="max-width: 90px;" bind:value={newRedirCode}>
                <option value={301}>301</option>
                <option value={302}>302</option>
              </select>
              <input class="input mono" placeholder="/path-lama" bind:value={newRedirFrom} />
              <input class="input mono" placeholder="https://example.com/baru atau /baru" bind:value={newRedirTo} />
              <button class="btn btn-sm" type="button" onclick={addRedirectRule}>+ Tambah</button>
            </div>
          </div>

          <div style="display: flex; justify-content: flex-end;">
            <button class="btn btn-primary" onclick={saveSettings} disabled={savingSettings}>
              {savingSettings ? 'Menyimpan...' : 'Terapkan Rewrite & Redirect'}
            </button>
          </div>
        </div>

      <!-- TAB 3: SSL & SECURITY -->
      {:else if manageTab === 'security'}
        <div class="stack">
          <div class="sec-box">
            <div class="row-between" style="margin-bottom: 8px;">
              <strong>Sertifikat SSL (Let's Encrypt)</strong>
              <span class={['badge', settings.ssl_enabled ? 'badge-ok' : 'badge-muted']}>
                {settings.ssl_enabled ? 'HTTPS Aktif' : 'Belum HTTPS'}
              </span>
            </div>
            <form class="inline-form" onsubmit={issueSiteSsl}>
              <input class="input" type="email" placeholder="admin@example.com (email Let's Encrypt)" bind:value={sslEmail} required />
              <button class="btn btn-primary btn-sm" type="submit" disabled={sslBusy}>
                {sslBusy ? 'Menerbitkan...' : 'Terbitkan SSL'}
              </button>
            </form>
            <label class="chk" style="margin-top: 10px;">
              <input type="checkbox" bind:checked={settings.force_https} disabled={!settings.ssl_enabled} />
              <span>Force HTTPS (redirect otomatis HTTP → HTTPS 301)</span>
            </label>
          </div>

          <div class="sec-box">
            <label class="chk" style="margin-bottom: 8px;">
              <input type="checkbox" bind:checked={settings.basic_auth_enabled} />
              <strong>Basic Auth (Password Protect Situs)</strong>
            </label>
            {#if settings.basic_auth_enabled}
              <div class="grid-2">
                <input class="input mono" placeholder="Username Basic Auth" bind:value={settings.basic_auth_user} />
                <input class="input mono" type="password" placeholder="Password baru (kosongkan jika sudah diset)" bind:value={basicAuthPass} />
              </div>
            {/if}
          </div>

          <div class="sec-box">
            <label class="chk" style="margin-bottom: 8px;">
              <input type="checkbox" bind:checked={settings.anti_hotlink} />
              <strong>Anti-Hotlink Protection (Blokir Referer Asing)</strong>
            </label>
            {#if settings.anti_hotlink}
              <input class="input mono" placeholder="Domain whitelist tambahan (pisahkan koma, mis. cdn.example.com)" bind:value={hotlinkInput} />
            {/if}
          </div>

          <div style="display: flex; justify-content: flex-end;">
            <button class="btn btn-primary" onclick={saveSettings} disabled={savingSettings}>
              {savingSettings ? 'Menyimpan...' : 'Simpan Pengaturan Keamanan'}
            </button>
          </div>
        </div>

      <!-- TAB 4: PER-SITE LOGS -->
      {:else if manageTab === 'logs'}
        <div class="stack" style="flex: 1; min-height: 0;">
          <div class="row-between" style="flex-wrap: wrap;">
            <div style="display: flex; gap: 6px;">
              <button class={['btn btn-sm', logKind === 'access' && 'btn-primary']} onclick={() => loadSiteLogs('access')}>
                Access Log
              </button>
              <button class={['btn btn-sm', logKind === 'error' && 'btn-primary']} onclick={() => loadSiteLogs('error')}>
                Error Log
              </button>
            </div>
            <div style="display: flex; gap: 6px; flex: 1; max-width: 340px;">
              <input class="input" placeholder="Filter baris log..." bind:value={logFilter} />
              <button class="btn btn-sm" onclick={() => loadSiteLogs(logKind)} disabled={loadingLogs}>Refresh</button>
            </div>
          </div>
          {#if logPath}
            <div class="muted mono" style="font-size: 11px;">Sumber: {logPath}</div>
          {/if}
          <pre class="log-box mono" style="flex: 1; min-height: 300px;">{loadingLogs ? 'Memuat log...' : (filteredLogLines || '(log kosong)')}</pre>
        </div>

      <!-- TAB 5: RAW CONFIG (CODEMIRROR 6) -->
      {:else if manageTab === 'raw'}
        <div class="stack" style="flex: 1; min-height: 0;">
          <div class="row-between">
            <span class="muted" style="font-size: 12px;">
              Edit langsung vhost Nginx. Validasi <code>nginx -t</code> + auto-rollback otomatis saat disimpan.
            </span>
            <button class="btn btn-primary btn-sm" onclick={saveRawConfig} disabled={rawSaving}>
              {rawSaving ? 'Menyimpan...' : 'Simpan & Reload (Ctrl+S)'}
            </button>
          </div>
          <div style="flex: 1; min-height: 340px;">
            <CodeEditor
              value={rawContent}
              filename={manageFile}
              onchange={(v) => { rawContent = v; }}
              onsave={saveRawConfig}
            />
          </div>
        </div>
      {/if}
    </div>
  </div>
{/if}

<style>
  .stack { display: flex; flex-direction: column; gap: 12px; }
  .top-bar { display: flex; justify-content: space-between; align-items: center; gap: 10px; padding: 10px 14px; flex-wrap: wrap; }
  .subtabs { display: flex; gap: 6px; flex-wrap: wrap; }
  .stab {
    padding: 6px 12px; border-radius: 6px; font-size: 12.5px; font-weight: 500;
    background: transparent; color: var(--muted); border: 1px solid transparent; cursor: pointer;
  }
  .stab:hover { color: var(--text); background: rgba(255, 255, 255, 0.04); }
  .stab.active { color: var(--code-text); background: #1e1e24; border-color: var(--border-strong); }

  .row-between { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .section-title { font-size: 14.5px; font-weight: 600; }
  .sub-h { font-size: 13px; font-weight: 600; margin-bottom: 8px; }
  .muted { color: var(--muted); }
  .field { display: flex; flex-direction: column; gap: 5px; font-size: 12px; color: var(--muted); }
  .grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 10px; }
  .checks-row { display: flex; gap: 14px; flex-wrap: wrap; }
  .chk { display: inline-flex; align-items: center; gap: 6px; font-size: 12.5px; color: var(--text); cursor: pointer; }
  .inline-form { display: flex; gap: 6px; flex-wrap: wrap; align-items: center; }
  .inline-form .input { flex: 1; min-width: 140px; }

  .type-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(135px, 1fr)); gap: 8px; margin-bottom: 14px; }
  .type-card {
    display: flex; flex-direction: column; gap: 3px; text-align: left;
    padding: 10px 12px; border-radius: 8px; background: var(--code-bg);
    border: 1px solid var(--border); color: var(--text); cursor: pointer; font-size: 12.5px;
  }
  .type-card span { font-size: 11px; }
  .type-card.active { border-color: #10b981; background: rgba(16, 185, 129, 0.1); }

  .chips { display: flex; gap: 6px; flex-wrap: wrap; }
  .chip {
    background: var(--code-bg); border: 1px solid var(--border-strong); color: var(--text);
    border-radius: 6px; padding: 4px 8px; font-size: 11.5px; cursor: pointer;
  }
  .chip:hover { border-color: #10b981; }

  .kpi-row { display: grid; grid-template-columns: repeat(auto-fit, minmax(110px, 1fr)); gap: 8px; }
  .kpi { background: var(--code-bg); border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; display: flex; flex-direction: column; gap: 4px; font-size: 12px; }
  .kpi strong { font-size: 18px; }

  .sec-box { border: 1px solid var(--border); border-radius: 8px; padding: 12px; background: rgba(255, 255, 255, 0.015); }
  .log-box {
    background: var(--code-bg); border: 1px solid var(--border-strong); border-radius: 7px;
    padding: 10px; font-size: 11.5px; overflow: auto; max-height: 420px; white-space: pre-wrap; color: var(--code-text);
  }

  .modal-backdrop {
    position: fixed; inset: 0; background: rgba(0, 0, 0, 0.78);
    display: flex; align-items: center; justify-content: center; padding: 16px; z-index: 80;
  }
  .wizard-modal { width: 100%; max-width: 640px; max-height: 90vh; overflow-y: auto; }
  .manage-modal { width: 100%; max-width: 960px; max-height: 88vh; display: flex; flex-direction: column; overflow-y: auto; }

  .alert-danger {
    padding: 9px 12px; border-radius: 7px; font-size: 12.5px;
    background: rgba(239, 68, 68, 0.1); border: 1px solid rgba(239, 68, 68, 0.3); color: #f87171;
  }
  .alert-info {
    padding: 9px 12px; border-radius: 7px; font-size: 12.5px;
    background: rgba(16, 185, 129, 0.1); border: 1px solid rgba(16, 185, 129, 0.3); color: #34d399;
  }
</style>

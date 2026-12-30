<script>
  import { onMount } from 'svelte';
  import { apiFetch, copyToClipboard } from '../lib/api.js';

  let subTab = $state('ufw'); // ufw | waf | fail2ban | tamper
  let toast = $state('');
  let errMsg = $state('');
  let busy = $state('');

  // --- 1. UFW ---
  let data = $state({ supported: true, active: false, rules: [], message: null });
  let action = $state('allow');
  let port = $state('8443/tcp');
  let fromIp = $state('');
  let comment = $state('');

  // --- 2. Nginx WAF Pro ---
  let waf = $state({
    enabled: false,
    cc_rate_limit: true,
    rate_per_sec: 20,
    burst: 40,
    block_sqli_xss: true,
    block_bad_bots: true,
    block_sensitive_paths: true,
  });
  let wafBlacklistText = $state('');
  let wafWhitelistText = $state('');
  let wafHttpSnippet = $state('');
  let wafServerSnippet = $state('');
  let wafIncludeDirective = $state('include /etc/nginx/lembara-waf-rules.conf;');

  // --- 3. Fail2Ban IPS ---
  let f2b = $state({ supported: true, running: false, jails: [], message: null });

  // --- 4. Tamper-Proof (Anti-Deface) ---
  let tamperRules = $state([]);
  let siteDirs = $state([]);
  let tamperPath = $state('/www/wwwroot/');
  let tamperWhitelist = $state('uploads,storage,cache,tmp');
  let tamperLockNow = $state(true);

  export async function load() {
    errMsg = '';
    try {
      data = await apiFetch('/firewall/overview');
    } catch (e) {
      errMsg = e.message;
    }
  }

  async function loadWaf() {
    errMsg = '';
    try {
      const res = await apiFetch('/security/waf');
      const c = res.config || {};
      waf = {
        enabled: !!c.enabled,
        cc_rate_limit: c.cc_rate_limit ?? true,
        rate_per_sec: c.rate_per_sec ?? 20,
        burst: c.burst ?? 40,
        block_sqli_xss: c.block_sqli_xss ?? true,
        block_bad_bots: c.block_bad_bots ?? true,
        block_sensitive_paths: c.block_sensitive_paths ?? true,
      };
      wafBlacklistText = (c.ip_blacklist || []).join('\n');
      wafWhitelistText = (c.ip_whitelist || []).join('\n');
      wafHttpSnippet = res.http_snippet || '';
      wafServerSnippet = res.server_snippet || '';
      wafIncludeDirective = res.include_directive || 'include /etc/nginx/lembara-waf-rules.conf;';
    } catch (e) {
      errMsg = e.message;
    }
  }

  async function saveWaf(e) {
    e.preventDefault();
    toast = '';
    errMsg = '';
    busy = 'waf';
    try {
      const payload = {
        ...waf,
        rate_per_sec: Number(waf.rate_per_sec) || 20,
        burst: Number(waf.burst) || 40,
        ip_blacklist: wafBlacklistText.split(/\r?\n/).map((s) => s.trim()).filter(Boolean),
        ip_whitelist: wafWhitelistText.split(/\r?\n/).map((s) => s.trim()).filter(Boolean),
      };
      const res = await apiFetch('/security/waf', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      wafHttpSnippet = res.waf?.http_snippet || '';
      wafServerSnippet = res.waf?.server_snippet || '';
      toast = 'Konfigurasi Active Nginx WAF Pro disimpan & divalidasi (nginx -t OK).';
    } catch (err) {
      errMsg = err.message;
    } finally {
      busy = '';
    }
  }

  async function loadFail2Ban() {
    errMsg = '';
    try {
      f2b = await apiFetch('/security/fail2ban');
    } catch (e) {
      errMsg = e.message;
    }
  }

  async function applyFail2BanPreset() {
    if (!confirm('Pasang preset proteksi Fail2Ban untuk SSH (maxretry=5, bantime=1h) & Nginx HTTP Auth?')) return;
    toast = '';
    errMsg = '';
    busy = 'f2b-preset';
    try {
      const res = await apiFetch('/security/fail2ban/preset', {
        method: 'POST',
        body: JSON.stringify({ preset: 'ssh_nginx' }),
      });
      toast = res.message || 'Preset Fail2Ban diterapkan.';
      await loadFail2Ban();
    } catch (err) {
      errMsg = err.message;
    } finally {
      busy = '';
    }
  }

  async function unbanIp(jail, ip) {
    toast = '';
    errMsg = '';
    busy = `unban:${jail}:${ip}`;
    try {
      const res = await apiFetch('/security/fail2ban/unban', {
        method: 'POST',
        body: JSON.stringify({ jail, ip }),
      });
      toast = res.message || `IP ${ip} di-unban.`;
      await loadFail2Ban();
    } catch (err) {
      errMsg = err.message;
    } finally {
      busy = '';
    }
  }

  async function loadTamper() {
    errMsg = '';
    try {
      const [rulesRes, tgtRes] = await Promise.all([
        apiFetch('/security/tamper'),
        apiFetch('/cron/targets').catch(() => ({ site_dirs: [] })),
      ]);
      tamperRules = rulesRes.rules || [];
      siteDirs = tgtRes.site_dirs || [];
      if (siteDirs.length && tamperPath === '/www/wwwroot/') {
        tamperPath = siteDirs[0];
      }
    } catch (e) {
      errMsg = e.message;
    }
  }

  async function saveTamperRule(e) {
    e.preventDefault();
    toast = '';
    errMsg = '';
    busy = 'tamper-add';
    try {
      const res = await apiFetch('/security/tamper', {
        method: 'POST',
        body: JSON.stringify({
          root_path: tamperPath.trim(),
          whitelist_subdirs: tamperWhitelist.trim(),
          lock: tamperLockNow,
        }),
      });
      toast = res.message || 'Aturan Tamper-Proof diterapkan.';
      await loadTamper();
    } catch (err) {
      errMsg = err.message;
    } finally {
      busy = '';
    }
  }

  async function toggleTamper(rule) {
    const nextLock = !rule.locked;
    toast = '';
    errMsg = '';
    busy = `tamper-toggle:${rule.id}`;
    try {
      const res = await apiFetch(`/security/tamper/${rule.id}/toggle`, {
        method: 'POST',
        body: JSON.stringify({ lock: nextLock }),
      });
      toast = res.message || (nextLock ? 'Direktori dikunci.' : 'Kunci dibuka.');
      await loadTamper();
    } catch (err) {
      errMsg = err.message;
    } finally {
      busy = '';
    }
  }

  async function deleteTamper(rule) {
    if (!confirm(`Lepas kunci immutable (-i) dan hapus aturan Tamper-Proof untuk "${rule.root_path}"?`)) return;
    toast = '';
    errMsg = '';
    busy = `tamper-del:${rule.id}`;
    try {
      const res = await apiFetch(`/security/tamper/${rule.id}/delete`, { method: 'POST' });
      toast = res.message || 'Aturan dihapus.';
      await loadTamper();
    } catch (err) {
      errMsg = err.message;
    } finally {
      busy = '';
    }
  }

  async function addRule(e) {
    e.preventDefault();
    toast = '';
    errMsg = '';
    busy = 'ufw-add';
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
      busy = '';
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

  function switchTab(t) {
    subTab = t;
    toast = '';
    errMsg = '';
    if (t === 'ufw') load();
    else if (t === 'waf') loadWaf();
    else if (t === 'fail2ban') loadFail2Ban();
    else if (t === 'tamper') loadTamper();
  }

  async function copyDirective() {
    const ok = await copyToClipboard(wafIncludeDirective);
    toast = ok ? 'Directive include WAF disalin ke clipboard.' : 'Gagal menyalin directive.';
  }

  onMount(() => { load(); });
</script>

<div class="stack">
  <!-- Sub-Tab Switcher -->
  <div class="card top-bar">
    <div class="view-tabs">
      <button class={['vtab', subTab === 'ufw' && 'active']} onclick={() => switchTab('ufw')}>
        UFW Rules
      </button>
      <button class={['vtab', subTab === 'waf' && 'active']} onclick={() => switchTab('waf')}>
        Nginx WAF Pro
      </button>
      <button class={['vtab', subTab === 'fail2ban' && 'active']} onclick={() => switchTab('fail2ban')}>
        Fail2Ban IPS
      </button>
      <button class={['vtab', subTab === 'tamper' && 'active']} onclick={() => switchTab('tamper')}>
        Tamper-Proof (Anti-Deface)
      </button>
    </div>
  </div>

  {#if toast}<div class="alert-info">{toast}</div>{/if}
  {#if errMsg}<div class="alert-danger">{errMsg}</div>{/if}

  <!-- TAB 1: UFW RULES -->
  {#if subTab === 'ufw'}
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
          <button class="btn btn-primary" type="submit" disabled={busy === 'ufw-add'}>
            {busy === 'ufw-add' ? 'Menerapkan...' : 'Tambah Rule'}
          </button>
        </form>
      </div>
    </div>

  <!-- TAB 2: ACTIVE NGINX WAF PRO -->
  {:else if subTab === 'waf'}
    <div class="grid-2">
      <div class="card">
        <div class="row-between" style="margin-bottom: 12px;">
          <h2 class="section-title" style="margin: 0;">Active Nginx WAF Pro</h2>
          <span class={waf.enabled ? 'badge-ok' : 'badge-warn'}>
            {waf.enabled ? 'Aktif' : 'Nonaktif'}
          </span>
        </div>

        <form class="stack" onsubmit={saveWaf}>
          <label class="check-row">
            <input type="checkbox" bind:checked={waf.enabled} />
            <strong>Aktifkan Active Nginx WAF Global</strong>
          </label>

          <div class="waf-box">
            <label class="check-row">
              <input type="checkbox" bind:checked={waf.cc_rate_limit} />
              <span>CC / DDoS Rate Limiting (`limit_req_zone`)</span>
            </label>
            <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 8px; margin-top: 8px;">
              <label class="field">
                <span>Rate (req/detik)</span>
                <input class="input mono" type="number" min="1" max="10000" bind:value={waf.rate_per_sec} />
              </label>
              <label class="field">
                <span>Burst Maksimal</span>
                <input class="input mono" type="number" min="1" max="20000" bind:value={waf.burst} />
              </label>
            </div>
          </div>

          <label class="check-row">
            <input type="checkbox" bind:checked={waf.block_sqli_xss} />
            <span>SQL Injection & XSS Guard (403 Forbidden)</span>
          </label>
          <label class="check-row">
            <input type="checkbox" bind:checked={waf.block_bad_bots} />
            <span>Bad Bot & Scanner Blocker (sqlmap, nikto, masscan, nmap, wpscan)</span>
          </label>
          <label class="check-row">
            <input type="checkbox" bind:checked={waf.block_sensitive_paths} />
            <span>Sensitive Path Blocker (.env, .git, wp-config.php, *.sql, *.bak)</span>
          </label>

          <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 8px;">
            <label class="field">
              <span>IP Blacklist (1 IP/CIDR per baris)</span>
              <textarea class="input mono" rows="4" placeholder="203.0.113.5&#10;198.51.100.0/24" bind:value={wafBlacklistText}></textarea>
            </label>
            <label class="field">
              <span>IP Whitelist (1 IP/CIDR per baris)</span>
              <textarea class="input mono" rows="4" placeholder="10.201.0.0/24" bind:value={wafWhitelistText}></textarea>
            </label>
          </div>

          <button class="btn btn-primary" type="submit" disabled={busy === 'waf'}>
            {busy === 'waf' ? 'Validasi nginx -t & Reload...' : 'Simpan & Terapkan WAF'}
          </button>
        </form>
      </div>

      <div class="card">
        <div class="row-between" style="margin-bottom: 10px;">
          <h2 class="section-title" style="margin: 0;">Preview Snippet & Integrasi Vhost</h2>
          <button class="btn btn-sm" onclick={copyDirective}>Salin Include</button>
        </div>
        <div class="muted" style="font-size: 12px; margin-bottom: 8px;">
          Sisipkan baris berikut di blok <code class="mono">server &#123; ... &#125;</code> website untuk mengaktifkan aturan WAF:
        </div>
        <pre class="code-box mono">{wafIncludeDirective}</pre>

        <div class="muted" style="font-size: 12px; margin: 12px 0 6px;">/etc/nginx/conf.d/lembara-waf-http.conf</div>
        <pre class="code-box mono">{wafHttpSnippet}</pre>

        <div class="muted" style="font-size: 12px; margin: 12px 0 6px;">/etc/nginx/lembara-waf-rules.conf</div>
        <pre class="code-box mono">{wafServerSnippet}</pre>
      </div>
    </div>

  <!-- TAB 3: FAIL2BAN IPS -->
  {:else if subTab === 'fail2ban'}
    <div class="card">
      <div class="row-between" style="margin-bottom: 12px; flex-wrap: wrap;">
        <div style="display: flex; align-items: center; gap: 10px;">
          <h2 class="section-title" style="margin: 0;">Fail2Ban Intrusion Prevention (IPS)</h2>
          <span class={f2b.running ? 'badge-ok' : 'badge-warn'}>
            {f2b.running ? 'Running' : f2b.supported ? 'Stopped' : 'Belum Terpasang'}
          </span>
        </div>
        <div style="display: flex; gap: 8px;">
          <button class="btn btn-primary btn-sm" disabled={busy !== '' || !f2b.supported} onclick={applyFail2BanPreset}>
            {busy === 'f2b-preset' ? 'Menerapkan...' : 'Pasang Preset SSH + Nginx'}
          </button>
          <button class="btn btn-sm" onclick={loadFail2Ban}>Refresh</button>
        </div>
      </div>

      {#if f2b.message}
        <div class="muted" style="margin-bottom: 12px;">{f2b.message}</div>
      {/if}

      {#if f2b.jails && f2b.jails.length}
        <div class="stack">
          {#each f2b.jails as j}
            <div class="waf-box">
              <div class="row-between" style="margin-bottom: 8px; flex-wrap: wrap;">
                <strong class="mono">{j.name}</strong>
                <div style="display: flex; gap: 8px; font-size: 12px;" class="mono muted">
                  <span>Failed: {j.currently_failed} (total {j.total_failed})</span>
                  <span>Banned: <strong>{j.currently_banned}</strong> (total {j.total_banned})</span>
                </div>
              </div>
              {#if !j.banned_ips.length}
                <div class="muted" style="font-size: 12px;">Tidak ada IP yang sedang di-ban pada jail ini.</div>
              {:else}
                <div class="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>IP Terbanned</th>
                        <th>Aksi</th>
                      </tr>
                    </thead>
                    <tbody>
                      {#each j.banned_ips as ip}
                        <tr>
                          <td class="mono">{ip}</td>
                          <td>
                            <button
                              class="btn btn-sm"
                              disabled={busy !== ''}
                              onclick={() => unbanIp(j.name, ip)}
                            >
                              {busy === `unban:${j.name}:${ip}` ? '...' : 'Unban'}
                            </button>
                          </td>
                        </tr>
                      {/each}
                    </tbody>
                  </table>
                </div>
              {/if}
            </div>
          {/each}
        </div>
      {:else if f2b.running}
        <div class="muted">Fail2Ban aktif tetapi belum ada jail yang diaktifkan. Klik <strong>Pasang Preset SSH + Nginx</strong>.</div>
      {/if}
    </div>

  <!-- TAB 4: TAMPER-PROOF / ANTI-DEFACE -->
  {:else if subTab === 'tamper'}
    <div class="grid-2">
      <div class="card">
        <div class="row-between" style="margin-bottom: 12px;">
          <h2 class="section-title" style="margin: 0;">Direktori Website Terproteksi ({tamperRules.length})</h2>
          <button class="btn btn-sm" onclick={loadTamper}>Refresh</button>
        </div>

        {#if !tamperRules.length}
          <div class="muted" style="font-size: 12.5px;">
            Belum ada aturan Tamper-Proof. Kunci direktori website dengan atribut kernel immutable (<code class="mono">chattr +i</code>) untuk mencegah deface & webshell.
          </div>
        {:else}
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Root Path</th>
                  <th>Whitelist Writable</th>
                  <th>Status</th>
                  <th>Aksi</th>
                </tr>
              </thead>
              <tbody>
                {#each tamperRules as r}
                  <tr>
                    <td class="mono" style="font-size: 12px;">{r.root_path}</td>
                    <td class="mono muted" style="font-size: 11.5px;">{r.whitelist_subdirs || '-'}</td>
                    <td>
                      <span class={r.locked ? 'badge-ok' : 'badge-warn'}>
                        {r.locked ? 'LOCKED (Immutable)' : 'UNLOCKED'}
                      </span>
                    </td>
                    <td>
                      <div style="display: flex; gap: 6px;">
                        <button
                          class="btn btn-sm"
                          disabled={busy !== ''}
                          onclick={() => toggleTamper(r)}
                        >
                          {r.locked ? 'Buka Kunci' : 'Kunci (+i)'}
                        </button>
                        <button
                          class="btn btn-sm btn-danger"
                          disabled={busy !== ''}
                          onclick={() => deleteTamper(r)}
                        >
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

      <div class="card">
        <h2 class="section-title">Tambah / Kunci Direktori Website</h2>
        <form class="stack" onsubmit={saveTamperRule}>
          <label class="field">
            <span>Path Website (/www/wwwroot/..., /var/www/..., atau /opt/...)</span>
            <input
              class="input mono"
              list="tamper-site-dirs"
              placeholder="/www/wwwroot/example.com"
              bind:value={tamperPath}
              required
            />
            <datalist id="tamper-site-dirs">
              {#each siteDirs as d}
                <option value={d}></option>
              {/each}
            </datalist>
          </label>
          <label class="field">
            <span>Subfolder Whitelist Tetap Writable (pisah koma)</span>
            <input class="input mono" placeholder="uploads,storage,cache,tmp" bind:value={tamperWhitelist} />
          </label>
          <label class="check-row">
            <input type="checkbox" bind:checked={tamperLockNow} />
            <span>Langsung kunci immutable (<code class="mono">chattr -R +i</code>) setelah disimpan</span>
          </label>
          <button class="btn btn-primary" type="submit" disabled={busy === 'tamper-add'}>
            {busy === 'tamper-add' ? 'Menerapkan...' : 'Simpan & Terapkan Tamper-Proof'}
          </button>
        </form>
      </div>
    </div>
  {/if}
</div>

<style>
  .stack { display: flex; flex-direction: column; gap: 14px; }
  .grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 14px; }
  .row-between { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .section-title { font-size: 15px; font-weight: 600; margin-bottom: 12px; }
  .field { display: flex; flex-direction: column; gap: 6px; font-size: 13px; color: var(--muted); }
  .muted { color: var(--muted); }
  .top-bar { padding: 10px 14px; }
  .view-tabs { display: flex; gap: 6px; flex-wrap: wrap; }
  .vtab {
    background: transparent; border: 1px solid var(--border); color: var(--muted);
    padding: 6px 12px; border-radius: 7px; font-size: 12.5px; cursor: pointer;
  }
  .vtab.active {
    background: var(--bg-elev, #27272a); color: var(--text, #fafafa); border-color: var(--accent, #38bdf8);
  }
  .check-row {
    display: flex; align-items: center; gap: 8px; font-size: 13px; cursor: pointer;
  }
  .waf-box {
    padding: 10px 12px; border: 1px solid var(--border); border-radius: 8px;
    background: rgba(255, 255, 255, 0.02);
  }
  .code-box {
    margin: 0; padding: 10px 12px; background: #09090b; border: 1px solid var(--border);
    border-radius: 6px; font-size: 11.5px; overflow-x: auto; white-space: pre-wrap; color: #d4d4d8;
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

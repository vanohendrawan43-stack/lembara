<script>
  import { onMount } from 'svelte';
  import { apiFetch } from '../lib/api.js';

  let report = $state(null);
  let loadingAudit = $state(false);

  let alertCfg = $state({
    enabled: false,
    provider: 'whatsapp',
    webhook_url: '',
    target: '',
    bearer_token: '',
    cpu_threshold: 90,
    ram_threshold: 90,
    disk_threshold: 85,
  });
  let toast = $state('');
  let errMsg = $state('');
  let saving = $state(false);
  let testing = $state(false);

  export async function runAudit() {
    loadingAudit = true;
    try {
      report = await apiFetch('/security/audit');
    } catch (e) {
      errMsg = e.message;
    } finally {
      loadingAudit = false;
    }
  }

  async function loadAlerts() {
    try {
      alertCfg = await apiFetch('/alerts/config');
    } catch (e) {
      errMsg = e.message;
    }
  }

  async function saveAlerts(e) {
    e.preventDefault();
    toast = '';
    errMsg = '';
    saving = true;
    try {
      await apiFetch('/alerts/config', {
        method: 'POST',
        body: JSON.stringify({
          ...alertCfg,
          cpu_threshold: Number(alertCfg.cpu_threshold),
          ram_threshold: Number(alertCfg.ram_threshold),
          disk_threshold: Number(alertCfg.disk_threshold),
        }),
      });
      toast = 'Konfigurasi alerting berhasil disimpan.';
    } catch (e) {
      errMsg = e.message;
    } finally {
      saving = false;
    }
  }

  async function testAlert() {
    toast = '';
    errMsg = '';
    testing = true;
    try {
      const res = await apiFetch('/alerts/test', { method: 'POST' });
      toast = res.message || 'Test alert terkirim!';
    } catch (e) {
      errMsg = e.message;
    } finally {
      testing = false;
    }
  }

  onMount(() => {
    runAudit();
    loadAlerts();
  });
</script>

<div class="stack">
  {#if toast}<div class="alert-info">{toast}</div>{/if}
  {#if errMsg}<div class="alert-danger">{errMsg}</div>{/if}

  <div class="card">
    <div class="row-between" style="margin-bottom: 14px;">
      <div style="display: flex; align-items: center; gap: 14px;">
        <div class="score-ring {report && report.score >= 80 ? 'ok' : report && report.score >= 60 ? 'warn' : 'danger'}">
          {report ? report.score : '--'}
        </div>
        <div>
          <h2 class="section-title" style="margin: 0;">Security Posture Audit</h2>
          <div class="muted" style="font-size: 12px;">
            Pemindaian otomatis TLS, Entrance Path, IP Allowlist, Docker UFW Bypass, Firewall, Systemd & Resource
          </div>
        </div>
      </div>
      <button class="btn btn-sm" onclick={runAudit} disabled={loadingAudit}>
        {loadingAudit ? 'Memindai...' : 'Scan Ulang'}
      </button>
    </div>

    {#if report}
      <div class="stack">
        {#each report.findings as f}
          <div class="finding {f.severity}">
            <div class="row-between">
              <div style="font-weight: 600; font-size: 14px;">
                <span class="badge {f.severity === 'ok' ? 'badge-ok' : f.severity === 'warn' ? 'badge-warn' : 'badge-danger'}" style="margin-right: 8px;">
                  {f.severity.toUpperCase()}
                </span>
                {f.title}
              </div>
              <span class="badge badge-muted">{f.category}</span>
            </div>
            <div class="muted" style="font-size: 13px; margin-top: 6px;">{f.detail}</div>
            {#if f.severity !== 'ok'}
              <div style="font-size: 12px; color: var(--accent); margin-top: 4px;">
                Saran: {f.recommendation}
              </div>
            {/if}
          </div>
        {/each}
      </div>
    {/if}
  </div>

  <div class="card">
    <h2 class="section-title">Native Alerting (WhatsApp / Telegram / Webhook)</h2>
    <form class="stack" onsubmit={saveAlerts}>
      <div class="grid-2">
        <label class="field">
          <span>Provider</span>
          <select class="input" bind:value={alertCfg.provider}>
            <option value="whatsapp">WhatsApp Gateway (HTTP API)</option>
            <option value="telegram">Telegram Bot API</option>
            <option value="generic">Generic JSON Webhook</option>
          </select>
        </label>
        <label class="field">
          <span>Target (No. WA / Group ID / Telegram Chat ID)</span>
          <input class="input mono" placeholder="628123456789" bind:value={alertCfg.target} />
        </label>
      </div>

      <div class="grid-2">
        <label class="field">
          <span>Webhook URL</span>
          <input class="input mono" placeholder="http://127.0.0.1:3009/api/send" bind:value={alertCfg.webhook_url} />
        </label>
        <label class="field">
          <span>Bearer Token / API Key (opsional)</span>
          <input class="input mono" type="password" bind:value={alertCfg.bearer_token} />
        </label>
      </div>

      <div class="grid-3">
        <label class="field">
          <span>Alert CPU ≥ (%)</span>
          <input class="input mono" type="number" min="50" max="100" bind:value={alertCfg.cpu_threshold} />
        </label>
        <label class="field">
          <span>Alert RAM ≥ (%)</span>
          <input class="input mono" type="number" min="50" max="100" bind:value={alertCfg.ram_threshold} />
        </label>
        <label class="field">
          <span>Alert Disk ≥ (%)</span>
          <input class="input mono" type="number" min="50" max="100" bind:value={alertCfg.disk_threshold} />
        </label>
      </div>

      <label style="display: flex; align-items: center; gap: 8px; font-size: 13px; color: var(--muted); cursor: pointer;">
        <input type="checkbox" bind:checked={alertCfg.enabled} /> Aktifkan notifikasi alert otomatis
      </label>

      <div style="display: flex; gap: 10px; flex-wrap: wrap;">
        <button class="btn btn-primary" type="submit" disabled={saving}>
          {saving ? 'Menyimpan...' : 'Simpan Konfigurasi Alert'}
        </button>
        <button class="btn" type="button" disabled={testing || !alertCfg.webhook_url} onclick={testAlert}>
          {testing ? 'Mengirim...' : 'Kirim Test Alert'}
        </button>
      </div>
    </form>
  </div>
</div>

<style>
  .stack { display: flex; flex-direction: column; gap: 14px; }
  .grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 12px; }
  .grid-3 { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 12px; }
  .row-between { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .section-title { font-size: 15px; font-weight: 600; margin-bottom: 12px; }
  .field { display: flex; flex-direction: column; gap: 6px; font-size: 13px; color: var(--muted); }
  .muted { color: var(--muted); }
  .score-ring {
    width: 54px; height: 54px; border-radius: 50%; display: flex; align-items: center; justify-content: center;
    font-size: 19px; font-weight: 800; border: 3px solid var(--border); flex-shrink: 0;
  }
  .score-ring.ok { border-color: var(--ok); color: var(--ok); }
  .score-ring.warn { border-color: var(--warn); color: var(--warn); }
  .score-ring.danger { border-color: var(--danger); color: var(--danger); }
  .finding {
    padding: 12px 14px; border-radius: 10px; background: var(--surface-2); border: 1px solid var(--border);
  }
  .finding.critical { border-color: rgba(248, 113, 113, 0.45); }
  .finding.warn { border-color: rgba(251, 191, 36, 0.4); }
  .alert-danger {
    padding: 10px 12px; border-radius: 8px; font-size: 13px;
    background: rgba(248, 113, 113, 0.12); border: 1px solid rgba(248, 113, 113, 0.35); color: var(--danger);
  }
  .alert-info {
    padding: 10px 12px; border-radius: 8px; font-size: 13px;
    background: rgba(56, 189, 248, 0.12); border: 1px solid rgba(56, 189, 248, 0.35); color: var(--accent);
  }
</style>

<script>
  import { onMount } from 'svelte';
  import { apiFetch, formatBytes } from '../lib/api.js';

  let data = $state({ supported: true, interfaces: [], message: null });
  let toast = $state('');
  let errMsg = $state('');
  let busy = $state('');
  let generatedConf = $state('');

  // Init interface form
  let initIface = $state('wg0');
  let initAddress = $state('10.200.0.1/24');
  let initPort = $state(51820);

  // Add peer form
  let peerIface = $state('wg0');
  let peerName = $state('ipad-admin');
  let peerIp = $state('10.200.0.2/32');
  let serverEndpoint = $state(typeof location !== 'undefined' ? location.hostname : '');

  export async function load() {
    try {
      data = await apiFetch('/wireguard/overview');
      if (data.interfaces?.length) {
        peerIface = data.interfaces[0].name;
      }
    } catch (e) {
      errMsg = e.message;
    }
  }

  async function initInterface(e) {
    e.preventDefault();
    toast = '';
    errMsg = '';
    busy = 'init';
    try {
      const res = await apiFetch('/wireguard/init', {
        method: 'POST',
        body: JSON.stringify({
          interface: initIface,
          address: initAddress,
          listen_port: Number(initPort),
        }),
      });
      toast = res.message || 'Interface WireGuard aktif.';
      await load();
    } catch (err) {
      errMsg = err.message;
    } finally {
      busy = '';
    }
  }

  async function addPeer(e) {
    e.preventDefault();
    toast = '';
    errMsg = '';
    generatedConf = '';
    busy = 'peer';
    try {
      const res = await apiFetch('/wireguard/peers/add', {
        method: 'POST',
        body: JSON.stringify({
          interface: peerIface,
          peer_name: peerName,
          client_ip: peerIp,
          server_endpoint: serverEndpoint,
        }),
      });
      generatedConf = res.client_config || '';
      toast = `Peer "${peerName}" ditambahkan ke ${peerIface}. Salin config client di bawah.`;
      await load();
    } catch (err) {
      errMsg = err.message;
    } finally {
      busy = '';
    }
  }

  async function removePeer(ifaceName, pubkey) {
    if (!confirm(`Hapus peer ${pubkey.slice(0, 12)}... dari ${ifaceName}?`)) return;
    try {
      const res = await apiFetch('/wireguard/peers/remove', {
        method: 'POST',
        body: JSON.stringify({ interface: ifaceName, public_key: pubkey }),
      });
      toast = res.message || 'Peer dihapus.';
      await load();
    } catch (err) {
      errMsg = err.message;
    }
  }

  function formatHandshake(ts) {
    if (!ts) return 'Belum terhubung';
    const diff = Math.max(0, Math.floor(Date.now() / 1000) - ts);
    if (diff < 60) return `${diff}d lalu`;
    if (diff < 3600) return `${Math.floor(diff / 60)}m lalu`;
    return `${Math.floor(diff / 3600)}j lalu`;
  }

  onMount(() => { load(); });
</script>

<div class="stack">
  {#if toast}<div class="alert-info">{toast}</div>{/if}
  {#if errMsg}<div class="alert-danger">{errMsg}</div>{/if}

  {#if generatedConf}
    <div class="card">
      <div class="row-between" style="margin-bottom: 10px;">
        <h3 class="mono" style="font-size: 13.5px;">Client Config (Siap Impor ke WireGuard App)</h3>
        <div style="display: flex; gap: 8px;">
          <button
            class="btn btn-primary btn-sm"
            onclick={() => { navigator.clipboard?.writeText(generatedConf); toast = 'Config client disalin!'; }}
          >
            Salin Config
          </button>
          <button class="btn btn-sm" onclick={() => (generatedConf = '')}>Tutup</button>
        </div>
      </div>
      <pre class="conf-box mono">{generatedConf}</pre>
    </div>
  {/if}

  {#if !data.supported}
    <div class="card muted">{data.message}</div>
  {:else}
    <div class="grid-2">
      <div class="card">
        <h2 class="section-title">Tambah Client Peer (Live)</h2>
        {#if !data.interfaces.length}
          <div class="muted" style="font-size: 13px;">Buat interface WireGuard terlebih dahulu di panel sebelah.</div>
        {:else}
          <form class="stack" onsubmit={addPeer}>
            <label class="field">
              <span>Interface</span>
              <select class="input mono" bind:value={peerIface}>
                {#each data.interfaces as i}
                  <option value={i.name}>{i.name} (:{i.listen_port})</option>
                {/each}
              </select>
            </label>
            <label class="field">
              <span>Nama Peer</span>
              <input class="input" placeholder="ipad-admin" bind:value={peerName} required />
            </label>
            <label class="field">
              <span>Client IP (CIDR)</span>
              <input class="input mono" placeholder="10.200.0.2/32" bind:value={peerIp} required />
            </label>
            <label class="field">
              <span>Endpoint Publik Server (IP atau IP:Port)</span>
              <input class="input mono" bind:value={serverEndpoint} required />
            </label>
            <button class="btn btn-primary" type="submit" disabled={busy !== ''}>
              {busy === 'peer' ? 'Membuat Peer...' : '+ Tambah Peer & Generate Config'}
            </button>
          </form>
        {/if}
      </div>

      <div class="card">
        <h2 class="section-title">Setup Interface Server Baru</h2>
        <form class="stack" onsubmit={initInterface}>
          <label class="field">
            <span>Nama Interface</span>
            <input class="input mono" bind:value={initIface} required />
          </label>
          <label class="field">
            <span>Subnet / Address</span>
            <input class="input mono" bind:value={initAddress} required />
          </label>
          <label class="field">
            <span>Listen Port (UDP)</span>
            <input class="input mono" type="number" min="1" max="65535" bind:value={initPort} required />
          </label>
          <button class="btn" type="submit" disabled={busy !== ''}>
            {busy === 'init' ? 'Mengaktifkan...' : 'Buat & Aktifkan Interface'}
          </button>
        </form>
      </div>
    </div>

    {#each data.interfaces as iface}
      <div class="card">
        <div class="row-between" style="margin-bottom: 12px;">
          <div>
            <h2 class="section-title mono" style="margin: 0;">
              {iface.name} <span class="badge badge-ok" style="margin-left: 6px;">UDP :{iface.listen_port}</span>
            </h2>
            <div class="mono muted" style="font-size: 11px; margin-top: 4px;">PubKey: {iface.public_key}</div>
          </div>
          <button class="btn btn-sm" onclick={load}>Refresh</button>
        </div>

        {#if !iface.peers.length}
          <div class="muted" style="font-size: 13px;">Belum ada peer terdaftar pada {iface.name}.</div>
        {:else}
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Public Key</th>
                  <th>Allowed IPs</th>
                  <th>Endpoint</th>
                  <th>Handshake</th>
                  <th>RX / TX</th>
                  <th>Aksi</th>
                </tr>
              </thead>
              <tbody>
                {#each iface.peers as p}
                  <tr>
                    <td class="mono" style="font-size: 12px;">{p.public_key.slice(0, 16)}…</td>
                    <td class="mono">{p.allowed_ips}</td>
                    <td class="mono muted">{p.endpoint === '(none)' ? '-' : p.endpoint}</td>
                    <td class="mono">{formatHandshake(p.latest_handshake)}</td>
                    <td class="mono muted">{formatBytes(p.rx_bytes)} / {formatBytes(p.tx_bytes)}</td>
                    <td>
                      <button class="btn btn-sm btn-danger" onclick={() => removePeer(iface.name, p.public_key)}>Hapus</button>
                    </td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}
      </div>
    {/each}
  {/if}
</div>

<style>
  .stack { display: flex; flex-direction: column; gap: 14px; }
  .grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 14px; }
  .row-between { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .section-title { font-size: 14.5px; font-weight: 600; margin-bottom: 12px; }
  .field { display: flex; flex-direction: column; gap: 6px; font-size: 12.5px; color: var(--muted); }
  .muted { color: var(--muted); }
  .conf-box {
    background: var(--code-bg); border: 1px solid var(--border-strong); border-radius: 7px;
    padding: 12px; font-size: 12px; overflow: auto; white-space: pre-wrap; color: #34d399;
  }
  .alert-danger {
    padding: 9px 12px; border-radius: 7px; font-size: 12.5px;
    background: rgba(239, 68, 68, 0.1); border: 1px solid rgba(239, 68, 68, 0.3); color: #f87171;
  }
  .alert-info {
    padding: 9px 12px; border-radius: 7px; font-size: 12.5px;
    background: rgba(16, 185, 129, 0.1); border: 1px solid rgba(16, 185, 129, 0.3); color: #34d399;
  }
</style>

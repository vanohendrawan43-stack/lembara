<script>
  import { onMount } from 'svelte';
  import { apiFetch, wsUrl, formatBytes, formatUptime } from './lib/api.js';
  import WebsitesTab from './components/WebsitesTab.svelte';
  import FilesTab from './components/FilesTab.svelte';
  import TerminalTab from './components/TerminalTab.svelte';
  import DockerTab from './components/DockerTab.svelte';
  import DatabasesTab from './components/DatabasesTab.svelte';
  import FirewallTab from './components/FirewallTab.svelte';
  import SecurityAuditTab from './components/SecurityAuditTab.svelte';
  import DeployTab from './components/DeployTab.svelte';
  import ClusterTab from './components/ClusterTab.svelte';
  import StoreTab from './components/StoreTab.svelte';
  import CronTab from './components/CronTab.svelte';
  import AccountTab from './components/AccountTab.svelte';
  import WireGuardTab from './components/WireGuardTab.svelte';
  import LogsTab from './components/LogsTab.svelte';
  import MetricsHistory from './components/MetricsHistory.svelte';
  import TaskDrawer from './components/TaskDrawer.svelte';
  import AppDaemonModal from './components/AppDaemonModal.svelte';
  import TerminalDrawer from './components/TerminalDrawer.svelte';

  let authChecking = $state(true);
  let user = $state(null);
  let loginUser = $state('admin');
  let loginPass = $state('');
  let loginTotp = $state('');
  let requiresTotp = $state(false);
  let loginError = $state('');
  let loginBusy = $state(false);

  let activeTab = $state('overview');
  let sidebarOpen = $state(false);
  let cmdOpen = $state(false);
  let cmdQuery = $state('');
  let cmdEntities = $state([]);
  let cmdEntitiesFetchedAt = 0;
  let taskDrawerOpen = $state(false);
  let termDrawerOpen = $state(false);
  let theme = $state('dark');
  let runningTasks = $state(0);
  let wsConnected = $state(false);
  let snap = $state(null);
  let openPorts = $state([]);
  let cpuHistory = $state([]);
  let memHistory = $state([]);

  // Services
  let servicesData = $state({ supported: true, services: [], message: null });
  let managedApps = $state([]);
  let appWizardOpen = $state(false);
  let editingApp = $state(null);
  let serviceSearch = $state('');
  let serviceBusy = $state('');
  let serviceToast = $state('');
  let logModal = $state({ open: false, unit: '', logs: '', loading: false });

  // Audit
  let auditEntries = $state([]);

  let ws = null;
  let reconnectTimer = null;

  const navGroups = [
    {
      label: 'Monitor',
      items: [
        { id: 'overview', label: 'Overview', icon: 'M3 12h4l3-9 4 18 3-9h4' },
        { id: 'logs', label: 'System Logs', icon: 'M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8zM14 2v6h6M8 13h8M8 17h5' },
        { id: 'cluster', label: 'Cluster', icon: 'M4 6h16M4 12h16M4 18h16' },
      ],
    },
    {
      label: 'Infrastructure',
      items: [
        { id: 'store', label: 'App Store', icon: 'M12 3l8 4.5v9L12 21l-8-4.5v-9L12 3z' },
        { id: 'websites', label: 'Websites & Proxy', icon: 'M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20zm0 0c3 3 3 17 0 20m0-20c-3 3-3 17 0 20M2 12h20' },
        { id: 'services', label: 'Services', icon: 'M12 6v6l4 2m6-2a10 10 0 1 1-20 0 10 10 0 0 1 20 0z' },
        { id: 'docker', label: 'Docker', icon: 'M3 11h18v5a4 4 0 0 1-4 4H7a4 4 0 0 1-4-4v-5zm4-4h3v4H7V7zm5 0h3v4h-3V7z' },
        { id: 'databases', label: 'Databases', icon: 'M4 6c0 1.7 3.6 3 8 3s8-1.3 8-3-3.6-3-8-3-8 1.3-8 3zm0 6c0 1.7 3.6 3 8 3s8-1.3 8-3M4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6' },
      ],
    },
    {
      label: 'Operations',
      items: [
        { id: 'files', label: 'Files', icon: 'M3 7a2 2 0 0 1 2-2h5l2 2h7a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7z' },
        { id: 'terminal', label: 'Terminal', icon: 'M4 17l6-5-6-5m8 10h8' },
        { id: 'deploy', label: 'Auto-Deploy', icon: 'M12 19V5m0 0l-6 6m6-6l6 6' },
        { id: 'cron', label: 'Cron Jobs', icon: 'M8 2v4m8-4v4M3 10h18M5 4h14a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2z' },
      ],
    },
    {
      label: 'Security',
      items: [
        { id: 'firewall', label: 'Firewall & WAF', icon: 'M12 3l7 4v5c0 5-3.5 8-7 9-3.5-1-7-4-7-9V7l7-4z' },
        { id: 'wireguard', label: 'WireGuard VPN', icon: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10zm-3-9l2 2 4-4' },
        { id: 'sec_audit', label: 'Security & Alerts', icon: 'M12 9v4m0 4h.01M10.3 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z' },
        { id: 'audit', label: 'Audit Log', icon: 'M9 5H7a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V7a2 2 0 0 0-2-2h-2M9 5a2 2 0 0 1 2-2h2a2 2 0 0 1 2 2' },
        { id: 'account', label: 'Account & RBAC', icon: 'M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2m8-10a4 4 0 1 0 0-8 4 4 0 0 0 0 8z' },
      ],
    },
  ];

  let activeTitle = $derived(
    navGroups.flatMap((g) => g.items).find((i) => i.id === activeTab)?.label || 'Overview'
  );

  let cmdResults = $derived.by(() => {
    const q = cmdQuery.trim().toLowerCase();
    const base = navGroups.flatMap((g) => g.items.map((i) => ({ ...i, group: g.label })));
    const all = [...base, ...cmdEntities];
    if (!q) return all.slice(0, 24);
    return all
      .filter((i) => i.label.toLowerCase().includes(q) || i.group.toLowerCase().includes(q))
      .slice(0, 30);
  });

  function applyTheme(next) {
    theme = next;
    if (typeof document !== 'undefined') {
      document.documentElement.dataset.theme = next;
    }
    try {
      localStorage.setItem('lembara_theme', next);
    } catch {}
  }

  function toggleTheme() {
    applyTheme(theme === 'dark' ? 'light' : 'dark');
  }

  async function openCmdPalette() {
    cmdOpen = true;
    cmdQuery = '';
    const now = Date.now();
    if (now - cmdEntitiesFetchedAt < 30000) return;
    cmdEntitiesFetchedAt = now;
    try {
      const [ng, db, dk, cl] = await Promise.all([
        apiFetch('/nginx/overview').catch(() => ({ vhosts: [] })),
        apiFetch('/databases/overview').catch(() => ({ databases: [] })),
        apiFetch('/docker/containers').catch(() => ({ containers: [] })),
        apiFetch('/cluster/nodes').catch(() => ({ nodes: [] })),
      ]);
      const items = [];
      for (const v of ng.vhosts || []) {
        const label = (v.server_names || []).join(', ') || v.file;
        items.push({ id: 'websites', label: `Domain: ${label}`, group: 'Websites & Proxy' });
      }
      for (const d of db.databases || []) {
        items.push({ id: 'databases', label: `DB: ${d.name}`, group: 'Databases' });
      }
      for (const c of dk.containers || []) {
        items.push({ id: 'docker', label: `Container: ${c.name} (${c.state})`, group: 'Docker' });
      }
      for (const n of cl.nodes || []) {
        items.push({ id: 'cluster', label: `Node: ${n.name} (${n.online ? 'ONLINE' : 'OFFLINE'})`, group: 'Cluster' });
      }
      cmdEntities = items;
    } catch {
      // ignore palette background fetch errors
    }
  }

  let filteredServices = $derived(
    (servicesData.services || []).filter((s) => {
      const q = serviceSearch.trim().toLowerCase();
      if (!q) return true;
      return (
        s.unit.toLowerCase().includes(q) ||
        s.description.toLowerCase().includes(q) ||
        s.active.toLowerCase().includes(q)
      );
    })
  );

  let memPercent = $derived(
    snap && snap.mem_total_bytes > 0
      ? ((snap.mem_used_bytes / snap.mem_total_bytes) * 100).toFixed(1)
      : '0.0'
  );

  let swapPercent = $derived(
    snap && snap.swap_total_bytes > 0
      ? ((snap.swap_used_bytes / snap.swap_total_bytes) * 100).toFixed(1)
      : '0.0'
  );

  function selectTab(id) {
    activeTab = id;
    sidebarOpen = false;
    cmdOpen = false;
    cmdQuery = '';
    if (id === 'overview') loadOpenPorts();
    if (id === 'services') loadServices();
    if (id === 'audit') loadAudit();
  }

  async function loadOpenPorts() {
    try {
      const res = await apiFetch('/system/ports');
      openPorts = res.ports || [];
    } catch {}
  }

  async function killPid(pid, name) {
    if (!confirm(`Yakin ingin menghentikan proses ${name} (PID ${pid})?`)) return;
    try {
      await apiFetch(`/system/kill/${pid}`, { method: 'POST' });
      await loadOpenPorts();
    } catch (err) {
      alert(err.message);
    }
  }

  function sparklinePoints(arr) {
    if (!arr.length) return '';
    const w = 240;
    const h = 42;
    const step = arr.length > 1 ? w / (arr.length - 1) : w;
    return arr
      .map((v, i) => {
        const x = (i * step).toFixed(1);
        const y = (h - (Math.min(100, Math.max(0, v)) / 100) * (h - 4) - 2).toFixed(1);
        return `${x},${y}`;
      })
      .join(' ');
  }

  function connectWs() {
    if (ws) try { ws.close(); } catch {}
    ws = new WebSocket(wsUrl('/system/ws'));
    ws.onopen = () => { wsConnected = true; };
    ws.onmessage = (ev) => {
      try {
        const data = JSON.parse(ev.data);
        snap = data;
        cpuHistory = [...cpuHistory.slice(-29), data.cpu_usage_percent || 0];
        const mp = data.mem_total_bytes > 0 ? (data.mem_used_bytes / data.mem_total_bytes) * 100 : 0;
        memHistory = [...memHistory.slice(-29), mp];
      } catch {}
    };
    ws.onclose = () => {
      wsConnected = false;
      if (user) {
        clearTimeout(reconnectTimer);
        reconnectTimer = setTimeout(connectWs, 3000);
      }
    };
  }

  async function checkAuth() {
    authChecking = true;
    try {
      user = await apiFetch('/auth/me');
      if (!ws || ws.readyState !== WebSocket.OPEN) connectWs();
      loadOpenPorts();
    } catch {
      user = null;
    } finally {
      authChecking = false;
    }
  }

  async function handleLogin(e) {
    e.preventDefault();
    loginError = '';
    loginBusy = true;
    try {
      const res = await apiFetch('/auth/login', {
        method: 'POST',
        body: JSON.stringify({
          username: loginUser,
          password: loginPass,
          totp_code: requiresTotp ? loginTotp : null,
        }),
      });
      if (res.requires_totp) {
        requiresTotp = true;
        return;
      }
      loginPass = '';
      loginTotp = '';
      requiresTotp = false;
      await checkAuth();
    } catch (err) {
      loginError = err.message;
    } finally {
      loginBusy = false;
    }
  }

  async function handleLogout() {
    clearTimeout(reconnectTimer);
    if (ws) try { ws.close(); } catch {}
    await apiFetch('/auth/logout', { method: 'POST' }).catch(() => {});
    user = null;
    snap = null;
  }

  async function loadServices() {
    try {
      const [svcRes, appsRes] = await Promise.all([
        apiFetch('/services'),
        apiFetch('/services/apps').catch(() => ({ apps: [] })),
      ]);
      servicesData = svcRes;
      managedApps = appsRes.apps || [];
    } catch (err) {
      serviceToast = `Error: ${err.message}`;
    }
  }

  async function deleteManagedApp(slug) {
    if (!confirm(`Stop, disable, dan hapus managed daemon lembara-app-${slug}.service?`)) return;
    serviceToast = '';
    try {
      const res = await apiFetch(`/services/apps/${encodeURIComponent(slug)}/delete`, { method: 'POST' });
      serviceToast = res.message || `Managed app ${slug} dihapus.`;
      await loadServices();
    } catch (err) {
      serviceToast = `Error: ${err.message}`;
    }
  }

  async function runServiceAction(unit, action) {
    if (!confirm(`Yakin ingin ${action.toUpperCase()} service ${unit}?`)) return;
    serviceBusy = `${unit}:${action}`;
    serviceToast = '';
    try {
      const res = await apiFetch(`/services/${encodeURIComponent(unit)}/${action}`, { method: 'POST' });
      serviceToast = res.message || `Berhasil ${action} ${unit}`;
      await loadServices();
    } catch (err) {
      serviceToast = `Error: ${err.message}`;
    } finally {
      serviceBusy = '';
    }
  }

  async function openLogs(unit) {
    logModal = { open: true, unit, logs: '', loading: true };
    try {
      const res = await apiFetch(`/services/${encodeURIComponent(unit)}/logs?lines=120`);
      logModal = { open: true, unit, logs: res.logs || '(log kosong)', loading: false };
    } catch (err) {
      logModal = { open: true, unit, logs: `Error: ${err.message}`, loading: false };
    }
  }

  async function setServiceLimits(unit) {
    const memStr = prompt(`Resource Guard (cgroups v2) untuk ${unit}\nBatas RAM maksimal dalam MB (mis. 512, kosongkan jika tidak diubah):`, '512');
    if (memStr === null) return;
    const cpuStr = prompt(`Batas CPUQuota dalam % (mis. 100 = 1 core, kosongkan jika tidak diubah):`, '100');
    if (cpuStr === null) return;
    const memVal = memStr.trim() ? Number(memStr.trim()) : null;
    const cpuVal = cpuStr.trim() ? Number(cpuStr.trim()) : null;
    if ((memVal !== null && (!Number.isFinite(memVal) || memVal <= 0)) || (cpuVal !== null && (!Number.isFinite(cpuVal) || cpuVal <= 0))) {
      serviceToast = 'Error: Nilai batas RAM dan CPU harus berupa angka positif.';
      return;
    }
    const payload = {
      memory_max_mb: memVal,
      cpu_quota_percent: cpuVal,
    };
    try {
      const res = await apiFetch(`/services/${encodeURIComponent(unit)}/limits`, {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      serviceToast = res.message || `Limit diterapkan ke ${unit}`;
    } catch (err) {
      serviceToast = `Error: ${err.message}`;
    }
  }

  async function loadAudit() {
    try {
      const res = await apiFetch('/audit?limit=80');
      auditEntries = res.entries || [];
    } catch (err) {
      console.error('Gagal memuat audit log:', err);
    }
  }

  onMount(() => {
    try {
      const saved = localStorage.getItem('lembara_theme');
      applyTheme(saved === 'light' ? 'light' : 'dark');
    } catch {
      applyTheme('dark');
    }
    checkAuth();
    const onGlobalKey = (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        if (user) {
          if (cmdOpen) cmdOpen = false;
          else openCmdPalette();
        }
      } else if (e.key === 'Escape' && cmdOpen) {
        cmdOpen = false;
      }
    };
    const onOpenTasks = () => {
      taskDrawerOpen = true;
    };
    const onUnauthorized = () => {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
      if (ws) {
        try { ws.close(); } catch {}
        ws = null;
      }
      wsConnected = false;
      taskDrawerOpen = false;
      termDrawerOpen = false;
      cmdOpen = false;
      user = null;
      snap = null;
      loginError = 'Sesi berakhir, silakan login kembali.';
    };
    window.addEventListener('keydown', onGlobalKey);
    window.addEventListener('lembara:open-tasks', onOpenTasks);
    window.addEventListener('lembara:unauthorized', onUnauthorized);
    return () => {
      window.removeEventListener('keydown', onGlobalKey);
      window.removeEventListener('lembara:open-tasks', onOpenTasks);
      window.removeEventListener('lembara:unauthorized', onUnauthorized);
      clearTimeout(reconnectTimer);
      if (ws) try { ws.close(); } catch {}
    };
  });
</script>

{#if authChecking}
  <div class="center-screen">
    <div class="muted mono" style="font-size: 13px;">Memuat LEMBARA...</div>
  </div>
{:else if !user}
  <div class="center-screen">
    <form class="card login-card" onsubmit={handleLogin}>
      <div class="brand-row">
        <div class="logo-mark">L</div>
        <div>
          <h1>LEMBARA</h1>
          <p class="sub">Rust-Native Server Console</p>
        </div>
      </div>

      {#if loginError}
        <div class="alert-danger">{loginError}</div>
      {/if}

      <label class="field">
        <span>Username</span>
        <input class="input" type="text" bind:value={loginUser} required autocomplete="username" />
      </label>

      <label class="field">
        <span>Password</span>
        <input class="input" type="password" bind:value={loginPass} required autocomplete="current-password" />
      </label>

      {#if requiresTotp}
        <label class="field">
          <span>Kode 2FA Authenticator (6 digit)</span>
          <input
            class="input mono"
            type="text"
            inputmode="numeric"
            maxlength="6"
            placeholder="000000"
            bind:value={loginTotp}
            required
          />
        </label>
      {/if}

      <button class="btn btn-primary full" type="submit" disabled={loginBusy}>
        {loginBusy ? 'Memverifikasi...' : requiresTotp ? 'Verifikasi 2FA & Masuk' : 'Masuk'}
      </button>
    </form>
  </div>
{:else}
  <div class="layout">
    {#if sidebarOpen}
      <div class="drawer-backdrop" onclick={() => (sidebarOpen = false)} role="presentation"></div>
    {/if}

    <aside class="sidebar {sidebarOpen ? 'open' : ''}">
      <div class="sidebar-brand">
        <div class="logo-mark sm">L</div>
        <div style="flex: 1; min-width: 0;">
          <div class="brand-name">LEMBARA</div>
          <div class="brand-ver mono">v{user.version}</div>
        </div>
      </div>

      <nav class="nav-scroll">
        {#each navGroups as grp}
          <div class="nav-group">
            <div class="nav-group-label">{grp.label}</div>
            {#each grp.items as item}
              <button
                class="nav-item {activeTab === item.id ? 'active' : ''}"
                onclick={() => selectTab(item.id)}
              >
                <svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">
                  <path d={item.icon} />
                </svg>
                <span>{item.label}</span>
              </button>
            {/each}
          </div>
        {/each}
      </nav>

      <div class="sidebar-footer">
        <div style="min-width: 0;">
          <div class="mono" style="font-size: 12.5px; font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis;">
            {user.username}
          </div>
          <div class="muted mono" style="font-size: 11px;">role: {user.role} · v{user.version}</div>
        </div>
        <button class="btn btn-sm" onclick={handleLogout}>Logout</button>
      </div>
    </aside>

    <div class="workspace">
      <header class="topbar">
        <div class="topbar-left">
          <button class="btn btn-sm menu-btn" onclick={() => (sidebarOpen = !sidebarOpen)} aria-label="Menu">
            ☰
          </button>
          <div>
            <div class="page-title">{activeTitle}</div>
            <div class="host-meta mono">
              {#if snap}
                {snap.hostname} · {snap.os_name} · up {formatUptime(snap.uptime_secs)}
              {:else}
                Menghubungkan telemetri...
              {/if}
            </div>
          </div>
        </div>

        <div class="topbar-right">
          <button class="btn btn-sm" onclick={toggleTheme} title="Ganti Tema Light/Dark">
            {theme === 'dark' ? '☀' : '☾'}
          </button>
          {#if user?.role === 'admin'}
            <button class="btn btn-sm mono" onclick={() => { termDrawerOpen = !termDrawerOpen; }}>
              &gt;_ Terminal
            </button>
          {/if}
          <button class="btn btn-sm" onclick={() => { taskDrawerOpen = true; }}>
            Tasks{#if runningTasks > 0} <span class="badge-warn" style="margin-left: 4px; padding: 1px 6px; font-size: 10.5px;">{runningTasks}</span>{/if}
          </button>
          <button class="btn btn-sm" onclick={openCmdPalette}>
            ⌘K Cari
          </button>
          <span class="badge {wsConnected ? 'badge-ok' : 'badge-warn'}">
            <span class="live-dot"></span> {wsConnected ? 'Live' : 'Reconnecting'}
          </span>
        </div>
      </header>

      <main class="content">
        {#if activeTab === 'overview'}
          {#if !snap}
            <div class="card muted">Menunggu data telemetri pertama...</div>
          {:else}
            <section class="grid-4">
              <div class="card metric">
                <div class="metric-label">CPU ({snap.cpu_cores} vCPU)</div>
                <div class="metric-val mono">{snap.cpu_usage_percent.toFixed(1)}%</div>
                <div class="metric-sub truncate">{snap.cpu_brand}</div>
                <svg class="spark" viewBox="0 0 240 42" preserveAspectRatio="none">
                  <polyline fill="none" stroke="#10b981" stroke-width="1.8" points={sparklinePoints(cpuHistory)} />
                </svg>
              </div>

              <div class="card metric">
                <div class="metric-label">Memory (RAM)</div>
                <div class="metric-val mono">{memPercent}%</div>
                <div class="metric-sub mono">
                  {formatBytes(snap.mem_used_bytes)} / {formatBytes(snap.mem_total_bytes)}
                </div>
                <svg class="spark" viewBox="0 0 240 42" preserveAspectRatio="none">
                  <polyline fill="none" stroke="var(--spark-mem)" stroke-width="1.8" points={sparklinePoints(memHistory)} />
                </svg>
              </div>

              <div class="card metric">
                <div class="metric-label">Load Average</div>
                <div class="metric-val mono">{snap.load_avg[0].toFixed(2)}</div>
                <div class="metric-sub mono">
                  5m: {snap.load_avg[1].toFixed(2)} · 15m: {snap.load_avg[2].toFixed(2)}
                </div>
                <div class="metric-sub mono" style="margin-top: 12px;">
                  {snap.kernel_version} ({snap.arch})
                </div>
              </div>

              <div class="card metric">
                <div class="metric-label">Swap Memory</div>
                <div class="metric-val mono">{swapPercent}%</div>
                <div class="metric-sub mono">
                  {formatBytes(snap.swap_used_bytes)} / {formatBytes(snap.swap_total_bytes)}
                </div>
                <div class="bar-bg" style="margin-top: 16px;">
                  <div class="bar-fill" style="width: {swapPercent}%"></div>
                </div>
              </div>
            </section>

            <section class="grid-2">
              <div class="card">
                <h2 class="section-title">Storage / Disk</h2>
                <div class="stack">
                  {#each snap.disks as d}
                    <div class="disk-row">
                      <div class="row-between">
                        <span class="mono">{d.mount_point} <span class="muted">({d.fs_type})</span></span>
                        <span class="mono">{formatBytes(d.used_bytes)} / {formatBytes(d.total_bytes)} ({d.usage_percent.toFixed(1)}%)</span>
                      </div>
                      <div class="bar-bg">
                        <div class="bar-fill {d.usage_percent > 85 ? 'danger' : ''}" style="width: {d.usage_percent.toFixed(1)}%"></div>
                      </div>
                    </div>
                  {/each}
                </div>
              </div>

              <div class="card">
                <h2 class="section-title">Network Interfaces</h2>
                <div class="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>Interface</th>
                        <th>RX / tick</th>
                        <th>TX / tick</th>
                        <th>Total RX / TX</th>
                      </tr>
                    </thead>
                    <tbody>
                      {#each snap.networks as n}
                        <tr>
                          <td class="mono">{n.interface}</td>
                          <td class="mono">{formatBytes(n.rx_bytes)}</td>
                          <td class="mono">{formatBytes(n.tx_bytes)}</td>
                          <td class="mono muted">{formatBytes(n.total_rx_bytes)} / {formatBytes(n.total_tx_bytes)}</td>
                        </tr>
                      {/each}
                    </tbody>
                  </table>
                </div>
              </div>
            </section>

            <section class="grid-2">
              <div class="card">
                <h2 class="section-title">Top Processes (by RAM)</h2>
                <div class="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>PID</th>
                        <th>Process</th>
                        <th>RAM</th>
                        <th>CPU</th>
                        <th>Aksi</th>
                      </tr>
                    </thead>
                    <tbody>
                      {#each snap.top_processes as p}
                        <tr>
                          <td class="mono muted">{p.pid}</td>
                          <td class="mono">{p.name}</td>
                          <td class="mono">{formatBytes(p.mem_bytes)}</td>
                          <td class="mono">{p.cpu_percent.toFixed(1)}%</td>
                          <td>
                            <button class="btn btn-sm btn-danger" onclick={() => killPid(p.pid, p.name)}>Kill</button>
                          </td>
                        </tr>
                      {/each}
                    </tbody>
                  </table>
                </div>
              </div>

              <div class="card">
                <div class="row-between" style="margin-bottom: 12px;">
                  <h2 class="section-title" style="margin: 0;">Live Open Ports ({openPorts.length})</h2>
                  <button class="btn btn-sm" onclick={loadOpenPorts}>Refresh</button>
                </div>
                {#if !openPorts.length}
                  <div class="muted" style="font-size: 13px;">Tidak ada port terdeteksi (atau mode non-Linux).</div>
                {:else}
                  <div class="table-wrap">
                    <table>
                      <thead>
                        <tr>
                          <th>Port</th>
                          <th>Bind</th>
                          <th>Process</th>
                          <th>Ekspos</th>
                        </tr>
                      </thead>
                      <tbody>
                        {#each openPorts as pt}
                          <tr>
                            <td class="mono">{pt.port}/{pt.proto}</td>
                            <td class="mono muted">{pt.address}</td>
                            <td class="mono">{pt.process} <span class="muted">#{pt.pid}</span></td>
                            <td>
                              <span class="badge {pt.public ? 'badge-warn' : 'badge-ok'}">
                                {pt.public ? 'Publik' : 'Lokal'}
                              </span>
                            </td>
                          </tr>
                        {/each}
                      </tbody>
                    </table>
                  </div>
                {/if}
              </div>
            </section>

            <MetricsHistory isAdmin={user?.role === 'admin'} />
          {/if}
        {:else if activeTab === 'store'}
          <StoreTab />
        {:else if activeTab === 'logs'}
          <LogsTab />
        {:else if activeTab === 'websites'}
          <WebsitesTab />
        {:else if activeTab === 'docker'}
          <DockerTab />
        {:else if activeTab === 'databases'}
          <DatabasesTab />
        {:else if activeTab === 'firewall'}
          <FirewallTab />
        {:else if activeTab === 'wireguard'}
          <WireGuardTab />
        {:else if activeTab === 'sec_audit'}
          <SecurityAuditTab />
        {:else if activeTab === 'files'}
          <FilesTab />
        {:else if activeTab === 'cron'}
          <CronTab />
        {:else if activeTab === 'terminal'}
          <TerminalTab />
        {:else if activeTab === 'deploy'}
          <DeployTab />
        {:else if activeTab === 'cluster'}
          <ClusterTab ownNodeToken={user.node_token || ''} />
        {:else if activeTab === 'services'}
          <section class="card" style="margin-bottom: 14px;">
            <div class="row-between" style="margin-bottom: 12px; gap: 10px; flex-wrap: wrap;">
              <div>
                <h2 class="section-title" style="margin: 0;">LEMBARA Managed Apps (Node / Go / Rust)</h2>
                <div class="muted" style="font-size: 12px;">Pengganti PM2 &amp; Supervisor berbasis systemd native dengan cgroups v2 limit</div>
              </div>
              <button
                class="btn btn-primary btn-sm"
                onclick={() => { editingApp = null; appWizardOpen = true; }}
              >
                + Buat App Daemon (Node/Go/Rust)
              </button>
            </div>

            {#if !managedApps.length}
              <div class="muted" style="font-size: 12.5px;">Belum ada managed app daemon. Klik <strong>+ Buat App Daemon</strong> untuk mendaftarkan aplikasi Node.js, Go, Rust, atau Python.</div>
            {:else}
              <div class="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Unit</th>
                      <th>Runtime</th>
                      <th>Status</th>
                      <th>Working Dir &amp; Limits</th>
                      <th>Aksi</th>
                    </tr>
                  </thead>
                  <tbody>
                    {#each managedApps as app}
                      <tr>
                        <td class="mono"><strong>{app.unit}</strong></td>
                        <td><span class="badge badge-muted">{app.runtime.toUpperCase()}</span></td>
                        <td>
                          <span class="badge {app.active === 'active' ? 'badge-ok' : 'badge-warn'}">
                            {app.active}
                          </span>
                        </td>
                        <td class="mono muted" style="font-size: 11.5px;">
                          {app.working_dir}
                          {#if app.memory_max_mb} · RAM {app.memory_max_mb}M{/if}
                          {#if app.cpu_quota_percent} · CPU {app.cpu_quota_percent}%{/if}
                        </td>
                        <td>
                          <div style="display: flex; gap: 5px; flex-wrap: wrap;">
                            <button class="btn btn-sm" onclick={() => runServiceAction(app.unit, 'start')}>Start</button>
                            <button class="btn btn-sm" onclick={() => runServiceAction(app.unit, 'restart')}>Restart</button>
                            <button class="btn btn-sm" onclick={() => openLogs(app.unit)}>Logs</button>
                            <button class="btn btn-sm" onclick={() => { editingApp = app; appWizardOpen = true; }}>Edit</button>
                            <button class="btn btn-sm btn-danger" onclick={() => deleteManagedApp(app.slug)}>Hapus</button>
                          </div>
                        </td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
              </div>
            {/if}
          </section>

          <section class="card">
            <div class="row-between" style="margin-bottom: 14px; gap: 12px; flex-wrap: wrap;">
              <h2 class="section-title" style="margin: 0;">Systemd Services</h2>
              <div style="display: flex; gap: 8px; flex: 1; max-width: 420px;">
                <input class="input" placeholder="Cari service..." bind:value={serviceSearch} />
                <button class="btn" onclick={loadServices}>Refresh</button>
              </div>
            </div>

            {#if serviceToast}
              <div class={serviceToast.startsWith('Error:') ? 'alert-danger' : 'alert-info'}>{serviceToast}</div>
            {/if}

            {#if !servicesData.supported}
              <div class="muted">{servicesData.message || 'Systemd tidak tersedia di OS ini.'}</div>
            {:else}
              <div class="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Unit</th>
                      <th>Status</th>
                      <th>Description</th>
                      <th>Aksi</th>
                    </tr>
                  </thead>
                  <tbody>
                    {#each filteredServices as s}
                      <tr>
                        <td class="mono">{s.unit}</td>
                        <td>
                          <span class="badge {s.active === 'active' ? 'badge-ok' : s.active === 'failed' ? 'badge-danger' : 'badge-muted'}">
                            {s.active} ({s.sub})
                          </span>
                        </td>
                        <td class="muted">{s.description}</td>
                        <td>
                          <div style="display: flex; gap: 6px; flex-wrap: wrap;">
                            <button class="btn btn-sm" onclick={() => openLogs(s.unit)}>Logs</button>
                            <button class="btn btn-sm" onclick={() => setServiceLimits(s.unit)}>Guard</button>
                            <button class="btn btn-sm" disabled={serviceBusy !== ''} onclick={() => runServiceAction(s.unit, 'restart')}>
                              Restart
                            </button>
                            {#if s.active === 'active'}
                              <button class="btn btn-sm btn-danger" disabled={serviceBusy !== ''} onclick={() => runServiceAction(s.unit, 'stop')}>
                                Stop
                              </button>
                            {:else}
                              <button class="btn btn-sm" disabled={serviceBusy !== ''} onclick={() => runServiceAction(s.unit, 'start')}>
                                Start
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
          </section>
        {:else if activeTab === 'audit'}
          <section class="card">
            <div class="row-between" style="margin-bottom: 14px;">
              <h2 class="section-title" style="margin: 0;">Immutable Audit Log</h2>
              <button class="btn btn-sm" onclick={loadAudit}>Refresh</button>
            </div>
            <div class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Waktu</th>
                    <th>User</th>
                    <th>IP</th>
                    <th>Aksi</th>
                    <th>Target</th>
                    <th>Status</th>
                    <th>Detail</th>
                  </tr>
                </thead>
                <tbody>
                  {#each auditEntries as a}
                    <tr>
                      <td class="mono muted">{a.timestamp.replace('T', ' ').slice(0, 19)}</td>
                      <td class="mono">{a.username}</td>
                      <td class="mono">{a.ip}</td>
                      <td class="mono">{a.action}</td>
                      <td class="mono">{a.target}</td>
                      <td>
                        <span class="badge {a.status === 'OK' ? 'badge-ok' : 'badge-danger'}">{a.status}</span>
                      </td>
                      <td class="muted">{a.detail}</td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            </div>
          </section>
        {:else if activeTab === 'account'}
          <AccountTab {user} onUserRefresh={checkAuth} />
        {/if}
      </main>
    </div>
  </div>

  <TaskDrawer
    open={taskDrawerOpen}
    onclose={() => { taskDrawerOpen = false; }}
    oncountchange={(n) => { runningTasks = n; }}
  />

  <AppDaemonModal
    open={appWizardOpen}
    {editingApp}
    onclose={() => { appWizardOpen = false; editingApp = null; }}
    onsaved={(msg) => { serviceToast = msg; loadServices(); }}
  />

  <TerminalDrawer
    open={termDrawerOpen}
    onclose={() => { termDrawerOpen = false; }}
  />

  {#if cmdOpen}
    <div
      class="modal-backdrop"
      onclick={() => (cmdOpen = false)}
      onkeydown={(e) => e.key === 'Escape' && (cmdOpen = false)}
      role="presentation"
    >
      <div
        class="card cmd-modal"
        onclick={(e) => e.stopPropagation()}
        onkeydown={(e) => e.stopPropagation()}
        role="dialog"
        aria-modal="true"
        tabindex="-1"
      >
        <input
          class="input"
          placeholder="Cari modul, domain, database, container, atau node..."
          bind:value={cmdQuery}
        />
        <div class="cmd-list">
          {#each cmdResults as item}
            <button class="cmd-item" onclick={() => selectTab(item.id)}>
              <span>{item.label}</span>
              <span class="muted" style="font-size: 11px;">{item.group}</span>
            </button>
          {/each}
        </div>
      </div>
    </div>
  {/if}

  {#if logModal.open}
    <div
      class="modal-backdrop"
      onclick={() => (logModal.open = false)}
      onkeydown={(e) => e.key === 'Escape' && (logModal.open = false)}
      role="presentation"
    >
      <div
        class="card modal"
        onclick={(e) => e.stopPropagation()}
        onkeydown={(e) => e.stopPropagation()}
        role="dialog"
        aria-modal="true"
        tabindex="-1"
      >
        <div class="row-between" style="margin-bottom: 12px;">
          <h3 class="mono">Logs: {logModal.unit}</h3>
          <button class="btn btn-sm" onclick={() => (logModal.open = false)}>Tutup</button>
        </div>
        <pre class="log-box mono">{logModal.loading ? 'Mengambil journalctl...' : logModal.logs}</pre>
      </div>
    </div>
  {/if}
{/if}

<style>
  .center-screen { min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 20px; }
  .login-card { width: 100%; max-width: 370px; display: flex; flex-direction: column; gap: 15px; }
  .brand-row { display: flex; align-items: center; gap: 12px; margin-bottom: 4px; }
  .brand-row h1 { font-size: 18px; letter-spacing: 0.08em; font-weight: 700; }
  .sub { font-size: 12px; color: var(--muted); }
  .logo-mark {
    width: 36px; height: 36px; border-radius: 8px;
    background: #fafafa; color: #09090b;
    display: flex; align-items: center; justify-content: center;
    font-weight: 800; font-size: 17px; flex-shrink: 0;
  }
  .logo-mark.sm { width: 30px; height: 30px; font-size: 14px; border-radius: 7px; }
  .field { display: flex; flex-direction: column; gap: 6px; font-size: 12.5px; color: var(--muted); }
  .full { width: 100%; padding: 9px; }

  .layout { display: flex; min-height: 100vh; }
  .sidebar {
    width: 236px; flex-shrink: 0;
    background: var(--code-bg);
    border-right: 1px solid var(--border);
    display: flex; flex-direction: column;
    position: sticky; top: 0; height: 100vh;
    z-index: 40;
  }
  .sidebar-brand {
    display: flex; align-items: center; gap: 10px;
    padding: 14px 16px; border-bottom: 1px solid var(--border);
  }
  .brand-name { font-weight: 700; letter-spacing: 0.08em; font-size: 13.5px; }
  .brand-ver { font-size: 11px; color: var(--muted); }

  .nav-scroll { flex: 1; overflow-y: auto; padding: 12px 10px; display: flex; flex-direction: column; gap: 16px; }
  .nav-group { display: flex; flex-direction: column; gap: 2px; }
  .nav-group-label {
    font-size: 10.5px; font-weight: 600; text-transform: uppercase;
    letter-spacing: 0.08em; color: #63636e; padding: 0 10px 6px;
  }
  .nav-item {
    display: flex; align-items: center; gap: 9px; width: 100%;
    padding: 7px 10px; border-radius: 7px; border: 1px solid transparent;
    background: transparent; color: var(--muted); cursor: pointer;
    font-size: 13px; font-weight: 500; text-align: left;
    transition: background 0.1s ease, color 0.1s ease;
  }
  .nav-item:hover { background: #16161b; color: var(--text); }
  .nav-item.active {
    background: var(--surface-2); color: var(--code-text); border-color: #2b2b34;
  }
  .nav-icon { width: 15px; height: 15px; flex-shrink: 0; opacity: 0.82; }
  .nav-item.active .nav-icon { opacity: 1; color: #10b981; }

  .sidebar-footer {
    padding: 12px 14px; border-top: 1px solid var(--border);
    display: flex; align-items: center; justify-content: space-between; gap: 8px;
  }

  .workspace { flex: 1; min-width: 0; display: flex; flex-direction: column; }
  .topbar {
    position: sticky; top: 0; z-index: 30;
    background: rgba(9, 9, 11, 0.86); backdrop-filter: blur(10px);
    border-bottom: 1px solid var(--border);
    padding: 10px 22px; min-height: 56px;
    display: flex; align-items: center; justify-content: space-between; gap: 12px;
  }
  .topbar-left, .topbar-right { display: flex; align-items: center; gap: 12px; }
  .page-title { font-size: 15px; font-weight: 600; letter-spacing: -0.01em; }
  .host-meta { font-size: 11.5px; color: var(--muted); }
  .menu-btn { display: none; }

  .content { padding: 20px 22px 48px; max-width: 1360px; width: 100%; display: flex; flex-direction: column; gap: 16px; }
  .grid-4 { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 14px; }
  .grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 14px; }
  .metric-label { font-size: 11.5px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }
  .metric-val { font-size: 26px; font-weight: 700; margin: 4px 0 2px; letter-spacing: -0.02em; }
  .metric-sub { font-size: 12px; color: var(--muted); }
  .truncate { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .spark { width: 100%; height: 42px; margin-top: 10px; }

  .section-title { font-size: 14.5px; font-weight: 600; margin-bottom: 12px; letter-spacing: -0.01em; }
  .stack { display: flex; flex-direction: column; gap: 12px; }
  .row-between { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .muted { color: var(--muted); }

  .bar-bg { height: 6px; border-radius: 99px; background: var(--surface-2); overflow: hidden; margin-top: 6px; }
  .bar-fill { height: 100%; background: #fafafa; border-radius: 99px; transition: width 0.3s ease; }
  .bar-fill.danger { background: var(--danger); }

  .live-dot { width: 6px; height: 6px; border-radius: 50%; background: currentColor; display: inline-block; }

  .alert-danger {
    padding: 9px 12px; border-radius: 7px; font-size: 12.5px;
    background: rgba(239, 68, 68, 0.1); border: 1px solid rgba(239, 68, 68, 0.3); color: #f87171;
  }
  .alert-info {
    padding: 9px 12px; border-radius: 7px; font-size: 12.5px; margin-bottom: 12px;
    background: rgba(16, 185, 129, 0.1); border: 1px solid rgba(16, 185, 129, 0.3); color: #34d399;
  }

  .modal-backdrop {
    position: fixed; inset: 0; background: rgba(0, 0, 0, 0.78);
    display: flex; align-items: center; justify-content: center; padding: 20px; z-index: 60;
  }
  .modal { width: 100%; max-width: 860px; max-height: 82vh; display: flex; flex-direction: column; }
  .cmd-modal { width: 100%; max-width: 480px; display: flex; flex-direction: column; gap: 10px; }
  .cmd-list { display: flex; flex-direction: column; gap: 3px; max-height: 320px; overflow-y: auto; }
  .cmd-item {
    display: flex; align-items: center; justify-content: space-between;
    padding: 9px 12px; border-radius: 7px; border: 1px solid transparent;
    background: transparent; color: var(--text); cursor: pointer; font-size: 13px;
  }
  .cmd-item:hover { background: var(--surface-2); border-color: var(--border-strong); }
  .log-box {
    background: var(--code-bg); border: 1px solid var(--border); border-radius: 8px;
    padding: 12px; font-size: 12px; overflow: auto; max-height: 62vh; white-space: pre-wrap; color: var(--code-text);
  }

  .drawer-backdrop { display: none; }
  @media (max-width: 900px) {
    .menu-btn { display: inline-flex; }
    .sidebar {
      position: fixed; left: 0; top: 0; bottom: 0;
      transform: translateX(-100%); transition: transform 0.18s ease;
    }
    .sidebar.open { transform: translateX(0); }
    .drawer-backdrop {
      display: block; position: fixed; inset: 0; background: rgba(0, 0, 0, 0.65); z-index: 35;
    }
    .topbar, .content { padding-left: 14px; padding-right: 14px; }
  }
</style>

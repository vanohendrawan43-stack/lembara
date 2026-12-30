<script>
  import { Terminal } from '@xterm/xterm';
  import { FitAddon } from '@xterm/addon-fit';
  import '@xterm/xterm/css/xterm.css';
  import { wsUrl } from '../lib/api.js';

  let { open = false, onclose = () => {} } = $props();

  let containerEl = $state(null);
  let expanded = $state(false);
  let connected = $state(false);
  let term = null;
  let fitAddon = null;
  let ws = null;

  function sendResize() {
    if (ws && ws.readyState === WebSocket.OPEN && term) {
      ws.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }));
    }
  }

  function connect() {
    if (!term) return;
    if (ws) {
      try { ws.close(); } catch {}
    }
    term.reset();
    term.writeln('\x1b[36m[LEMBARA Floating Terminal]\x1b[0m Menghubungkan PTY...');
    ws = new WebSocket(wsUrl('/terminal/ws'));
    ws.onopen = () => {
      connected = true;
      fitAddon?.fit();
      sendResize();
    };
    ws.onmessage = (ev) => {
      term?.write(ev.data);
    };
    ws.onclose = () => {
      connected = false;
      term?.writeln('\r\n\x1b[33m[Koneksi terminal ditutup]\x1b[0m');
    };
  }

  function clearTerm() {
    term?.clear();
  }

  function toggleExpand() {
    expanded = !expanded;
    setTimeout(() => {
      fitAddon?.fit();
      sendResize();
    }, 60);
  }

  $effect(() => {
    if (!open || !containerEl) return;

    term = new Terminal({
      cursorBlink: true,
      fontSize: 12.5,
      fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace',
      theme: {
        background: '#070a10',
        foreground: '#e2e8f0',
        cursor: '#38bdf8',
      },
    });
    fitAddon = new FitAddon();
    term.loadAddon(fitAddon);
    term.open(containerEl);
    fitAddon.fit();

    term.onData((data) => {
      if (ws && ws.readyState === WebSocket.OPEN) {
        ws.send(data);
      }
    });

    const onResize = () => {
      fitAddon?.fit();
      sendResize();
    };
    window.addEventListener('resize', onResize);
    connect();

    return () => {
      window.removeEventListener('resize', onResize);
      if (ws) {
        try { ws.close(); } catch {}
        ws = null;
      }
      if (term) {
        term.dispose();
        term = null;
      }
      fitAddon = null;
      connected = false;
    };
  });
</script>

{#if open}
  <section class={['term-drawer', expanded && 'expanded']}>
    <div class="term-drawer-head">
      <div style="display: flex; align-items: center; gap: 8px;">
        <strong class="mono" style="font-size: 12.5px;">&gt;_ Floating Terminal</strong>
        <span class="badge {connected ? 'badge-ok' : 'badge-warn'}">
          {connected ? 'Connected' : 'Disconnected'}
        </span>
      </div>
      <div style="display: flex; gap: 6px;">
        <button class="btn btn-sm" onclick={connect}>Reconnect</button>
        <button class="btn btn-sm" onclick={clearTerm}>Clear</button>
        <button class="btn btn-sm" onclick={toggleExpand}>
          {expanded ? 'Normal (320px)' : 'Lebar (60vh)'}
        </button>
        <button class="btn btn-sm" onclick={onclose}>Tutup ✕</button>
      </div>
    </div>
    <div class="term-drawer-body" bind:this={containerEl}></div>
  </section>
{/if}

<style>
  .term-drawer {
    position: fixed;
    left: 0;
    right: 0;
    bottom: 0;
    height: 320px;
    background: #070a10;
    border-top: 1px solid var(--border-strong);
    z-index: 58;
    display: flex;
    flex-direction: column;
    box-shadow: 0 -10px 30px rgba(0, 0, 0, 0.5);
  }
  .term-drawer.expanded {
    height: 60vh;
  }
  .term-drawer-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 7px 14px;
    background: var(--surface);
    border-bottom: 1px solid var(--border);
  }
  .term-drawer-body {
    flex: 1;
    padding: 6px 10px;
    overflow: hidden;
  }
</style>

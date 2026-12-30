<script>
  import { onMount } from 'svelte';
  import { Terminal } from '@xterm/xterm';
  import { FitAddon } from '@xterm/addon-fit';
  import '@xterm/xterm/css/xterm.css';
  import { wsUrl } from '../lib/api.js';

  let containerEl;
  let connected = $state(false);
  let term = null;
  let fitAddon = null;
  let ws = null;

  function connect() {
    if (ws) {
      try { ws.close(); } catch {}
    }
    term.reset();
    term.writeln('\x1b[36m[LEMBARA PTY]\x1b[0m Menghubungkan ke shell server...');
    ws = new WebSocket(wsUrl('/terminal/ws'));
    ws.onopen = () => {
      connected = true;
      fitAddon.fit();
      sendResize();
    };
    ws.onmessage = (ev) => {
      term.write(ev.data);
    };
    ws.onclose = () => {
      connected = false;
      term.writeln('\r\n\x1b[33m[Koneksi terminal ditutup]\x1b[0m');
    };
  }

  function sendResize() {
    if (ws && ws.readyState === WebSocket.OPEN && term) {
      ws.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }));
    }
  }

  onMount(() => {
    term = new Terminal({
      cursorBlink: true,
      fontSize: 13,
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
      fitAddon.fit();
      sendResize();
    };
    window.addEventListener('resize', onResize);
    connect();

    return () => {
      window.removeEventListener('resize', onResize);
      if (ws) try { ws.close(); } catch {}
      if (term) term.dispose();
    };
  });
</script>

<div class="card">
  <div class="row-between" style="margin-bottom: 12px;">
    <div style="display: flex; align-items: center; gap: 10px;">
      <h2 class="section-title" style="margin: 0;">Web Terminal (Native PTY)</h2>
      <span class="badge {connected ? 'badge-ok' : 'badge-warn'}">
        {connected ? 'Connected' : 'Disconnected'}
      </span>
    </div>
    <button class="btn btn-sm" onclick={connect}>Reconnect</button>
  </div>
  <div class="term-wrap" bind:this={containerEl}></div>
</div>

<style>
  .row-between { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .section-title { font-size: 15px; font-weight: 600; }
  .term-wrap {
    height: 62vh; min-height: 360px; background: #070a10;
    border: 1px solid var(--border); border-radius: 8px; padding: 8px; overflow: hidden;
  }
</style>

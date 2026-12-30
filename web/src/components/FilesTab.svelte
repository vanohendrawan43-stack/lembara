<script>
  import { onMount } from 'svelte';
  import { apiFetch, apiUrl, formatBytes, triggerDownload } from '../lib/api.js';

  let currentPath = $state('');
  let parentPath = $state(null);
  let entries = $state([]);
  let pathInput = $state('');
  let loading = $state(false);
  let uploading = $state(false);
  let openingPath = $state('');
  let errMsg = $state('');
  let toast = $state('');

  let fileInputEl = $state(null);
  let editor = $state({ open: false, path: '', content: '', saving: false });

  export async function browse(targetPath = '') {
    loading = true;
    errMsg = '';
    try {
      const q = targetPath ? `?path=${encodeURIComponent(targetPath)}` : '';
      const res = await apiFetch(`/files/list${q}`);
      currentPath = res.path;
      pathInput = res.path;
      parentPath = res.parent;
      entries = res.entries || [];
    } catch (e) {
      errMsg = e.message;
    } finally {
      loading = false;
    }
  }

  async function openEditor(filePath) {
    errMsg = '';
    toast = '';
    openingPath = filePath;
    try {
      const res = await apiFetch(`/files/read?path=${encodeURIComponent(filePath)}`);
      editor = { open: true, path: res.path, content: res.content, saving: false };
    } catch (e) {
      errMsg = e.message;
    } finally {
      openingPath = '';
    }
  }

  async function saveEditor() {
    editor.saving = true;
    errMsg = '';
    toast = '';
    try {
      await apiFetch('/files/write', {
        method: 'POST',
        body: JSON.stringify({ path: editor.path, content: editor.content }),
      });
      toast = `File disimpan: ${editor.path}`;
      editor.open = false;
      await browse(currentPath);
    } catch (e) {
      errMsg = e.message;
    } finally {
      editor.saving = false;
    }
  }

  async function handleUpload(e) {
    const files = e.target.files;
    if (!files || !files.length) return;
    uploading = true;
    errMsg = '';
    toast = '';
    try {
      const form = new FormData();
      for (const f of files) {
        form.append('file', f, f.name);
      }
      const res = await fetch(apiUrl(`/files/upload?dir=${encodeURIComponent(currentPath)}`), {
        method: 'POST',
        credentials: 'include',
        body: form,
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      toast = `${data.files?.length || 1} file berhasil diunggah.`;
      await browse(currentPath);
    } catch (err) {
      errMsg = err.message;
    } finally {
      uploading = false;
      e.target.value = '';
    }
  }

  function downloadFile(item) {
    triggerDownload(apiUrl(`/files/download?path=${encodeURIComponent(item.path)}`));
  }

  async function chmodItem(item) {
    const mode = prompt(`Ubah permission (chmod octal) untuk "${item.name}":`, item.mode || '0644');
    if (!mode || !mode.trim()) return;
    errMsg = '';
    toast = '';
    try {
      const res = await apiFetch('/files/chmod', {
        method: 'POST',
        body: JSON.stringify({ path: item.path, mode: mode.trim() }),
      });
      toast = res.message || `Permission diperbarui.`;
      await browse(currentPath);
    } catch (e) {
      errMsg = e.message;
    }
  }

  async function compressItem(item) {
    errMsg = '';
    toast = '';
    try {
      const res = await apiFetch('/files/compress', {
        method: 'POST',
        body: JSON.stringify({ path: item.path }),
      });
      toast = `Arsip dibuat: ${res.archive}`;
      await browse(currentPath);
    } catch (e) {
      errMsg = e.message;
    }
  }

  async function extractItem(item) {
    errMsg = '';
    toast = '';
    try {
      const res = await apiFetch('/files/extract', {
        method: 'POST',
        body: JSON.stringify({ path: item.path }),
      });
      toast = res.message || 'Arsip diekstrak.';
      await browse(currentPath);
    } catch (e) {
      errMsg = e.message;
    }
  }

  function isArchive(name) {
    const n = name.toLowerCase();
    return n.endsWith('.tar.gz') || n.endsWith('.tgz') || n.endsWith('.zip');
  }

  async function createFolder() {
    const name = prompt('Nama folder baru:');
    if (!name || !name.trim()) return;
    const sep = currentPath.includes('\\') ? '\\' : '/';
    const full = `${currentPath.replace(/[/\\]+$/, '')}${sep}${name.trim()}`;
    try {
      await apiFetch('/files/mkdir', { method: 'POST', body: JSON.stringify({ path: full }) });
      toast = `Folder dibuat: ${name.trim()}`;
      await browse(currentPath);
    } catch (e) {
      errMsg = e.message;
    }
  }

  async function createNewFile() {
    const name = prompt('Nama file baru (contoh: config.toml):');
    if (!name || !name.trim()) return;
    const sep = currentPath.includes('\\') ? '\\' : '/';
    const full = `${currentPath.replace(/[/\\]+$/, '')}${sep}${name.trim()}`;
    editor = { open: true, path: full, content: '', saving: false };
  }

  async function removeEntry(item) {
    if (!confirm(`Yakin ingin menghapus ${item.is_dir ? 'folder' : 'file'} "${item.name}"?`)) return;
    try {
      await apiFetch('/files/delete', { method: 'POST', body: JSON.stringify({ path: item.path }) });
      toast = `Berhasil dihapus: ${item.name}`;
      await browse(currentPath);
    } catch (e) {
      errMsg = e.message;
    }
  }

  function handleKey(e) {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') {
      e.preventDefault();
      saveEditor();
    }
  }

  onMount(() => { browse(''); });
</script>

<div class="card">
  <div class="toolbar">
    <button class="btn btn-sm" disabled={!parentPath || loading} onclick={() => browse(parentPath)}>
      ↑ Up
    </button>
    <form class="path-form" onsubmit={(e) => { e.preventDefault(); browse(pathInput); }}>
      <input class="input mono" bind:value={pathInput} />
      <button class="btn btn-sm" type="submit">Go</button>
    </form>
    <input
      type="file"
      multiple
      bind:this={fileInputEl}
      onchange={handleUpload}
      style="display: none;"
    />
    <button class="btn btn-primary btn-sm" disabled={uploading} onclick={() => fileInputEl?.click()}>
      {uploading ? 'Mengunggah...' : '↑ Upload'}
    </button>
    <button class="btn btn-sm" onclick={createFolder}>+ Folder</button>
    <button class="btn btn-sm" onclick={createNewFile}>+ File</button>
    <button class="btn btn-sm" onclick={() => browse(currentPath)}>Refresh</button>
  </div>

  {#if toast}<div class="alert-info">{toast}</div>{/if}
  {#if errMsg}<div class="alert-danger">{errMsg}</div>{/if}

  <div class="table-wrap">
    <table>
      <thead>
        <tr>
          <th>Nama</th>
          <th>Ukuran</th>
          <th>Chmod</th>
          <th>Diubah (UTC)</th>
          <th>Aksi</th>
        </tr>
      </thead>
      <tbody>
        {#each entries as item}
          <tr>
            <td class="mono">
              {#if item.is_dir}
                <button type="button" class="link-btn" onclick={() => browse(item.path)}>
                  📁 {item.name}/{#if item.is_symlink} <span class="muted">↗</span>{/if}
                </button>
              {:else}
                <button type="button" class="link-btn" onclick={() => openEditor(item.path)}>
                  📄 {item.name}{#if item.is_symlink} <span class="muted">↗</span>{/if}
                </button>
              {/if}
            </td>
            <td class="mono muted">{item.is_dir ? '-' : formatBytes(item.size)}</td>
            <td class="mono">
              <button type="button" class="badge badge-muted mode-btn" onclick={() => chmodItem(item)} title="Klik untuk chmod">
                {item.mode || '-'}
              </button>
            </td>
            <td class="mono muted">{item.modified}</td>
            <td>
              <div style="display: flex; gap: 5px; flex-wrap: wrap;">
                {#if !item.is_dir}
                  <button type="button" class="btn btn-sm" disabled={openingPath === item.path} onclick={() => openEditor(item.path)}>
                    {openingPath === item.path ? '...' : 'Edit'}
                  </button>
                  <button type="button" class="btn btn-sm" onclick={() => downloadFile(item)}>Unduh</button>
                  {#if isArchive(item.name)}
                    <button type="button" class="btn btn-sm" onclick={() => extractItem(item)}>Extract</button>
                  {/if}
                {/if}
                <button type="button" class="btn btn-sm" onclick={() => compressItem(item)}>Tar.gz</button>
                <button type="button" class="btn btn-sm btn-danger" onclick={() => removeEntry(item)}>Hapus</button>
              </div>
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
</div>

{#if toast || errMsg}
  <div class="floating-notice {errMsg ? 'err' : 'ok'}">
    <span>{errMsg || toast}</span>
    <button type="button" class="notice-close" onclick={() => { errMsg = ''; toast = ''; }}>✕</button>
  </div>
{/if}

{#if editor.open}
  <div class="modal-backdrop" role="presentation">
    <div class="card modal" role="dialog" aria-modal="true" tabindex="-1">
      <div class="row-between" style="margin-bottom: 10px;">
        <div class="mono" style="font-size: 13px; word-break: break-all;">{editor.path}</div>
        <div style="display: flex; gap: 8px;">
          <button class="btn btn-primary btn-sm" disabled={editor.saving} onclick={saveEditor}>
            {editor.saving ? 'Menyimpan...' : 'Simpan (Ctrl+S)'}
          </button>
          <button class="btn btn-sm" onclick={() => (editor.open = false)}>Tutup</button>
        </div>
      </div>
      <textarea
        class="editor mono"
        bind:value={editor.content}
        onkeydown={handleKey}
        spellcheck="false"
      ></textarea>
    </div>
  </div>
{/if}

<style>
  .toolbar { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 14px; }
  .path-form { display: flex; gap: 6px; flex: 1; min-width: 220px; }
  .link-btn {
    background: none; border: none; color: var(--text); cursor: pointer;
    font: inherit; text-align: left; padding: 0;
  }
  .link-btn:hover { color: var(--accent); text-decoration: underline; }
  .mode-btn { border: none; cursor: pointer; }
  .mode-btn:hover { background: rgba(56, 189, 248, 0.2); color: var(--accent); }
  .muted { color: var(--muted); }
  .row-between { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .alert-danger {
    padding: 10px 12px; border-radius: 8px; font-size: 13px; margin-bottom: 12px;
    background: rgba(248, 113, 113, 0.12); border: 1px solid rgba(248, 113, 113, 0.35); color: var(--danger);
  }
  .alert-info {
    padding: 10px 12px; border-radius: 8px; font-size: 13px; margin-bottom: 12px;
    background: rgba(56, 189, 248, 0.12); border: 1px solid rgba(56, 189, 248, 0.35); color: var(--accent);
  }
  .modal-backdrop {
    position: fixed; inset: 0; background: rgba(0, 0, 0, 0.78);
    display: flex; align-items: center; justify-content: center; padding: 18px; z-index: 80;
  }
  .modal { width: 100%; max-width: 980px; height: 82vh; display: flex; flex-direction: column; }
  .editor {
    flex: 1; width: 100%; background: #09090b; color: #e4e4e7;
    border: 1px solid var(--border); border-radius: 8px; padding: 12px;
    font-size: 13px; line-height: 1.5; resize: none; outline: none;
  }
  .floating-notice {
    position: fixed; bottom: 18px; right: 18px; z-index: 95;
    max-width: 420px; padding: 10px 14px; border-radius: 8px;
    display: flex; align-items: center; gap: 12px; font-size: 13px;
    box-shadow: 0 8px 28px rgba(0, 0, 0, 0.55);
  }
  .floating-notice.ok { background: #0d261e; border: 1px solid rgba(16, 185, 129, 0.5); color: #34d399; }
  .floating-notice.err { background: #291215; border: 1px solid rgba(239, 68, 68, 0.5); color: #f87171; }
  .notice-close { background: none; border: none; color: inherit; cursor: pointer; font-size: 14px; opacity: 0.8; }
</style>

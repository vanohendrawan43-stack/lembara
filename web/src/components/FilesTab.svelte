<script>
  import { onMount } from 'svelte';
  import { apiFetch, apiUrl, formatBytes, triggerDownload } from '../lib/api.js';
  import CodeEditor from './CodeEditor.svelte';

  let activeView = $state('explorer'); // explorer | trash
  let currentPath = $state('');
  let parentPath = $state(null);
  let entries = $state([]);
  let pathInput = $state('');
  let editingPath = $state(false);
  let loading = $state(false);
  let uploading = $state(false);
  let openingPath = $state('');
  let busy = $state('');
  let errMsg = $state('');
  let toast = $state('');

  // Multi-select & Clipboard
  let selectedPaths = $state([]);
  let clipboard = $state({ mode: '', paths: [] }); // mode: '' | 'copy' | 'move'
  let dirSizes = $state({}); // path -> DirSizeInfo

  // Drag & Drop upload
  let dragOver = $state(false);
  let fileInputEl = $state(null);

  // Recycle Bin
  let trashItems = $state([]);
  let loadingTrash = $state(false);

  // Search panel
  let showSearch = $state(false);
  let searchQuery = $state('');
  let searchContent = $state(false);
  let searchResults = $state([]);
  let searching = $state(false);

  // Remote URL download modal
  let showRemoteModal = $state(false);
  let remoteUrl = $state('');
  let remoteFilename = $state('');

  // Inline Preview modal (image/PDF)
  let preview = $state({ open: false, path: '', name: '', isPdf: false, url: '' });

  // Multi-Tab CodeMirror 6 IDE Editor
  let editorOpen = $state(false);
  let openTabs = $state([]); // [{ path, name, content, savedContent, saving }]
  let activeTabPath = $state('');
  let wordWrap = $state(false);

  let activeTab = $derived(openTabs.find((t) => t.path === activeTabPath) || null);
  let allSelected = $derived(
    entries.length > 0 && entries.every((e) => selectedPaths.includes(e.path))
  );

  let breadcrumbs = $derived.by(() => {
    if (!currentPath) return [];
    const isWin = currentPath.includes('\\');
    const sep = isWin ? '\\' : '/';
    if (!isWin) {
      const parts = currentPath.split('/').filter(Boolean);
      const list = [{ label: '/', path: '/' }];
      let acc = '';
      for (const p of parts) {
        acc += '/' + p;
        list.push({ label: p, path: acc });
      }
      return list;
    }
    const parts = currentPath.split('\\').filter(Boolean);
    const list = [];
    let acc = '';
    for (let i = 0; i < parts.length; i++) {
      acc = i === 0 ? parts[0] + sep : acc.replace(/\\+$/, '') + sep + parts[i];
      list.push({ label: parts[i], path: acc });
    }
    return list;
  });

  function basename(p) {
    const clean = (p || '').replace(/[/\\]+$/, '');
    const parts = clean.split(/[/\\]/);
    return parts[parts.length - 1] || clean || '/';
  }

  function isArchive(name) {
    const n = (name || '').toLowerCase();
    return n.endsWith('.tar.gz') || n.endsWith('.tgz') || n.endsWith('.zip');
  }

  function isPreviewable(name) {
    const ext = (name || '').toLowerCase().split('.').pop();
    return ['png', 'jpg', 'jpeg', 'gif', 'webp', 'ico', 'pdf'].includes(ext);
  }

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
      selectedPaths = [];
      editingPath = false;
    } catch (e) {
      errMsg = e.message;
    } finally {
      loading = false;
    }
  }

  async function loadTrash() {
    loadingTrash = true;
    try {
      const res = await apiFetch('/files/trash');
      trashItems = res.items || [];
    } catch (e) {
      errMsg = e.message;
    } finally {
      loadingTrash = false;
    }
  }

  function toggleSelectAll() {
    if (allSelected) {
      selectedPaths = [];
    } else {
      selectedPaths = entries.map((e) => e.path);
    }
  }

  function toggleSelect(path) {
    if (selectedPaths.includes(path)) {
      selectedPaths = selectedPaths.filter((p) => p !== path);
    } else {
      selectedPaths = [...selectedPaths, path];
    }
  }

  async function openEditor(filePath) {
    errMsg = '';
    toast = '';
    const existing = openTabs.find((t) => t.path === filePath);
    if (existing) {
      activeTabPath = existing.path;
      editorOpen = true;
      return;
    }
    openingPath = filePath;
    try {
      const res = await apiFetch(`/files/read?path=${encodeURIComponent(filePath)}`);
      const tab = {
        path: res.path,
        name: basename(res.path),
        content: res.content,
        savedContent: res.content,
        saving: false,
      };
      openTabs = [...openTabs, tab];
      activeTabPath = tab.path;
      editorOpen = true;
    } catch (e) {
      errMsg = e.message;
    } finally {
      openingPath = '';
    }
  }

  function updateActiveContent(newVal) {
    openTabs = openTabs.map((t) => (t.path === activeTabPath ? { ...t, content: newVal } : t));
  }

  async function saveActiveTab() {
    const tab = activeTab;
    if (!tab || tab.saving) return;
    openTabs = openTabs.map((t) => (t.path === tab.path ? { ...t, saving: true } : t));
    errMsg = '';
    toast = '';
    try {
      await apiFetch('/files/write', {
        method: 'POST',
        body: JSON.stringify({ path: tab.path, content: tab.content }),
      });
      openTabs = openTabs.map((t) =>
        t.path === tab.path ? { ...t, savedContent: tab.content, saving: false } : t
      );
      toast = `File disimpan: ${tab.name}`;
      await browse(currentPath);
    } catch (e) {
      errMsg = e.message;
      openTabs = openTabs.map((t) => (t.path === tab.path ? { ...t, saving: false } : t));
    }
  }

  function closeTab(path) {
    const tab = openTabs.find((t) => t.path === path);
    if (tab && tab.content !== tab.savedContent) {
      if (!confirm(`Tab "${tab.name}" memiliki perubahan yang belum disimpan. Tutup tetap?`)) return;
    }
    const next = openTabs.filter((t) => t.path !== path);
    openTabs = next;
    if (activeTabPath === path) {
      activeTabPath = next.length ? next[next.length - 1].path : '';
    }
    if (!next.length) {
      editorOpen = false;
    }
  }

  function closeEditorModal() {
    const dirtyCount = openTabs.filter((t) => t.content !== t.savedContent).length;
    if (dirtyCount > 0) {
      if (!confirm(`Ada ${dirtyCount} tab dengan perubahan belum disimpan. Tutup editor?`)) return;
    }
    editorOpen = false;
  }

  async function uploadFileList(fileList) {
    if (!fileList || !fileList.length) return;
    uploading = true;
    errMsg = '';
    toast = '';
    try {
      const form = new FormData();
      for (const f of fileList) {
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
    }
  }

  async function handleUpload(e) {
    await uploadFileList(e.target.files);
    e.target.value = '';
  }

  function handleDrop(e) {
    e.preventDefault();
    dragOver = false;
    if (e.dataTransfer?.files?.length) {
      uploadFileList(e.dataTransfer.files);
    }
  }

  function downloadFile(item) {
    triggerDownload(apiUrl(`/files/download?path=${encodeURIComponent(item.path)}`));
  }

  function openPreview(item) {
    const isPdf = item.name.toLowerCase().endsWith('.pdf');
    preview = {
      open: true,
      path: item.path,
      name: item.name,
      isPdf,
      url: apiUrl(`/files/preview?path=${encodeURIComponent(item.path)}`),
    };
  }

  async function renameItem(item) {
    const next = prompt(`Rename "${item.name}" menjadi:`, item.name);
    if (!next || !next.trim() || next.trim() === item.name) return;
    errMsg = '';
    toast = '';
    try {
      await apiFetch('/files/rename', {
        method: 'POST',
        body: JSON.stringify({ path: item.path, new_name: next.trim() }),
      });
      toast = `Berhasil rename menjadi "${next.trim()}"`;
      await browse(currentPath);
    } catch (e) {
      errMsg = e.message;
    }
  }

  async function calcSize(item) {
    busy = `size:${item.path}`;
    errMsg = '';
    try {
      const info = await apiFetch(`/files/dir-size?path=${encodeURIComponent(item.path)}`);
      dirSizes = { ...dirSizes, [item.path]: info };
    } catch (e) {
      errMsg = e.message;
    } finally {
      busy = '';
    }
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

  async function createFolder() {
    const name = prompt('Nama folder baru:');
    if (!name || !name.trim()) return;
    const sep = currentPath.includes('\\') ? '\\' : '/';
    const full = `${currentPath.replace(/[/\\]+$/, '')}${sep}${name.trim()}`;
    errMsg = '';
    toast = '';
    try {
      await apiFetch('/files/mkdir', { method: 'POST', body: JSON.stringify({ path: full }) });
      toast = `Folder dibuat: ${name.trim()}`;
      await browse(currentPath);
    } catch (e) {
      errMsg = e.message;
    }
  }

  function createNewFile() {
    const name = prompt('Nama file baru (contoh: config.toml):');
    if (!name || !name.trim()) return;
    const sep = currentPath.includes('\\') ? '\\' : '/';
    const full = `${currentPath.replace(/[/\\]+$/, '')}${sep}${name.trim()}`;
    const tab = { path: full, name: name.trim(), content: '', savedContent: '', saving: false };
    openTabs = [...openTabs.filter((t) => t.path !== full), tab];
    activeTabPath = full;
    editorOpen = true;
  }

  async function removeEntry(item) {
    if (!confirm(`Pindahkan ${item.is_dir ? 'folder' : 'file'} "${item.name}" ke Recycle Bin?`)) return;
    errMsg = '';
    toast = '';
    try {
      await apiFetch('/files/delete', {
        method: 'POST',
        body: JSON.stringify({ path: item.path, permanent: false }),
      });
      toast = `Dipindahkan ke Recycle Bin: ${item.name}`;
      await Promise.all([browse(currentPath), loadTrash()]);
    } catch (e) {
      errMsg = e.message;
    }
  }

  // Batch & Clipboard actions
  function setClipboard(mode) {
    if (!selectedPaths.length) return;
    clipboard = { mode, paths: [...selectedPaths] };
    toast = `${selectedPaths.length} item siap di-${mode === 'copy' ? 'salin (Copy)' : 'pindahkan (Cut)'}. Pindah ke folder tujuan lalu klik Paste.`;
  }

  async function pasteClipboard() {
    if (!clipboard.paths.length || !clipboard.mode) return;
    busy = 'paste';
    errMsg = '';
    toast = '';
    try {
      const ep = clipboard.mode === 'copy' ? '/files/copy' : '/files/move';
      const res = await apiFetch(ep, {
        method: 'POST',
        body: JSON.stringify({ paths: clipboard.paths, dest_dir: currentPath }),
      });
      toast = `${res.paths?.length || clipboard.paths.length} item berhasil di-${clipboard.mode === 'copy' ? 'salin' : 'pindahkan'}.`;
      if (clipboard.mode === 'move') clipboard = { mode: '', paths: [] };
      await browse(currentPath);
    } catch (e) {
      errMsg = e.message;
    } finally {
      busy = '';
    }
  }

  async function batchCompress() {
    if (!selectedPaths.length) return;
    const name = prompt('Nama arsip .tar.gz (kosongkan untuk otomatis):', '');
    if (name === null) return;
    busy = 'batch_compress';
    errMsg = '';
    toast = '';
    try {
      const res = await apiFetch('/files/batch-compress', {
        method: 'POST',
        body: JSON.stringify({
          paths: selectedPaths,
          archive_name: name.trim() || null,
        }),
      });
      toast = `Arsip batch dibuat: ${res.archive}`;
      await browse(currentPath);
    } catch (e) {
      errMsg = e.message;
    } finally {
      busy = '';
    }
  }

  async function batchTrash() {
    if (!selectedPaths.length) return;
    if (!confirm(`Pindahkan ${selectedPaths.length} item terpilih ke Recycle Bin?`)) return;
    busy = 'batch_trash';
    errMsg = '';
    toast = '';
    try {
      const res = await apiFetch('/files/batch-delete', {
        method: 'POST',
        body: JSON.stringify({ paths: selectedPaths, permanent: false }),
      });
      toast = `${res.count} item dipindahkan ke Recycle Bin.`;
      await Promise.all([browse(currentPath), loadTrash()]);
    } catch (e) {
      errMsg = e.message;
    } finally {
      busy = '';
    }
  }

  // Search
  async function runSearch(e) {
    e.preventDefault();
    if (!searchQuery.trim()) return;
    searching = true;
    errMsg = '';
    try {
      const qs = new URLSearchParams({
        dir: currentPath,
        q: searchQuery.trim(),
        content: String(searchContent),
      });
      const res = await apiFetch(`/files/search?${qs.toString()}`);
      searchResults = res.results || [];
    } catch (err) {
      errMsg = err.message;
    } finally {
      searching = false;
    }
  }

  // Remote URL Download
  async function submitRemoteDownload(e) {
    e.preventDefault();
    if (!remoteUrl.trim()) return;
    busy = 'remote_dl';
    errMsg = '';
    toast = '';
    try {
      const res = await apiFetch('/files/remote-download', {
        method: 'POST',
        body: JSON.stringify({
          dir: currentPath,
          url: remoteUrl.trim(),
          filename: remoteFilename.trim() || null,
        }),
      });
      toast = `Berhasil diunduh: ${basename(res.path)} (${formatBytes(res.size_bytes)})`;
      showRemoteModal = false;
      remoteUrl = '';
      remoteFilename = '';
      await browse(currentPath);
    } catch (err) {
      errMsg = err.message;
    } finally {
      busy = '';
    }
  }

  // Recycle Bin Actions
  async function restoreTrash(item) {
    errMsg = '';
    toast = '';
    try {
      const res = await apiFetch('/files/trash/restore', {
        method: 'POST',
        body: JSON.stringify({ id: item.id }),
      });
      toast = `Dipulihkan ke: ${res.path}`;
      await Promise.all([loadTrash(), browse(currentPath)]);
    } catch (e) {
      errMsg = e.message;
    }
  }

  async function deleteTrashPermanently(item) {
    if (!confirm(`Hapus PERMANEN "${basename(item.original_path)}" dari Recycle Bin?`)) return;
    errMsg = '';
    toast = '';
    try {
      await apiFetch('/files/trash/delete', {
        method: 'POST',
        body: JSON.stringify({ id: item.id }),
      });
      toast = 'Item dihapus permanen.';
      await loadTrash();
    } catch (e) {
      errMsg = e.message;
    }
  }

  async function emptyTrashAll() {
    if (!confirm(`Kosongkan SEMUA (${trashItems.length}) item di Recycle Bin secara permanen?`)) return;
    errMsg = '';
    toast = '';
    try {
      const res = await apiFetch('/files/trash/empty', { method: 'POST' });
      toast = `Recycle Bin dikosongkan (${res.deleted || 0} item dihapus permanen).`;
      await loadTrash();
    } catch (e) {
      errMsg = e.message;
    }
  }

  onMount(() => {
    browse('');
    loadTrash();
  });
</script>

<div class="stack">
  <!-- Header & Sub-Tabs -->
  <div class="card head-bar">
    <div class="subtabs">
      <button
        type="button"
        class={['stab', activeView === 'explorer' && 'active']}
        onclick={() => { activeView = 'explorer'; }}
      >
        File Explorer
      </button>
      <button
        type="button"
        class={['stab', activeView === 'trash' && 'active']}
        onclick={() => { activeView = 'trash'; loadTrash(); }}
      >
        Recycle Bin
        {#if trashItems.length > 0}
          <span class="trash-badge">{trashItems.length}</span>
        {/if}
      </button>
    </div>

    {#if openTabs.length > 0 && !editorOpen}
      <button type="button" class="btn btn-primary btn-sm" onclick={() => { editorOpen = true; }}>
        Buka Editor ({openTabs.length} tab)
      </button>
    {/if}
  </div>

  {#if activeView === 'explorer'}
    <div
      class={['card explorer-card', dragOver && 'drag-over']}
      ondragover={(e) => { e.preventDefault(); dragOver = true; }}
      ondragleave={(e) => { if (e.currentTarget === e.target) dragOver = false; }}
      ondrop={handleDrop}
      role="region"
      aria-label="File Explorer"
    >
      {#if dragOver}
        <div class="drop-overlay">
          <div class="drop-box">Lepaskan file di sini untuk mengunggah ke <span class="mono">{currentPath}</span></div>
        </div>
      {/if}

      <!-- Breadcrumb & Manual Path -->
      <div class="path-row">
        <button class="btn btn-sm" disabled={!parentPath || loading} onclick={() => browse(parentPath)}>
          ↑ Up
        </button>

        {#if editingPath}
          <form class="path-form" onsubmit={(e) => { e.preventDefault(); browse(pathInput); }}>
            <input class="input mono" bind:value={pathInput} />
            <button class="btn btn-primary btn-sm" type="submit">Go</button>
            <button class="btn btn-sm" type="button" onclick={() => { editingPath = false; pathInput = currentPath; }}>
              Batal
            </button>
          </form>
        {:else}
          <div class="breadcrumbs mono">
            {#each breadcrumbs as crumb, idx}
              {#if idx > 0}<span class="sep">/</span>{/if}
              <button type="button" class="crumb-btn" onclick={() => browse(crumb.path)}>
                {crumb.label}
              </button>
            {/each}
          </div>
          <button type="button" class="btn btn-sm" onclick={() => { editingPath = true; }} title="Edit path manual">
            ✎ Path
          </button>
        {/if}
      </div>

      <!-- Pro Toolbar -->
      <div class="toolbar">
        <input type="file" multiple bind:this={fileInputEl} onchange={handleUpload} style="display: none;" />
        <button class="btn btn-primary btn-sm" disabled={uploading} onclick={() => fileInputEl?.click()}>
          {uploading ? 'Mengunggah...' : '↑ Upload'}
        </button>
        <button class="btn btn-sm" onclick={createFolder}>+ Folder</button>
        <button class="btn btn-sm" onclick={createNewFile}>+ File</button>
        <button class="btn btn-sm" onclick={() => { showRemoteModal = true; }}>⬇ Remote URL</button>
        <button class={['btn btn-sm', showSearch && 'btn-primary']} onclick={() => { showSearch = !showSearch; }}>
          🔍 Search
        </button>
        <button class="btn btn-sm" onclick={() => browse(currentPath)}>Refresh</button>

        {#if clipboard.paths.length > 0}
          <div class="clip-pill">
            <span>{clipboard.mode === 'copy' ? 'Copy' : 'Cut'}: {clipboard.paths.length} item</span>
            <button class="btn btn-primary btn-sm" disabled={busy === 'paste'} onclick={pasteClipboard}>
              {busy === 'paste' ? 'Pasting...' : 'Paste di sini'}
            </button>
            <button class="btn btn-sm" onclick={() => { clipboard = { mode: '', paths: [] }; }}>✕</button>
          </div>
        {/if}
      </div>

      <!-- Multi-Select Action Bar -->
      {#if selectedPaths.length > 0}
        <div class="batch-bar">
          <span class="mono" style="font-size: 12px;"><strong>{selectedPaths.length}</strong> dipilih</span>
          <div style="display: flex; gap: 6px; flex-wrap: wrap;">
            <button class="btn btn-sm" onclick={() => setClipboard('copy')}>Copy</button>
            <button class="btn btn-sm" onclick={() => setClipboard('move')}>Cut</button>
            <button class="btn btn-sm" disabled={busy !== ''} onclick={batchCompress}>Compress .tar.gz</button>
            <button class="btn btn-sm btn-danger" disabled={busy !== ''} onclick={batchTrash}>Hapus ke Trash</button>
            <button class="btn btn-sm" onclick={() => { selectedPaths = []; }}>Batal Pilih</button>
          </div>
        </div>
      {/if}

      <!-- Search Panel -->
      {#if showSearch}
        <div class="search-panel">
          <form class="search-form" onsubmit={runSearch}>
            <input class="input" placeholder="Cari file di direktori ini (maks depth 8)..." bind:value={searchQuery} required />
            <label class="chk">
              <input type="checkbox" bind:checked={searchContent} /> Cari isi file
            </label>
            <button class="btn btn-primary btn-sm" type="submit" disabled={searching}>
              {searching ? 'Mencari...' : 'Cari'}
            </button>
          </form>
          {#if searchResults.length > 0}
            <div class="search-results">
              <div class="muted mono" style="font-size: 11px; margin-bottom: 6px;">
                Ditemukan {searchResults.length} hasil
              </div>
              {#each searchResults as hit}
                <div class="search-item">
                  <button
                    type="button"
                    class="link-btn mono"
                    onclick={() => (hit.is_dir ? browse(hit.path) : openEditor(hit.path))}
                  >
                    {hit.is_dir ? '📁' : '📄'} {hit.path}
                  </button>
                  {#if hit.snippet}
                    <div class="mono muted" style="font-size: 11px; margin-top: 2px;">{hit.snippet}</div>
                  {/if}
                </div>
              {/each}
            </div>
          {/if}
        </div>
      {/if}

      {#if toast}<div class="alert-info">{toast}</div>{/if}
      {#if errMsg}<div class="alert-danger">{errMsg}</div>{/if}

      <!-- File Table -->
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th style="width: 34px;">
                <input type="checkbox" checked={allSelected} onchange={toggleSelectAll} aria-label="Pilih semua" />
              </th>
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
                <td>
                  <input
                    type="checkbox"
                    checked={selectedPaths.includes(item.path)}
                    onchange={() => toggleSelect(item.path)}
                    aria-label={`Pilih ${item.name}`}
                  />
                </td>
                <td class="mono">
                  {#if item.is_dir}
                    <button type="button" class="link-btn" onclick={() => browse(item.path)}>
                      📁 {item.name}/{#if item.is_symlink} <span class="muted">↗</span>{/if}
                    </button>
                  {:else}
                    <button
                      type="button"
                      class="link-btn"
                      onclick={() => (isPreviewable(item.name) ? openPreview(item) : openEditor(item.path))}
                    >
                      {isPreviewable(item.name) ? '🖼️' : '📄'} {item.name}{#if item.is_symlink} <span class="muted">↗</span>{/if}
                    </button>
                  {/if}
                </td>
                <td class="mono muted">
                  {#if item.is_dir}
                    {#if dirSizes[item.path]}
                      <span title={`${dirSizes[item.path].files} file, ${dirSizes[item.path].dirs} folder`}>
                        {formatBytes(dirSizes[item.path].size_bytes)}{dirSizes[item.path].truncated ? '+' : ''}
                      </span>
                    {:else}
                      <button
                        type="button"
                        class="size-btn"
                        disabled={busy === `size:${item.path}`}
                        onclick={() => calcSize(item)}
                      >
                        {busy === `size:${item.path}` ? '...' : 'Hitung'}
                      </button>
                    {/if}
                  {:else}
                    {formatBytes(item.size)}
                  {/if}
                </td>
                <td class="mono">
                  <button type="button" class="badge badge-muted mode-btn" onclick={() => chmodItem(item)} title="Klik untuk chmod">
                    {item.mode || '-'}
                  </button>
                </td>
                <td class="mono muted">{item.modified}</td>
                <td>
                  <div style="display: flex; gap: 4px; flex-wrap: wrap;">
                    {#if !item.is_dir}
                      {#if isPreviewable(item.name)}
                        <button type="button" class="btn btn-sm" onclick={() => openPreview(item)}>Preview</button>
                      {:else}
                        <button type="button" class="btn btn-sm" disabled={openingPath === item.path} onclick={() => openEditor(item.path)}>
                          {openingPath === item.path ? '...' : 'Edit'}
                        </button>
                      {/if}
                      <button type="button" class="btn btn-sm" onclick={() => downloadFile(item)}>Unduh</button>
                      {#if isArchive(item.name)}
                        <button type="button" class="btn btn-sm" onclick={() => extractItem(item)}>Extract</button>
                      {/if}
                    {/if}
                    <button type="button" class="btn btn-sm" onclick={() => renameItem(item)}>Rename</button>
                    <button type="button" class="btn btn-sm" onclick={() => compressItem(item)}>Tar.gz</button>
                    <button type="button" class="btn btn-sm btn-danger" onclick={() => removeEntry(item)}>Trash</button>
                  </div>
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    </div>

  <!-- RECYCLE BIN VIEW -->
  {:else}
    <div class="card">
      <div class="row-between" style="margin-bottom: 12px; flex-wrap: wrap;">
        <h2 style="margin: 0; font-size: 14.5px;">Recycle Bin ({trashItems.length} item)</h2>
        <div style="display: flex; gap: 8px;">
          <button class="btn btn-sm" onclick={loadTrash} disabled={loadingTrash}>Refresh</button>
          <button class="btn btn-sm btn-danger" disabled={!trashItems.length} onclick={emptyTrashAll}>
            Kosongkan Trash
          </button>
        </div>
      </div>

      {#if toast}<div class="alert-info">{toast}</div>{/if}
      {#if errMsg}<div class="alert-danger">{errMsg}</div>{/if}

      {#if !trashItems.length}
        <div class="muted" style="padding: 16px 0;">Recycle Bin kosong.</div>
      {:else}
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Lokasi Asli</th>
                <th>Tipe</th>
                <th>Ukuran</th>
                <th>Dihapus Oleh</th>
                <th>Waktu (UTC)</th>
                <th>Aksi</th>
              </tr>
            </thead>
            <tbody>
              {#each trashItems as item}
                <tr>
                  <td class="mono" style="font-size: 12px; word-break: break-all;">{item.original_path}</td>
                  <td class="mono muted">{item.is_dir ? 'Folder' : 'File'}</td>
                  <td class="mono">{formatBytes(item.size_bytes)}</td>
                  <td class="mono muted">{item.deleted_by}</td>
                  <td class="mono muted" style="font-size: 11.5px;">{item.deleted_at.slice(0, 19).replace('T', ' ')}</td>
                  <td>
                    <div style="display: flex; gap: 6px;">
                      <button class="btn btn-primary btn-sm" onclick={() => restoreTrash(item)}>Pulihkan</button>
                      <button class="btn btn-sm btn-danger" onclick={() => deleteTrashPermanently(item)}>Hapus Permanen</button>
                    </div>
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </div>
  {/if}
</div>

<!-- REMOTE URL DOWNLOAD MODAL -->
{#if showRemoteModal}
  <div class="modal-backdrop" role="presentation">
    <div class="card small-modal" role="dialog" aria-modal="true">
      <div class="row-between" style="margin-bottom: 12px;">
        <h3 style="margin: 0; font-size: 14.5px;">Remote URL Download</h3>
        <button class="btn btn-sm" onclick={() => { showRemoteModal = false; }}>Tutup</button>
      </div>
      <p class="muted" style="font-size: 12px; margin-bottom: 12px;">
        Unduh langsung ke <span class="mono">{currentPath}</span> secara streaming (maks 200 MB, proteksi anti-SSRF aktif).
      </p>
      <form class="stack" onsubmit={submitRemoteDownload}>
        <label class="field">
          <span>URL (http:// atau https://)</span>
          <input class="input mono" type="url" placeholder="https://example.com/archive.tar.gz" bind:value={remoteUrl} required />
        </label>
        <label class="field">
          <span>Nama File (opsional)</span>
          <input class="input mono" placeholder="otomatis dari URL" bind:value={remoteFilename} />
        </label>
        <div style="display: flex; justify-content: flex-end; gap: 8px;">
          <button class="btn" type="button" onclick={() => { showRemoteModal = false; }}>Batal</button>
          <button class="btn btn-primary" type="submit" disabled={busy === 'remote_dl'}>
            {busy === 'remote_dl' ? 'Mengunduh...' : 'Unduh Sekarang'}
          </button>
        </div>
      </form>
    </div>
  </div>
{/if}

<!-- SAFE INLINE PREVIEW MODAL -->
{#if preview.open}
  <div class="modal-backdrop" role="presentation">
    <div class="card modal" role="dialog" aria-modal="true">
      <div class="row-between" style="margin-bottom: 10px;">
        <div class="mono" style="font-size: 13px;">{preview.name}</div>
        <div style="display: flex; gap: 8px;">
          <button class="btn btn-sm" onclick={() => downloadFile({ path: preview.path })}>Unduh</button>
          <button class="btn btn-sm" onclick={() => { preview.open = false; }}>Tutup</button>
        </div>
      </div>
      <div class="preview-body">
        {#if preview.isPdf}
          <iframe src={preview.url} title={preview.name} class="preview-frame"></iframe>
        {:else}
          <img src={preview.url} alt={preview.name} class="preview-img" />
        {/if}
      </div>
    </div>
  </div>
{/if}

<!-- MULTI-TAB CODEMIRROR 6 IDE EDITOR MODAL -->
{#if editorOpen && activeTab}
  <div class="modal-backdrop" role="presentation">
    <div class="card modal" role="dialog" aria-modal="true" tabindex="-1">
      <!-- Editor Tabs -->
      <div class="editor-tabs">
        <div class="tabs-scroll">
          {#each openTabs as tab}
            <div class={['etab', tab.path === activeTabPath && 'active']}>
              <button
                type="button"
                class="etab-btn mono"
                onclick={() => { activeTabPath = tab.path; }}
                title={tab.path}
              >
                {#if tab.content !== tab.savedContent}<span class="dirty-dot">●</span>{/if}
                {tab.name}
              </button>
              <button type="button" class="etab-close" onclick={() => closeTab(tab.path)} aria-label="Tutup tab">×</button>
            </div>
          {/each}
        </div>
        <div style="display: flex; gap: 6px; align-items: center;">
          <label class="chk" style="font-size: 11.5px;">
            <input type="checkbox" bind:checked={wordWrap} /> Wrap
          </label>
          <button class="btn btn-primary btn-sm" disabled={activeTab.saving} onclick={saveActiveTab}>
            {activeTab.saving ? 'Menyimpan...' : 'Simpan (Ctrl+S)'}
          </button>
          <button class="btn btn-sm" onclick={closeEditorModal}>Tutup</button>
        </div>
      </div>

      <div class="muted mono" style="font-size: 11px; margin-bottom: 6px; word-break: break-all;">
        {activeTab.path}
      </div>

      <div class="cm-wrap">
        <CodeEditor
          value={activeTab.content}
          filename={activeTab.name}
          {wordWrap}
          onchange={updateActiveContent}
          onsave={saveActiveTab}
        />
      </div>
    </div>
  </div>
{/if}

{#if toast || errMsg}
  <div class={['floating-notice', errMsg ? 'err' : 'ok']}>
    <span>{errMsg || toast}</span>
    <button type="button" class="notice-close" onclick={() => { errMsg = ''; toast = ''; }}>✕</button>
  </div>
{/if}

<style>
  .stack { display: flex; flex-direction: column; gap: 12px; }
  .head-bar { display: flex; justify-content: space-between; align-items: center; padding: 10px 14px; gap: 10px; flex-wrap: wrap; }
  .subtabs { display: flex; gap: 6px; }
  .stab {
    padding: 6px 12px; border-radius: 6px; font-size: 12.5px; font-weight: 500;
    background: transparent; color: var(--muted); border: 1px solid transparent; cursor: pointer;
    display: inline-flex; align-items: center; gap: 6px;
  }
  .stab:hover { color: var(--text); background: rgba(255, 255, 255, 0.04); }
  .stab.active { color: var(--code-text); background: #1e1e24; border-color: var(--border-strong); }
  .trash-badge {
    font-size: 10.5px; padding: 1px 6px; border-radius: 999px;
    background: rgba(239, 68, 68, 0.18); color: #f87171;
  }

  .explorer-card { position: relative; }
  .explorer-card.drag-over { border-color: #10b981; }
  .drop-overlay {
    position: absolute; inset: 0; background: rgba(9, 9, 11, 0.85); z-index: 30;
    display: flex; align-items: center; justify-content: center; border-radius: 10px;
    border: 2px dashed #10b981; pointer-events: none;
  }
  .drop-box { font-size: 14px; color: #34d399; padding: 16px 24px; border-radius: 8px; background: var(--surface-2); }

  .path-row { display: flex; gap: 8px; align-items: center; margin-bottom: 10px; flex-wrap: wrap; }
  .breadcrumbs {
    display: flex; align-items: center; gap: 3px; flex: 1; flex-wrap: wrap;
    background: var(--code-bg); border: 1px solid var(--border); border-radius: 7px; padding: 5px 10px; font-size: 12.5px;
  }
  .crumb-btn { background: none; border: none; color: var(--text); cursor: pointer; padding: 1px 4px; border-radius: 4px; font: inherit; }
  .crumb-btn:hover { background: rgba(255, 255, 255, 0.08); color: var(--code-text); }
  .sep { color: var(--muted); }
  .path-form { display: flex; gap: 6px; flex: 1; min-width: 220px; }

  .toolbar { display: flex; gap: 6px; flex-wrap: wrap; align-items: center; margin-bottom: 12px; }
  .clip-pill {
    display: inline-flex; align-items: center; gap: 6px; margin-left: auto;
    padding: 4px 8px; border-radius: 7px; background: rgba(16, 185, 129, 0.12);
    border: 1px solid rgba(16, 185, 129, 0.35); font-size: 12px; color: #34d399;
  }

  .batch-bar {
    display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap;
    padding: 8px 12px; margin-bottom: 10px; border-radius: 7px;
    background: var(--surface-2); border: 1px solid var(--border-strong);
  }

  .search-panel {
    padding: 10px 12px; margin-bottom: 12px; border-radius: 7px;
    background: var(--code-bg); border: 1px solid var(--border-strong);
  }
  .search-form { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
  .search-form .input { flex: 1; min-width: 200px; }
  .search-results { margin-top: 10px; max-height: 220px; overflow-y: auto; display: flex; flex-direction: column; gap: 6px; }
  .search-item { padding: 5px 8px; border-radius: 5px; background: rgba(255, 255, 255, 0.03); }

  .link-btn { background: none; border: none; color: var(--text); cursor: pointer; font: inherit; text-align: left; padding: 0; }
  .link-btn:hover { color: #34d399; text-decoration: underline; }
  .mode-btn { border: none; cursor: pointer; }
  .size-btn {
    background: none; border: 1px solid var(--border); color: var(--muted); border-radius: 4px;
    padding: 1px 6px; font-size: 11px; cursor: pointer;
  }
  .size-btn:hover { color: var(--text); border-color: var(--border-strong); }
  .muted { color: var(--muted); }
  .chk { display: inline-flex; align-items: center; gap: 5px; font-size: 12px; color: var(--muted); cursor: pointer; }
  .field { display: flex; flex-direction: column; gap: 6px; font-size: 12.5px; color: var(--muted); }
  .row-between { display: flex; align-items: center; justify-content: space-between; gap: 8px; }

  .alert-danger {
    padding: 9px 12px; border-radius: 7px; font-size: 12.5px; margin-bottom: 10px;
    background: rgba(239, 68, 68, 0.1); border: 1px solid rgba(239, 68, 68, 0.3); color: #f87171;
  }
  .alert-info {
    padding: 9px 12px; border-radius: 7px; font-size: 12.5px; margin-bottom: 10px;
    background: rgba(16, 185, 129, 0.1); border: 1px solid rgba(16, 185, 129, 0.3); color: #34d399;
  }

  .modal-backdrop {
    position: fixed; inset: 0; background: rgba(0, 0, 0, 0.78);
    display: flex; align-items: center; justify-content: center; padding: 16px; z-index: 80;
  }
  .modal { width: 100%; max-width: 1100px; height: 86vh; display: flex; flex-direction: column; }
  .small-modal { width: 100%; max-width: 480px; }

  .editor-tabs {
    display: flex; justify-content: space-between; align-items: center; gap: 8px;
    border-bottom: 1px solid var(--border); padding-bottom: 8px; margin-bottom: 6px; flex-wrap: wrap;
  }
  .tabs-scroll { display: flex; gap: 4px; overflow-x: auto; flex: 1; }
  .etab {
    display: inline-flex; align-items: center; border-radius: 6px;
    background: var(--surface-2); border: 1px solid transparent; padding: 2px 4px;
  }
  .etab.active { background: #1e1e24; border-color: var(--border-strong); }
  .etab-btn {
    background: none; border: none; color: var(--text); cursor: pointer;
    font-size: 12px; padding: 3px 6px; display: inline-flex; align-items: center; gap: 5px;
  }
  .dirty-dot { color: #f59e0b; font-size: 10px; }
  .etab-close { background: none; border: none; color: var(--muted); cursor: pointer; padding: 2px 5px; font-size: 13px; }
  .etab-close:hover { color: #f87171; }
  .cm-wrap { flex: 1; min-height: 0; }

  .preview-body {
    flex: 1; min-height: 0; display: flex; align-items: center; justify-content: center;
    background: var(--code-bg); border: 1px solid var(--border); border-radius: 7px; overflow: auto;
  }
  .preview-img { max-width: 100%; max-height: 100%; object-fit: contain; }
  .preview-frame { width: 100%; height: 100%; border: none; }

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

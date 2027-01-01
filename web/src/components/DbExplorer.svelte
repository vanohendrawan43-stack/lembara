<script>
  import { apiFetch, apiUrl, copyToClipboard, formatBytes, triggerDownload } from '../lib/api.js';

  let { databases = [], initialDb = '', onDbChanged = () => {} } = $props();

  let selectedDb = $state('');
  let lastInitialDb = $state('');
  let tables = $state([]);
  let tableFilter = $state('');
  let selectedTable = $state('');
  let subTab = $state('browse'); // browse | structure | sql | io | processlist

  let loadingTables = $state(false);
  let busy = $state('');
  let toast = $state('');
  let errMsg = $state('');

  // Browse state
  let browse = $state(null);
  let page = $state(1);
  let limit = $state(50);
  let sortCol = $state('');
  let sortDir = $state('ASC');
  let search = $state('');

  // Structure state
  let structure = $state(null);
  let newColName = $state('');
  let newColType = $state('VARCHAR(255)');
  let newColNull = $state(true);
  let newColDef = $state('');
  let newIdxName = $state('');
  let newIdxCol = $state('');
  let newIdxUnique = $state(false);
  let renameVal = $state('');

  // Row modal state (insert / edit)
  let rowModalMode = $state(''); // '' | 'insert' | 'edit'
  let rowEditPkVal = $state('');
  let rowForm = $state({});
  let rowNulls = $state({});

  // Create Table modal state
  let showCreateTable = $state(false);
  let createTableName = $state('');
  let createCols = $state([
    { name: 'id', col_type: 'BIGINT UNSIGNED', nullable: false, primary: true, auto_increment: true },
    { name: 'name', col_type: 'VARCHAR(191)', nullable: false, primary: false, auto_increment: false },
    { name: 'created_at', col_type: 'TIMESTAMP', nullable: true, primary: false, auto_increment: false },
  ]);

  // SQL Console state
  let sqlText = $state('SHOW TABLES;');
  let sqlResult = $state(null);

  // Import state
  let importFileInput = $state(null);

  // Processlist state
  let processlist = $state(null);

  let filteredTables = $derived(
    tables.filter((t) => !tableFilter.trim() || t.name.toLowerCase().includes(tableFilter.trim().toLowerCase()))
  );

  let totalPages = $derived(browse ? Math.max(1, Math.ceil(browse.total_rows / browse.limit)) : 1);

  $effect(() => {
    if (initialDb && initialDb !== lastInitialDb) {
      lastInitialDb = initialDb;
      selectedDb = initialDb;
      selectedTable = '';
      loadTables(initialDb);
    } else if (!selectedDb && databases.length > 0) {
      selectedDb = databases[0].name;
      loadTables(databases[0].name);
    }
  });

  function clearFeedback() {
    toast = '';
    errMsg = '';
  }

  async function loadTables(dbName = selectedDb) {
    if (!dbName) return;
    loadingTables = true;
    errMsg = '';
    try {
      const res = await apiFetch(`/databases/${encodeURIComponent(dbName)}/tables`);
      tables = res.tables || [];
      if (tables.length > 0) {
        if (!tables.some((t) => t.name === selectedTable)) {
          selectedTable = tables[0].name;
        }
        await loadTableContext();
      } else {
        selectedTable = '';
        browse = null;
        structure = null;
      }
    } catch (e) {
      errMsg = e.message;
    } finally {
      loadingTables = false;
    }
  }

  async function selectTable(name) {
    selectedTable = name;
    page = 1;
    sortCol = '';
    sortDir = 'ASC';
    search = '';
    newIdxCol = '';
    renameVal = name;
    await loadTableContext();
  }

  async function loadTableContext() {
    if (!selectedDb || !selectedTable) return;
    renameVal = selectedTable;
    if (subTab === 'browse') {
      await Promise.all([loadBrowse(), loadStructure()]);
    } else if (subTab === 'structure') {
      await loadStructure();
    }
  }

  async function loadBrowse() {
    if (!selectedDb || !selectedTable) return;
    busy = 'browse';
    errMsg = '';
    try {
      const params = new URLSearchParams({
        page: String(page),
        limit: String(limit),
      });
      if (sortCol) {
        params.set('sort_col', sortCol);
        params.set('sort_dir', sortDir);
      }
      if (search.trim()) {
        params.set('search', search.trim());
      }
      browse = await apiFetch(
        `/databases/${encodeURIComponent(selectedDb)}/tables/${encodeURIComponent(selectedTable)}/browse?${params.toString()}`
      );
    } catch (e) {
      errMsg = e.message;
    } finally {
      busy = '';
    }
  }

  async function loadStructure() {
    if (!selectedDb || !selectedTable) return;
    try {
      structure = await apiFetch(
        `/databases/${encodeURIComponent(selectedDb)}/tables/${encodeURIComponent(selectedTable)}/structure`
      );
      if (structure?.columns?.length && !newIdxCol) {
        newIdxCol = structure.columns[0].field;
      }
    } catch (e) {
      errMsg = e.message;
    }
  }

  function toggleSort(col) {
    if (sortCol === col) {
      sortDir = sortDir === 'ASC' ? 'DESC' : 'ASC';
    } else {
      sortCol = col;
      sortDir = 'ASC';
    }
    page = 1;
    loadBrowse();
  }

  function openInsertModal() {
    if (!structure?.columns?.length) return;
    const form = {};
    const nulls = {};
    for (const c of structure.columns) {
      form[c.field] = '';
      nulls[c.field] = c.extra.includes('auto_increment') || c.nullable === 'YES';
    }
    rowForm = form;
    rowNulls = nulls;
    rowEditPkVal = '';
    rowModalMode = 'insert';
  }

  function openEditModal(row) {
    if (!browse?.primary_key) return;
    const pkIdx = browse.columns.indexOf(browse.primary_key);
    if (pkIdx < 0) return;
    const form = {};
    const nulls = {};
    browse.columns.forEach((col, i) => {
      const v = row[i];
      if (v === 'NULL') {
        form[col] = '';
        nulls[col] = true;
      } else {
        form[col] = v ?? '';
        nulls[col] = false;
      }
    });
    rowForm = form;
    rowNulls = nulls;
    rowEditPkVal = row[pkIdx];
    rowModalMode = 'edit';
  }

  async function submitRowModal(e) {
    e.preventDefault();
    clearFeedback();
    busy = 'row';
    try {
      const values = {};
      const cols = structure?.columns?.map((c) => c.field) || Object.keys(rowForm);
      for (const col of cols) {
        const colMeta = structure?.columns?.find((c) => c.field === col);
        if (rowModalMode === 'insert' && colMeta?.extra?.includes('auto_increment') && !rowForm[col]) {
          continue;
        }
        values[col] = rowNulls[col] ? null : rowForm[col];
      }
      if (rowModalMode === 'insert') {
        const res = await apiFetch('/databases/rows/insert', {
          method: 'POST',
          body: JSON.stringify({ db: selectedDb, table: selectedTable, values }),
        });
        toast = res.message || 'Baris ditambahkan.';
      } else {
        const res = await apiFetch('/databases/rows/update', {
          method: 'POST',
          body: JSON.stringify({
            db: selectedDb,
            table: selectedTable,
            pk_col: browse.primary_key,
            pk_val: rowEditPkVal,
            values,
          }),
        });
        toast = res.message || 'Baris diperbarui.';
      }
      rowModalMode = '';
      await loadBrowse();
    } catch (err) {
      errMsg = err.message;
    } finally {
      busy = '';
    }
  }

  async function deleteRow(row) {
    if (!browse?.primary_key) return;
    const pkIdx = browse.columns.indexOf(browse.primary_key);
    if (pkIdx < 0) return;
    const pkVal = row[pkIdx];
    if (!confirm(`Hapus baris dengan ${browse.primary_key} = ${pkVal}?`)) return;
    clearFeedback();
    try {
      const res = await apiFetch('/databases/rows/delete', {
        method: 'POST',
        body: JSON.stringify({
          db: selectedDb,
          table: selectedTable,
          pk_col: browse.primary_key,
          pk_val: pkVal,
        }),
      });
      toast = res.message || 'Baris dihapus.';
      await loadBrowse();
    } catch (err) {
      errMsg = err.message;
    }
  }

  async function addColumn(e) {
    e.preventDefault();
    clearFeedback();
    busy = 'addcol';
    try {
      const res = await apiFetch('/databases/tables/column/add', {
        method: 'POST',
        body: JSON.stringify({
          db: selectedDb,
          table: selectedTable,
          name: newColName.trim(),
          col_type: newColType.trim(),
          nullable: newColNull,
          default_val: newColDef.trim(),
        }),
      });
      toast = res.message;
      newColName = '';
      newColDef = '';
      await loadStructure();
    } catch (err) {
      errMsg = err.message;
    } finally {
      busy = '';
    }
  }

  async function dropColumn(col) {
    if (!confirm(`Hapus kolom "${col}" dari tabel "${selectedTable}"? Data di kolom ini akan hilang permanen!`)) return;
    clearFeedback();
    try {
      const res = await apiFetch('/databases/tables/column/drop', {
        method: 'POST',
        body: JSON.stringify({ db: selectedDb, table: selectedTable, column: col }),
      });
      toast = res.message;
      await loadStructure();
    } catch (err) {
      errMsg = err.message;
    }
  }

  async function addIndex(e) {
    e.preventDefault();
    clearFeedback();
    busy = 'addidx';
    try {
      const res = await apiFetch('/databases/tables/index/add', {
        method: 'POST',
        body: JSON.stringify({
          db: selectedDb,
          table: selectedTable,
          index_name: newIdxName.trim(),
          column: newIdxCol,
          unique: newIdxUnique,
        }),
      });
      toast = res.message;
      newIdxName = '';
      await loadStructure();
    } catch (err) {
      errMsg = err.message;
    } finally {
      busy = '';
    }
  }

  async function dropIndex(idxName) {
    if (!confirm(`Hapus index "${idxName}"?`)) return;
    clearFeedback();
    try {
      const res = await apiFetch('/databases/tables/index/drop', {
        method: 'POST',
        body: JSON.stringify({ db: selectedDb, table: selectedTable, index_name: idxName }),
      });
      toast = res.message;
      await loadStructure();
    } catch (err) {
      errMsg = err.message;
    }
  }

  async function runTableOp(op) {
    if (op === 'truncate' && !confirm(`KOSONGKAN semua baris di tabel "${selectedTable}" (TRUNCATE)?`)) return;
    if (op === 'drop' && !confirm(`HAPUS PERMANEN tabel "${selectedTable}" (DROP TABLE)?`)) return;
    if (op === 'rename' && (!renameVal.trim() || renameVal.trim() === selectedTable)) {
      errMsg = 'Masukkan nama tabel baru yang berbeda.';
      return;
    }
    clearFeedback();
    busy = `op:${op}`;
    try {
      const res = await apiFetch('/databases/tables/op', {
        method: 'POST',
        body: JSON.stringify({
          db: selectedDb,
          table: selectedTable,
          op,
          new_name: op === 'rename' ? renameVal.trim() : '',
        }),
      });
      toast = res.message;
      if (op === 'rename') selectedTable = renameVal.trim();
      if (op === 'drop') selectedTable = '';
      await loadTables(selectedDb);
      onDbChanged();
    } catch (err) {
      errMsg = err.message;
    } finally {
      busy = '';
    }
  }

  function addCreateCol() {
    createCols = [...createCols, { name: '', col_type: 'VARCHAR(255)', nullable: true, primary: false, auto_increment: false }];
  }

  function removeCreateCol(idx) {
    createCols = createCols.filter((_, i) => i !== idx);
  }

  async function submitCreateTable(e) {
    e.preventDefault();
    clearFeedback();
    busy = 'createtable';
    try {
      const res = await apiFetch('/databases/tables/create', {
        method: 'POST',
        body: JSON.stringify({
          db: selectedDb,
          table: createTableName.trim(),
          columns: createCols.filter((c) => c.name.trim()),
        }),
      });
      toast = res.message;
      const created = createTableName.trim();
      showCreateTable = false;
      createTableName = '';
      selectedTable = created;
      await loadTables(selectedDb);
      onDbChanged();
    } catch (err) {
      errMsg = err.message;
    } finally {
      busy = '';
    }
  }

  async function runSql(e) {
    if (e) e.preventDefault();
    if (!selectedDb || !sqlText.trim()) return;
    clearFeedback();
    busy = 'sql';
    try {
      sqlResult = await apiFetch('/databases/query', {
        method: 'POST',
        body: JSON.stringify({ database: selectedDb, sql: sqlText }),
      });
    } catch (err) {
      errMsg = err.message;
      sqlResult = null;
    } finally {
      busy = '';
    }
  }

  function handleSqlKeydown(e) {
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
      e.preventDefault();
      runSql();
    }
  }

  function exportTableSql() {
    if (!selectedDb || !selectedTable) return;
    triggerDownload(
      apiUrl(`/databases/${encodeURIComponent(selectedDb)}/tables/${encodeURIComponent(selectedTable)}/export`)
    );
  }

  async function backupFullDb() {
    if (!selectedDb) return;
    clearFeedback();
    busy = 'backupdb';
    try {
      const res = await apiFetch(`/databases/${encodeURIComponent(selectedDb)}/backup`, { method: 'POST' });
      toast = `Export DB selesai: ${res.backup?.name} (${formatBytes(res.backup?.size_bytes || 0)})`;
      if (res.backup?.name) {
        triggerDownload(apiUrl(`/databases/backups/download?filename=${encodeURIComponent(res.backup.name)}`));
      }
      onDbChanged();
    } catch (err) {
      errMsg = err.message;
    } finally {
      busy = '';
    }
  }

  async function importSqlFile(e) {
    e.preventDefault();
    const file = importFileInput?.files?.[0];
    if (!file || !selectedDb) {
      errMsg = 'Pilih file .sql atau .sql.gz terlebih dahulu.';
      return;
    }
    clearFeedback();
    busy = 'import';
    try {
      const fd = new FormData();
      fd.append('file', file);
      const res = await fetch(apiUrl(`/databases/${encodeURIComponent(selectedDb)}/import`), {
        method: 'POST',
        credentials: 'same-origin',
        body: fd,
      });
      const json = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(json.error || `HTTP ${res.status}`);
      toast = json.message || 'Import SQL berhasil.';
      if (importFileInput) importFileInput.value = '';
      await loadTables(selectedDb);
      onDbChanged();
    } catch (err) {
      errMsg = err.message;
    } finally {
      busy = '';
    }
  }

  async function loadProcesslist() {
    clearFeedback();
    busy = 'proc';
    try {
      processlist = await apiFetch('/databases/processlist');
    } catch (err) {
      errMsg = err.message;
    } finally {
      busy = '';
    }
  }

  async function killProc(id) {
    if (!confirm(`Hentikan query MariaDB ID ${id}?`)) return;
    clearFeedback();
    try {
      const res = await apiFetch(`/databases/processlist/${encodeURIComponent(id)}/kill`, { method: 'POST' });
      toast = res.message;
      await loadProcesslist();
    } catch (err) {
      errMsg = err.message;
    }
  }

  async function copyText(text, label = 'Disalin') {
    const ok = await copyToClipboard(text);
    if (ok) {
      toast = `${label} disalin ke clipboard.`;
    } else {
      errMsg = `Gagal menyalin ${label} (browser menolak akses clipboard).`;
    }
  }

  function switchSubTab(tab) {
    subTab = tab;
    if (tab === 'browse') loadBrowse();
    if (tab === 'structure') loadStructure();
    if (tab === 'processlist') loadProcesslist();
  }
</script>

<div class="explorer-wrap">
  {#if toast}<div class="alert-info">{toast}</div>{/if}
  {#if errMsg}<div class="alert-danger">{errMsg}</div>{/if}

  <div class="explorer-grid">
    <!-- Left Sidebar: DB & Tables -->
    <aside class="card sidebar-pane">
      <div class="side-head">
        <select
          class="input mono"
          style="flex: 1;"
          bind:value={selectedDb}
          onchange={() => { selectedTable = ''; loadTables(selectedDb); }}
        >
          {#each databases as db}
            <option value={db.name}>{db.name} ({db.tables})</option>
          {/each}
        </select>
        <button class="btn btn-sm" onclick={() => loadTables(selectedDb)} title="Refresh">↻</button>
      </div>

      <div class="side-actions">
        <input class="input" placeholder="Cari tabel..." bind:value={tableFilter} />
        <button class="btn btn-primary btn-sm" onclick={() => { showCreateTable = true; }} disabled={!selectedDb}>
          + Tabel
        </button>
      </div>

      <div class="table-list">
        {#if loadingTables}
          <div class="muted" style="padding: 10px; font-size: 12px;">Memuat tabel...</div>
        {:else if !filteredTables.length}
          <div class="muted" style="padding: 10px; font-size: 12px;">Belum ada tabel di database ini.</div>
        {:else}
          {#each filteredTables as t}
            <button
              class={['table-item', selectedTable === t.name && 'active']}
              onclick={() => selectTable(t.name)}
            >
              <span class="mono t-name" title={t.name}>{t.name}</span>
              <span class="mono t-meta">{t.rows} · {formatBytes(t.size_bytes)}</span>
            </button>
          {/each}
        {/if}
      </div>
    </aside>

    <!-- Right Workspace -->
    <section class="card main-pane">
      <div class="workspace-head">
        <div class="crumb mono">
          <span class="muted">{selectedDb || '-'}</span>
          {#if selectedTable}
            <span class="muted">/</span>
            <strong>{selectedTable}</strong>
          {/if}
        </div>
        <div class="subtabs">
          <button class={['stab', subTab === 'browse' && 'active']} onclick={() => switchSubTab('browse')}>Browse</button>
          <button class={['stab', subTab === 'structure' && 'active']} onclick={() => switchSubTab('structure')}>Structure</button>
          <button class={['stab', subTab === 'sql' && 'active']} onclick={() => switchSubTab('sql')}>SQL Console</button>
          <button class={['stab', subTab === 'io' && 'active']} onclick={() => switchSubTab('io')}>Import / Export</button>
          <button class={['stab', subTab === 'processlist' && 'active']} onclick={() => switchSubTab('processlist')}>Processlist</button>
        </div>
      </div>

      <!-- BROWSE TAB -->
      {#if subTab === 'browse'}
        {#if !selectedTable}
          <div class="muted" style="padding: 20px;">Pilih tabel di sidebar kiri untuk melihat dan mengedit data.</div>
        {:else}
          <div class="toolbar">
            <form class="search-form" onsubmit={(e) => { e.preventDefault(); page = 1; loadBrowse(); }}>
              <input class="input" placeholder="Cari di semua kolom..." bind:value={search} />
              <button class="btn btn-sm" type="submit">Cari</button>
              {#if search}<button class="btn btn-sm" type="button" onclick={() => { search = ''; page = 1; loadBrowse(); }}>Reset</button>{/if}
            </form>
            <div class="toolbar-right">
              <select class="input mono" style="width: auto;" bind:value={limit} onchange={() => { page = 1; loadBrowse(); }}>
                <option value={25}>25 / hal</option>
                <option value={50}>50 / hal</option>
                <option value={100}>100 / hal</option>
              </select>
              <button class="btn btn-primary btn-sm" onclick={openInsertModal}>+ Insert Row</button>
              <button class="btn btn-sm" onclick={loadBrowse}>Refresh</button>
            </div>
          </div>

          {#if browse}
            {#if !browse.primary_key}
              <div class="muted" style="font-size: 11.5px; margin-bottom: 8px;">
                Catatan: Tabel ini tidak memiliki Primary Key — mode edit/hapus baris per-ID dinonaktifkan (gunakan SQL Console).
              </div>
            {/if}
            <div class="table-wrap">
              <table>
                <thead>
                  <tr>
                    {#if browse.primary_key}<th style="width: 110px;">Aksi</th>{/if}
                    {#each browse.columns as col}
                      <th class="mono sortable" onclick={() => toggleSort(col)}>
                        {col}
                        {#if sortCol === col}
                          <span class="sort-ind">{sortDir === 'ASC' ? '▲' : '▼'}</span>
                        {/if}
                      </th>
                    {/each}
                  </tr>
                </thead>
                <tbody>
                  {#if !browse.rows.length}
                    <tr>
                      <td colspan={browse.columns.length + (browse.primary_key ? 1 : 0)} class="muted" style="text-align: center; padding: 18px;">
                        Tidak ada baris data.
                      </td>
                    </tr>
                  {:else}
                    {#each browse.rows as row}
                      <tr>
                        {#if browse.primary_key}
                          <td>
                            <div style="display: flex; gap: 4px;">
                              <button class="btn btn-sm" onclick={() => openEditModal(row)}>Edit</button>
                              <button class="btn btn-sm btn-danger" onclick={() => deleteRow(row)}>×</button>
                            </div>
                          </td>
                        {/if}
                        {#each row as cell}
                          <td class={['mono cell-val', cell === 'NULL' && 'is-null']} title={cell}>
                            {cell.length > 80 ? cell.slice(0, 80) + '…' : cell}
                          </td>
                        {/each}
                      </tr>
                    {/each}
                  {/if}
                </tbody>
              </table>
            </div>

            <div class="pager">
              <span class="mono muted" style="font-size: 12px;">
                Total {browse.total_rows} baris · Halaman {browse.page} / {totalPages}
              </span>
              <div style="display: flex; gap: 6px;">
                <button class="btn btn-sm" disabled={page <= 1} onclick={() => { page -= 1; loadBrowse(); }}>← Prev</button>
                <button class="btn btn-sm" disabled={page >= totalPages} onclick={() => { page += 1; loadBrowse(); }}>Next →</button>
              </div>
            </div>
          {/if}
        {/if}

      <!-- STRUCTURE TAB -->
      {:else if subTab === 'structure'}
        {#if !selectedTable || !structure}
          <div class="muted" style="padding: 20px;">Pilih tabel di sidebar kiri untuk melihat struktur.</div>
        {:else}
          <div class="stack">
            <div>
              <h3 class="sub-h">Kolom ({structure.columns.length})</h3>
              <div class="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Field</th>
                      <th>Type</th>
                      <th>Null</th>
                      <th>Key</th>
                      <th>Default</th>
                      <th>Extra</th>
                      <th>Aksi</th>
                    </tr>
                  </thead>
                  <tbody>
                    {#each structure.columns as c}
                      <tr>
                        <td class="mono"><strong>{c.field}</strong></td>
                        <td class="mono muted">{c.col_type}</td>
                        <td class="mono">{c.nullable}</td>
                        <td class="mono">{#if c.key}<span class="badge-key">{c.key}</span>{:else}-{/if}</td>
                        <td class="mono muted">{c.default_val}</td>
                        <td class="mono muted">{c.extra}</td>
                        <td>
                          <button class="btn btn-sm btn-danger" onclick={() => dropColumn(c.field)}>Drop</button>
                        </td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
              </div>

              <form class="inline-form" onsubmit={addColumn}>
                <input class="input mono" placeholder="nama_kolom" bind:value={newColName} required />
                <input class="input mono" placeholder="VARCHAR(255) / INT / TEXT" bind:value={newColType} required />
                <input class="input mono" placeholder="Default (opsional)" bind:value={newColDef} />
                <label class="chk"><input type="checkbox" bind:checked={newColNull} /> NULL</label>
                <button class="btn btn-primary btn-sm" type="submit" disabled={busy !== ''}>+ Tambah Kolom</button>
              </form>
            </div>

            <div>
              <h3 class="sub-h">Indexes ({structure.indexes.length})</h3>
              <div class="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Key Name</th>
                      <th>Column</th>
                      <th>Unique</th>
                      <th>Type</th>
                      <th>Aksi</th>
                    </tr>
                  </thead>
                  <tbody>
                    {#each structure.indexes as idx}
                      <tr>
                        <td class="mono">{idx.key_name}</td>
                        <td class="mono">{idx.column_name}</td>
                        <td class="mono">{idx.non_unique === '0' ? 'UNIQUE' : 'NO'}</td>
                        <td class="mono muted">{idx.index_type}</td>
                        <td>
                          {#if idx.key_name !== 'PRIMARY'}
                            <button class="btn btn-sm btn-danger" onclick={() => dropIndex(idx.key_name)}>Drop</button>
                          {:else}
                            <span class="muted" style="font-size: 11px;">PK</span>
                          {/if}
                        </td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
              </div>

              <form class="inline-form" onsubmit={addIndex}>
                <input class="input mono" placeholder="idx_nama" bind:value={newIdxName} required />
                <select class="input mono" bind:value={newIdxCol}>
                  {#each structure.columns as c}
                    <option value={c.field}>{c.field}</option>
                  {/each}
                </select>
                <label class="chk"><input type="checkbox" bind:checked={newIdxUnique} /> UNIQUE</label>
                <button class="btn btn-sm" type="submit" disabled={busy !== ''}>+ Tambah Index</button>
              </form>
            </div>

            <div class="ops-box">
              <h3 class="sub-h">Operasi Tabel</h3>
              <div class="ops-row">
                <div style="display: flex; gap: 6px; align-items: center;">
                  <input class="input mono" style="max-width: 200px;" bind:value={renameVal} placeholder="Nama tabel baru" />
                  <button class="btn btn-sm" disabled={busy !== ''} onclick={() => runTableOp('rename')}>Rename</button>
                </div>
                <div style="display: flex; gap: 6px; flex-wrap: wrap;">
                  <button class="btn btn-sm" disabled={busy !== ''} onclick={() => runTableOp('optimize')}>Optimize</button>
                  <button class="btn btn-sm" disabled={busy !== ''} onclick={() => runTableOp('truncate')}>Truncate</button>
                  <button class="btn btn-sm btn-danger" disabled={busy !== ''} onclick={() => runTableOp('drop')}>Drop Table</button>
                </div>
              </div>
            </div>

            {#if structure.create_sql}
              <div>
                <div class="row-between" style="margin-bottom: 6px;">
                  <h3 class="sub-h" style="margin: 0;">SHOW CREATE TABLE</h3>
                  <button class="btn btn-sm" onclick={() => copyText(structure.create_sql, 'DDL SQL')}>Salin DDL</button>
                </div>
                <pre class="ddl-box mono">{structure.create_sql}</pre>
              </div>
            {/if}
          </div>
        {/if}

      <!-- SQL CONSOLE TAB -->
      {:else if subTab === 'sql'}
        <div class="stack">
          <div class="snippets">
            <button class="btn btn-sm" type="button" onclick={() => { sqlText = selectedTable ? `SELECT * FROM \`${selectedTable}\` LIMIT 50;` : 'SHOW TABLES;'; }}>SELECT * LIMIT 50</button>
            <button class="btn btn-sm" type="button" onclick={() => { sqlText = 'SHOW TABLE STATUS;'; }}>TABLE STATUS</button>
            <button class="btn btn-sm" type="button" onclick={() => { sqlText = 'SHOW VARIABLES LIKE \'%max_connections%\';'; }}>MAX CONN</button>
            <button class="btn btn-sm" type="button" onclick={() => { sqlText = 'SELECT User, Host FROM mysql.user;'; }}>LIST USERS</button>
          </div>
          <form class="stack" onsubmit={runSql}>
            <textarea
              class="sql-box mono"
              rows="5"
              bind:value={sqlText}
              onkeydown={handleSqlKeydown}
              spellcheck="false"
              placeholder="Tulis query SQL... (Ctrl+Enter untuk eksekusi)"
              required
            ></textarea>
            <div class="row-between">
              <span class="muted" style="font-size: 11.5px;">Target DB: <strong class="mono">{selectedDb}</strong> · Shortcut: Ctrl+Enter</span>
              <button class="btn btn-primary btn-sm" type="submit" disabled={busy !== '' || !selectedDb}>
                {busy === 'sql' ? 'Menjalankan...' : 'Jalankan SQL'}
              </button>
            </div>
          </form>

          {#if sqlResult}
            <div>
              <div class="muted mono" style="font-size: 11.5px; margin-bottom: 8px;">
                {sqlResult.row_count} baris · {sqlResult.duration_ms} ms (maks 250 baris ditampilkan)
              </div>
              {#if sqlResult.columns.length}
                <div class="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        {#each sqlResult.columns as col}
                          <th class="mono">{col}</th>
                        {/each}
                      </tr>
                    </thead>
                    <tbody>
                      {#each sqlResult.rows as row}
                        <tr>
                          {#each row as cell}
                            <td class={['mono cell-val', cell === 'NULL' && 'is-null']}>{cell}</td>
                          {/each}
                        </tr>
                      {/each}
                    </tbody>
                  </table>
                </div>
              {:else}
                <div class="muted" style="font-size: 12.5px;">Query selesai tanpa output baris ({sqlResult.duration_ms} ms).</div>
              {/if}
            </div>
          {/if}
        </div>

      <!-- IMPORT / EXPORT TAB -->
      {:else if subTab === 'io'}
        <div class="io-grid">
          <div class="io-card">
            <h3 class="sub-h">Import SQL ke <span class="mono">{selectedDb}</span></h3>
            <p class="muted" style="font-size: 12px; margin-bottom: 12px;">
              Mendukung file <code>.sql</code> maupun <code>.sql.gz</code> terkompresi (maks 100 MB).
            </p>
            <form class="stack" onsubmit={importSqlFile}>
              <input class="input" type="file" accept=".sql,.gz" bind:this={importFileInput} required />
              <button class="btn btn-primary" type="submit" disabled={busy !== '' || !selectedDb}>
                {busy === 'import' ? 'Mengimpor SQL...' : 'Upload & Import SQL'}
              </button>
            </form>
          </div>

          <div class="io-card">
            <h3 class="sub-h">Export Database / Tabel</h3>
            <p class="muted" style="font-size: 12px; margin-bottom: 12px;">
              Unduh dump SQL bersih menggunakan <code>mysqldump --single-transaction</code>.
            </p>
            <div class="stack">
              <button class="btn" disabled={!selectedTable} onclick={exportTableSql}>
                Export Tabel Aktif ({selectedTable || '-'}) → .sql
              </button>
              <button class="btn btn-primary" disabled={busy !== '' || !selectedDb} onclick={backupFullDb}>
                {busy === 'backupdb' ? 'Mengekspor...' : `Export Full DB (${selectedDb || '-'}) → .sql.gz`}
              </button>
            </div>
          </div>
        </div>

      <!-- PROCESSLIST TAB -->
      {:else if subTab === 'processlist'}
        <div class="stack">
          <div class="row-between">
            <h3 class="sub-h" style="margin: 0;">MariaDB Live Processlist</h3>
            <button class="btn btn-sm" onclick={loadProcesslist} disabled={busy === 'proc'}>
              {busy === 'proc' ? 'Memuat...' : 'Refresh'}
            </button>
          </div>
          {#if processlist && processlist.columns.length}
            <div class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Aksi</th>
                    {#each processlist.columns as col}
                      <th class="mono">{col}</th>
                    {/each}
                  </tr>
                </thead>
                <tbody>
                  {#each processlist.rows as row}
                    <tr>
                      <td>
                        <button class="btn btn-sm btn-danger" onclick={() => killProc(row[0])}>Kill</button>
                      </td>
                      {#each row as cell}
                        <td class="mono cell-val">{cell}</td>
                      {/each}
                    </tr>
                  {/each}
                </tbody>
              </table>
            </div>
          {:else}
            <div class="muted" style="font-size: 12px;">Klik Refresh untuk memuat proses aktif MariaDB.</div>
          {/if}
        </div>
      {/if}
    </section>
  </div>
</div>

<!-- INSERT / EDIT ROW MODAL -->
{#if rowModalMode}
  <div class="modal-backdrop">
    <div class="modal card">
      <div class="row-between" style="margin-bottom: 12px;">
        <h3 style="margin: 0; font-size: 14.5px;">
          {rowModalMode === 'insert' ? `Insert Row → ${selectedTable}` : `Edit Row (${browse?.primary_key} = ${rowEditPkVal})`}
        </h3>
        <button class="btn btn-sm" onclick={() => { rowModalMode = ''; }}>Tutup</button>
      </div>
      <form class="stack" onsubmit={submitRowModal}>
        <div class="modal-fields">
          {#each (structure?.columns || []) as c}
            <div class="row-field">
              <div class="row-between">
                <span class="mono" style="font-size: 12px;">
                  {c.field} <span class="muted">({c.col_type})</span>
                </span>
                <label class="chk" style="font-size: 11px;">
                  <input type="checkbox" bind:checked={rowNulls[c.field]} /> NULL
                </label>
              </div>
              {#if c.col_type.toLowerCase().includes('text') || c.col_type.toLowerCase().includes('json')}
                <textarea
                  class="input mono"
                  rows="3"
                  disabled={rowNulls[c.field]}
                  bind:value={rowForm[c.field]}
                  placeholder={c.extra.includes('auto_increment') ? 'AUTO_INCREMENT (kosongkan)' : ''}
                ></textarea>
              {:else}
                <input
                  class="input mono"
                  disabled={rowNulls[c.field]}
                  bind:value={rowForm[c.field]}
                  placeholder={c.extra.includes('auto_increment') ? 'AUTO_INCREMENT (kosongkan)' : ''}
                />
              {/if}
            </div>
          {/each}
        </div>
        <div style="display: flex; justify-content: flex-end; gap: 8px;">
          <button class="btn" type="button" onclick={() => { rowModalMode = ''; }}>Batal</button>
          <button class="btn btn-primary" type="submit" disabled={busy === 'row'}>
            {busy === 'row' ? 'Menyimpan...' : 'Simpan'}
          </button>
        </div>
      </form>
    </div>
  </div>
{/if}

<!-- CREATE TABLE MODAL -->
{#if showCreateTable}
  <div class="modal-backdrop">
    <div class="modal card" style="max-width: 720px;">
      <div class="row-between" style="margin-bottom: 12px;">
        <h3 style="margin: 0; font-size: 14.5px;">Buat Tabel Baru di <span class="mono">{selectedDb}</span></h3>
        <button class="btn btn-sm" onclick={() => { showCreateTable = false; }}>Tutup</button>
      </div>
      <form class="stack" onsubmit={submitCreateTable}>
        <label class="field">
          <span>Nama Tabel</span>
          <input class="input mono" placeholder="users" bind:value={createTableName} required />
        </label>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Nama Kolom</th>
                <th>Tipe Data</th>
                <th>NULL</th>
                <th>PK</th>
                <th>AI</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {#each createCols as col, idx}
                <tr>
                  <td><input class="input mono" bind:value={col.name} placeholder="col_name" required /></td>
                  <td><input class="input mono" bind:value={col.col_type} placeholder="VARCHAR(191)" required /></td>
                  <td><input type="checkbox" bind:checked={col.nullable} /></td>
                  <td><input type="checkbox" bind:checked={col.primary} /></td>
                  <td><input type="checkbox" bind:checked={col.auto_increment} /></td>
                  <td><button class="btn btn-sm btn-danger" type="button" onclick={() => removeCreateCol(idx)}>×</button></td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
        <div class="row-between">
          <button class="btn btn-sm" type="button" onclick={addCreateCol}>+ Tambah Baris Kolom</button>
          <div style="display: flex; gap: 8px;">
            <button class="btn" type="button" onclick={() => { showCreateTable = false; }}>Batal</button>
            <button class="btn btn-primary" type="submit" disabled={busy === 'createtable'}>
              {busy === 'createtable' ? 'Membuat...' : 'Buat Tabel'}
            </button>
          </div>
        </div>
      </form>
    </div>
  </div>
{/if}

<style>
  .explorer-wrap { display: flex; flex-direction: column; gap: 12px; }
  .explorer-grid { display: grid; grid-template-columns: 260px minmax(0, 1fr); gap: 12px; align-items: start; }
  @media (max-width: 900px) { .explorer-grid { grid-template-columns: 1fr; } }

  .sidebar-pane { display: flex; flex-direction: column; gap: 10px; padding: 12px; }
  .side-head { display: flex; gap: 6px; align-items: center; }
  .side-actions { display: flex; gap: 6px; }
  .table-list { display: flex; flex-direction: column; gap: 4px; max-height: 520px; overflow-y: auto; }
  .table-item {
    display: flex; flex-direction: column; align-items: flex-start; gap: 2px;
    padding: 7px 9px; border-radius: 6px; border: 1px solid transparent;
    background: transparent; color: var(--text); text-align: left; cursor: pointer; width: 100%;
  }
  .table-item:hover { background: rgba(255, 255, 255, 0.04); }
  .table-item.active { background: rgba(16, 185, 129, 0.12); border-color: rgba(16, 185, 129, 0.35); }
  .t-name { font-size: 12.5px; word-break: break-all; }
  .t-meta { font-size: 10.5px; color: var(--muted); }

  .main-pane { display: flex; flex-direction: column; gap: 12px; min-width: 0; }
  .workspace-head { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; border-bottom: 1px solid var(--border); padding-bottom: 10px; }
  .crumb { font-size: 13px; display: flex; gap: 6px; align-items: center; }
  .subtabs { display: flex; gap: 4px; flex-wrap: wrap; }
  .stab {
    padding: 5px 10px; border-radius: 6px; font-size: 12px; font-weight: 500;
    background: transparent; color: var(--muted); border: 1px solid transparent; cursor: pointer;
  }
  .stab:hover { color: var(--text); background: rgba(255, 255, 255, 0.04); }
  .stab.active { color: var(--code-text); background: #1e1e24; border-color: var(--border-strong); }

  .toolbar { display: flex; justify-content: space-between; gap: 8px; flex-wrap: wrap; align-items: center; }
  .search-form { display: flex; gap: 6px; flex: 1; max-width: 360px; }
  .toolbar-right { display: flex; gap: 6px; align-items: center; flex-wrap: wrap; }

  .sortable { cursor: pointer; user-select: none; white-space: nowrap; }
  .sortable:hover { color: var(--code-text); }
  .sort-ind { margin-left: 4px; font-size: 10px; color: #10b981; }
  .cell-val { font-size: 12px; max-width: 280px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .cell-val.is-null { color: var(--muted); font-style: italic; }

  .pager { display: flex; justify-content: space-between; align-items: center; margin-top: 8px; gap: 8px; flex-wrap: wrap; }
  .stack { display: flex; flex-direction: column; gap: 12px; }
  .row-between { display: flex; justify-content: space-between; align-items: center; gap: 8px; }
  .sub-h { font-size: 13px; font-weight: 600; margin-bottom: 8px; }
  .muted { color: var(--muted); }
  .badge-key { font-size: 10.5px; padding: 1px 6px; border-radius: 4px; background: rgba(16, 185, 129, 0.14); color: #34d399; }

  .inline-form { display: flex; gap: 6px; flex-wrap: wrap; align-items: center; margin-top: 8px; }
  .inline-form .input { flex: 1; min-width: 130px; }
  .chk { display: flex; align-items: center; gap: 4px; font-size: 12px; color: var(--muted); white-space: nowrap; }

  .ops-box { border: 1px solid var(--border); border-radius: 8px; padding: 12px; background: rgba(255, 255, 255, 0.015); }
  .ops-row { display: flex; justify-content: space-between; gap: 10px; flex-wrap: wrap; align-items: center; }
  .ddl-box {
    background: var(--code-bg); border: 1px solid var(--border-strong); border-radius: 7px;
    padding: 10px; font-size: 11.5px; overflow-x: auto; white-space: pre-wrap; color: var(--code-text);
  }

  .snippets { display: flex; gap: 6px; flex-wrap: wrap; }
  .sql-box {
    width: 100%; background: var(--code-bg); color: var(--code-text); border: 1px solid var(--border-strong);
    border-radius: 7px; padding: 10px; font-size: 12.5px; resize: vertical; outline: none;
  }

  .io-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 12px; }
  .io-card { border: 1px solid var(--border); border-radius: 8px; padding: 14px; background: rgba(255, 255, 255, 0.015); }

  .modal-backdrop {
    position: fixed; inset: 0; background: rgba(0, 0, 0, 0.72); z-index: 60;
    display: flex; align-items: center; justify-content: center; padding: 16px;
  }
  .modal { width: 100%; max-width: 560px; max-height: 88vh; overflow-y: auto; }
  .modal-fields { display: flex; flex-direction: column; gap: 10px; max-height: 60vh; overflow-y: auto; padding-right: 4px; }
  .row-field { display: flex; flex-direction: column; gap: 4px; }
  .field { display: flex; flex-direction: column; gap: 6px; font-size: 12.5px; color: var(--muted); }

  .alert-danger {
    padding: 9px 12px; border-radius: 7px; font-size: 12.5px;
    background: rgba(239, 68, 68, 0.1); border: 1px solid rgba(239, 68, 68, 0.3); color: #f87171;
  }
  .alert-info {
    padding: 9px 12px; border-radius: 7px; font-size: 12.5px;
    background: rgba(16, 185, 129, 0.1); border: 1px solid rgba(16, 185, 129, 0.3); color: #34d399;
  }
</style>

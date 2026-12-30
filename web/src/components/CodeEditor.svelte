<script>
  import { onMount, onDestroy } from 'svelte';
  import { basicSetup } from 'codemirror';
  import { EditorView, keymap } from '@codemirror/view';
  import { EditorState, Compartment } from '@codemirror/state';
  import { oneDark } from '@codemirror/theme-one-dark';
  import { javascript } from '@codemirror/lang-javascript';
  import { html } from '@codemirror/lang-html';
  import { css } from '@codemirror/lang-css';
  import { json } from '@codemirror/lang-json';
  import { sql } from '@codemirror/lang-sql';
  import { yaml } from '@codemirror/lang-yaml';
  import { xml } from '@codemirror/lang-xml';
  import { php } from '@codemirror/lang-php';

  let {
    value = '',
    filename = '',
    readonly = false,
    wordWrap = false,
    onchange = () => {},
    onsave = () => {},
  } = $props();

  let hostEl = $state(null);
  let view = null;
  let internalUpdate = false;

  const langComp = new Compartment();
  const wrapComp = new Compartment();
  const roComp = new Compartment();

  const lembaraTheme = EditorView.theme(
    {
      '&': {
        height: '100%',
        backgroundColor: '#09090b',
        color: '#e4e4e7',
        fontSize: '13px',
      },
      '.cm-scroller': {
        fontFamily: "'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace",
        lineHeight: '1.55',
      },
      '.cm-gutters': {
        backgroundColor: '#0d0d10',
        borderRight: '1px solid #27272a',
        color: '#71717a',
      },
      '.cm-activeLineGutter': {
        backgroundColor: '#18181b',
        color: '#e4e4e7',
      },
      '.cm-activeLine': {
        backgroundColor: 'rgba(255, 255, 255, 0.03)',
      },
      '&.cm-focused': {
        outline: 'none',
      },
    },
    { dark: true }
  );

  function detectLanguage(name) {
    const lower = (name || '').toLowerCase();
    const ext = lower.includes('.') ? lower.split('.').pop() : '';
    switch (ext) {
      case 'js':
      case 'mjs':
      case 'cjs':
        return javascript();
      case 'ts':
      case 'mts':
        return javascript({ typescript: true });
      case 'jsx':
        return javascript({ jsx: true });
      case 'tsx':
        return javascript({ jsx: true, typescript: true });
      case 'json':
        return json();
      case 'html':
      case 'htm':
      case 'svelte':
      case 'vue':
        return html();
      case 'css':
      case 'scss':
        return css();
      case 'sql':
        return sql();
      case 'yaml':
      case 'yml':
        return yaml();
      case 'xml':
      case 'svg':
      case 'plist':
        return xml();
      case 'php':
      case 'phtml':
        return php();
      default:
        return [];
    }
  }

  onMount(() => {
    const saveKeymap = keymap.of([
      {
        key: 'Mod-s',
        run: () => {
          onsave();
          return true;
        },
      },
    ]);

    const state = EditorState.create({
      doc: value || '',
      extensions: [
        basicSetup,
        oneDark,
        lembaraTheme,
        saveKeymap,
        langComp.of(detectLanguage(filename)),
        wrapComp.of(wordWrap ? EditorView.lineWrapping : []),
        roComp.of(EditorState.readOnly.of(readonly)),
        EditorView.updateListener.of((update) => {
          if (update.docChanged && !internalUpdate) {
            onchange(update.state.doc.toString());
          }
        }),
      ],
    });

    view = new EditorView({
      state,
      parent: hostEl,
    });
  });

  $effect(() => {
    const nextVal = value ?? '';
    if (view && view.state.doc.toString() !== nextVal) {
      internalUpdate = true;
      view.dispatch({
        changes: { from: 0, to: view.state.doc.length, insert: nextVal },
      });
      internalUpdate = false;
    }
  });

  $effect(() => {
    const nextName = filename;
    if (view) {
      view.dispatch({
        effects: langComp.reconfigure(detectLanguage(nextName)),
      });
    }
  });

  $effect(() => {
    const wrap = wordWrap;
    if (view) {
      view.dispatch({
        effects: wrapComp.reconfigure(wrap ? EditorView.lineWrapping : []),
      });
    }
  });

  $effect(() => {
    const ro = readonly;
    if (view) {
      view.dispatch({
        effects: roComp.reconfigure(EditorState.readOnly.of(ro)),
      });
    }
  });

  onDestroy(() => {
    if (view) {
      view.destroy();
      view = null;
    }
  });
</script>

<div class="cm-host" bind:this={hostEl}></div>

<style>
  .cm-host {
    width: 100%;
    height: 100%;
    min-height: 260px;
    border: 1px solid var(--border-strong, #27272a);
    border-radius: 7px;
    overflow: hidden;
    background: #09090b;
  }
</style>

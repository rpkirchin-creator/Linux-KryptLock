import { build } from 'esbuild';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { test } from 'node:test';
import assert from 'node:assert/strict';

test('native archive previews', async () => {
  const result = await build({
    entryPoints: ['src/lib/linuxAppSource.ts'],
    bundle: true,
    platform: 'node',
    format: 'esm',
    loader: { '.png': 'dataurl' },
    write: false,
  });
  const source = await import(`data:text/javascript;base64,${Buffer.from(result.outputFiles[0].contents).toString('base64')}`);
  const dir = await mkdtemp(path.join(tmpdir(), 'kryptlock-preview-'));
  try {
    await writeFile(path.join(dir, 'kryptlock.py'), source.KRYPTLOCK_PY);
    await writeFile(path.join(dir, 'kryptlock_gui.py'), source.KRYPTLOCK_GUI_PY);
    await writeFile(path.join(dir, 'kryptlock_nautilus.py'), source.KRYPTLOCK_NAUTILUS_PY);
    const nautilusScript = source.LINUX_BUNDLE_FILES.find((file) => file.filename === 'nautilus-script.sh');
    assert.ok(nautilusScript);
    await writeFile(path.join(dir, 'nautilus-script.sh'), nautilusScript.content);
    const debBuilder = await build({
      entryPoints: ['src/lib/debBuilder.ts'],
      bundle: true,
      platform: 'node',
      format: 'esm',
      loader: { '.png': 'dataurl' },
      write: false,
    });
    const debModule = await import(`data:text/javascript;base64,${Buffer.from(debBuilder.outputFiles[0].contents).toString('base64')}`);
    const deb = path.join(dir, 'kryptlock.deb');
    await writeFile(deb, debModule.buildUbuntuDebBytes());
    const dataTar = spawnSync('dpkg-deb', ['--fsys-tarfile', deb], { maxBuffer: 20 * 1024 * 1024 });
    assert.equal(dataTar.status, 0, dataTar.stderr?.toString());
    for (const [file, expected] of [['kryptlock.py', source.KRYPTLOCK_PY], ['kryptlock_gui.py', source.KRYPTLOCK_GUI_PY]]) {
      const extracted = spawnSync('tar', ['-xO', `./usr/share/kryptlock/${file}`], {
        input: dataTar.stdout,
        encoding: 'utf8',
      });
      assert.equal(extracted.status, 0, extracted.stderr);
      assert.equal(extracted.stdout, expected);
    }
    const extension = spawnSync('tar', ['-xO', './usr/share/nautilus-python/extensions/kryptlock-nautilus.py'], {
      input: dataTar.stdout,
      encoding: 'utf8',
    });
    assert.equal(extension.status, 0, extension.stderr);
    assert.equal(extension.stdout, source.KRYPTLOCK_NAUTILUS_PY);
    const nautilus = spawnSync('/usr/bin/python3', ['tests/native_nautilus.py'], {
      env: {
        HOME: process.env.HOME,
        PATH: '/usr/bin:/bin',
        PYTHONPATH: dir,
        KRYPTLOCK_NAUTILUS_SCRIPT: path.join(dir, 'nautilus-script.sh'),
      },
      encoding: 'utf8',
    });
    assert.equal(nautilus.status, 0, `${nautilus.stdout}\n${nautilus.stderr}`);
    if (process.env.KRYPTLOCK_TEST_NAUTILUS === '1') {
      assert.doesNotMatch(nautilus.stderr, /skipped=/);
    }
    const run = spawnSync('python3', ['tests/native_preview.py'], {
      env: { ...process.env, PYTHONPATH: dir },
      encoding: 'utf8',
    });
    assert.equal(run.status, 0, `${run.stdout}\n${run.stderr}`);
    if (process.env.KRYPTLOCK_TEST_GTK === '1') {
      const gtk = spawnSync('/usr/bin/python3', ['tests/native_gtk_icon.py'], {
        env: { ...process.env, PYTHONPATH: dir },
        encoding: 'utf8',
      });
      assert.equal(gtk.status, 0, `${gtk.stdout}\n${gtk.stderr}`);
      const tk = spawnSync('/usr/bin/python3', ['tests/native_tk_icon.py'], {
        env: { ...process.env, PYTHONPATH: dir },
        encoding: 'utf8',
      });
      assert.equal(tk.status, 0, `${tk.stdout}\n${tk.stderr}`);
      const help = spawnSync('/usr/bin/python3', ['tests/native_gtk_help.py'], {
        env: { ...process.env, PYTHONPATH: dir },
        encoding: 'utf8',
      });
      assert.equal(help.status, 0, `${help.stdout}\n${help.stderr}`);
      const dialogs = spawnSync('/usr/bin/python3', ['tests/native_gtk_dialog.py'], {
        env: { ...process.env, PYTHONPATH: dir },
        encoding: 'utf8',
      });
      assert.equal(dialogs.status, 0, `${dialogs.stdout}\n${dialogs.stderr}`);
      const formatHelp = spawnSync('/usr/bin/python3', ['tests/native_gtk_format_help.py'], {
        env: { ...process.env, PYTHONPATH: dir },
        encoding: 'utf8',
      });
      assert.equal(formatHelp.status, 0, `${formatHelp.stdout}\n${formatHelp.stderr}`);
      const history = spawnSync('/usr/bin/python3', ['tests/native_gtk_history.py'], {
        env: { ...process.env, PYTHONPATH: dir },
        encoding: 'utf8',
      });
      assert.equal(history.status, 0, `${history.stdout}\n${history.stderr}`);
      const staged = spawnSync('/usr/bin/python3', ['tests/native_staged_preview.py'], {
        env: { ...process.env, PYTHONPATH: dir },
        encoding: 'utf8',
      });
      assert.equal(staged.status, 0, `${staged.stdout}\n${staged.stderr}`);
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

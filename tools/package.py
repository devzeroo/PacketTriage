#!/usr/bin/env python3
"""python3 tools/package.py OUTPUT_DIR   the files of a release. The same source always gives the same bytes."""

import hashlib, pathlib, shutil, subprocess, sys, zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = pathlib.Path(sys.argv[1]).resolve()
DIST = ROOT / 'dist'
V = (ROOT / 'VERSION').read_text().strip()
OUT.mkdir(parents=True, exist_ok=True)
READ = (
    'PacketTriage %s\n\nOpen index.html in a browser. It works from the disk, without internet. pt/ and es/ open in Portuguese and Spanish.\nIn a terminal, with Node.js 18 or newer: node cli/packettriage.js --help\n\nFree software under the GNU Affero General Public License, version 3 (see LICENSE), without any warranty.\nSource code: https://github.com/devzeroo/PacketTriage\n'
    % V
)


def build(*a):
    subprocess.run([sys.executable, str(ROOT / 'build.py'), *a], check=True, stdout=subprocess.DEVNULL)


def pack(name, extra):
    files = {str(f.relative_to(DIST)): f.read_bytes() for f in DIST.rglob('*') if f.is_file()}
    files.update({n: (ROOT / n).read_bytes() for n in ('LICENSE', 'NOTICE')})
    files.update({'licenses/' + f.name: f.read_bytes() for d in ('vendor', 'fonts') for f in (ROOT / d).glob('*.txt')})
    files.update(extra)
    with zipfile.ZipFile(OUT / name, 'w', zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for n in sorted(files):
            i = zipfile.ZipInfo(n, (1980, 1, 1, 0, 0, 0))
            i.compress_type = zipfile.ZIP_DEFLATED
            i.external_attr = 0o644 << 16
            z.writestr(i, files[n])


build('--app')
pack('packettriage-%s-website.zip' % V, {'vt-relay.js': (ROOT / 'tools/vt-relay.js').read_bytes()})
build()
(DIST / '.htaccess').unlink()
pack('packettriage-%s.zip' % V, {'README.txt': READ.encode()})
shutil.copy(DIST / 'index.html', OUT / ('packettriage-%s.html' % V))
shutil.copy(DIST / 'cli/packettriage.js', OUT / ('packettriage-%s-cli.js' % V))
build()
sums = ''.join(
    '%s  %s\n' % (hashlib.sha256(f.read_bytes()).hexdigest(), f.name)
    for f in sorted(OUT.iterdir())
    if f.name != 'SHA256SUMS'
)
(OUT / 'SHA256SUMS').write_text(sums)
print(sums, end='')

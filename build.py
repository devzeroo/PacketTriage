#!/usr/bin/env python3
"""Builds the single-file site into dist/. Standard library only.

python3 build.py                                  dist/index.html, dist/pt/, dist/es/
python3 build.py --app                            same, plus what lets a hosted copy be installed and work offline
python3 build.py --no-geoip                       without the GeoIP database (3.7 MB): the person opens one
python3 build.py --url https://packettriage.com   same as --app, plus canonical, hreflang, social image and sitemap
"""

import argparse, base64, gzip, hashlib, html, json, pathlib, re, shutil, sys

ROOT = pathlib.Path(__file__).resolve().parent
DIST = ROOT / 'dist'
R = lambda p: (ROOT / p).read_text(encoding='utf-8')
b64 = lambda b: base64.b64encode(b).decode()
VERSION = R('VERSION').strip()
LANGS = {
    'en': (
        'en',
        'PacketTriage: find what is wrong in a PCAP, in your browser',
        'Free, open source network troubleshooting and DFIR triage. Open a Wireshark or tcpdump capture and see what is wrong, in plain language. The file never leaves your computer.',
    ),
    'pt': (
        'pt-BR',
        'PacketTriage: descubra o que há de errado em um PCAP, no navegador',
        'Troubleshooting de rede e triagem de DFIR, grátis e de código aberto. Abra uma captura do Wireshark ou do tcpdump e veja o que está errado, em linguagem simples. O arquivo não sai do seu computador.',
    ),
    'es': (
        'es',
        'PacketTriage: descubra qué falla en un PCAP, en su navegador',
        'Diagnóstico de red y triaje DFIR, gratis y de código abierto. Abra una captura de Wireshark o tcpdump y vea qué está mal, en lenguaje sencillo. El archivo no sale de su computadora.',
    ),
}
GEOIP = '--no-geoip' not in sys.argv
EXAMPLES = {
    'COMPANY': 'company-incident',
    'OFFICE': 'office-incident',
    'BEFORE': 'before-change',
    'AFTER': 'after-change',
    'INTRUSION': 'intrusion-exercise',
}

# the files of the source, in the order in which they are put together. The tests and the linter read the same list
PARTS = json.loads(R('src/parts.json'))


def join(names):
    """Each file ends its own line, so that a comment at the end of one never hides the start of the next"""
    return ''.join(R('src/' + f).rstrip('\n') + '\n' for f in names)


def engine():
    """The engine is one function: its files share their names with each other, and only the ones in engine_gives come out"""
    return (
        R('src/hash.js')
        + 'const Engine=(()=>{\n'
        + join(PARTS['engine'])
        + 'return {'
        + ','.join(PARTS['engine_gives'])
        + '};\n})();\n'
    )


def app():
    """The screens are one block, so that they share their names and leave none in the window"""
    data = (
        'const DEMO='
        + json.dumps({f: R('examples/' + f) for f in ('example-indicators.csv', 'example-alerts.json')})
        + ';\nconst OUI='
        + json.dumps(R('src/oui.txt'), ensure_ascii=False)
        + ';\nconst CODES='
        + json.dumps({i: c for c, i in re.findall(r'^(PT-\S+) (\S+)$', R('library/detections.txt'), re.M)})
        + ';\n'
    )
    files = PARTS['page'][:]
    demo = R('tools/ai-demo.js') if '--ai-demo' in sys.argv else ''
    return '{\n' + data + join(files[:-1]) + demo + join(files[-1:]) + '}\n'


def fonts():
    f = lambda fam, name, w: (
        "@font-face{font-family:'%s';font-weight:%s;font-display:swap;src:url(data:font/woff2;base64,%s) format('woff2')}"
        % (fam, w, b64((ROOT / 'fonts' / name).read_bytes()))
    )
    return (
        f('Inter Variable', 'inter-latin-wght-normal.woff2', '100 900')
        + '\n'
        + f('JetBrains Mono Variable', 'jetbrains-mono-latin-wght-normal.woff2', '100 800')
        + ''.join('\n' + f('Chakra Petch', 'chakra-petch-latin-%d-normal.woff2' % w, w) for w in (500, 700))
    )


# what a copy that travels alone has to say about its license
TERMS = (
    'PacketTriage '
    + VERSION
    + '. SPDX-License-Identifier: AGPL-3.0-only\nFree software under the GNU Affero General Public License, version 3, without any warranty.\nLicense: https://github.com/devzeroo/PacketTriage/blob/main/LICENSE\nSource code: https://github.com/devzeroo/PacketTriage\n\n'
)


def body():
    p = R('src/page.html')
    for k in ('country', 'asn'):
        p = p.replace(
            '/*GEO_%s*/' % k.upper(), b64((ROOT / 'vendor' / ('dbip-%s.gz' % k)).read_bytes()) if GEOIP else ''
        )
    for k, s in (
        ('TEXTS', join(PARTS['texts'] + PARTS['page_texts'])),
        ('ENGINE', engine()),
        ('JOB', R('src/job.js')),
        ('APP', app()),
    ):
        p = p.replace('/*%s*/' % k, s.replace('</script', '<\\/script'), 1)
    p = (
        p.replace('/*FONTS*/', fonts(), 1)
        .replace('/*SKIN*/', R('src/skin.css') + R('src/board.css') + R('src/cyber.css'), 1)
        .replace('/*VERSION*/', VERSION)
    )
    for l in LANGS:
        p = p.replace(
            '/*SIG_%s*/' % l.upper(),
            R('src/catalog/%s.txt' % l).replace('\\', '\\\\').replace('`', '\\`').replace('${', '\\${').strip(),
        )
    for k, f in EXAMPLES.items():
        p = p.replace('/*%s*/' % k, b64(gzip.compress((ROOT / 'examples' / (f + '.pcap')).read_bytes(), 9, mtime=0)))
    third = (
        'This product'
        + R('NOTICE').split('This product', 1)[1]
        + '\n'
        + R('vendor/oui-data-LICENSE.txt')
        + '\n'
        + R('vendor/attack-LICENSE.txt')
    )  # licenses that must travel with the page
    return p.rstrip() + '\n<!--\n' + TERMS + third.replace('--', '- -').strip() + '\n-->\n'


def cli():
    """The same engine, texts and reports as one script for Node.js"""
    texts = ''.join(
        'I18N.load(%s,%s);\n' % (json.dumps(l), json.dumps(R('src/catalog/%s.txt' % l), ensure_ascii=False))
        for l in LANGS
    )
    third = 'This product' + R('NOTICE').split('This product', 1)[1] + '\n' + R('vendor/attack-LICENSE.txt')
    src = [
        join(PARTS['texts']),
        '/*ENGINE-*/' + engine() + '/*-ENGINE*/',
        texts,
        join(['pdf.js', 'report.js', 'cli.js']),
    ]
    return (
        '#!/usr/bin/env node\n/*! '
        + TERMS
        + third.replace('*/', '* /').strip()
        + '\n*/\n(()=>{\nconst VERSION='
        + json.dumps(VERSION)
        + ';\n'
        + '\n'.join(src)
        + '\n})();\n'
    )


def csp(page, app=False):
    """No connection is allowed, so the capture has no way out. Scripts are pinned by hash. The one frame is the lookup on VirusTotal (src/vt.html)."""
    h = [
        "'sha256-%s'" % b64(hashlib.sha256(s.encode()).digest())
        for s in re.findall(r'<script[^>]*>(.*?)</script>', page, re.S)
    ]
    return (
        "default-src 'none'; script-src %s; worker-src %sblob:; style-src 'unsafe-inline'; font-src data:; img-src data: blob: 'self'; connect-src 'none'; frame-src %s; %sform-action 'none'; base-uri 'none'"
        % (
            ' '.join(h),
            "'self' " if app else '',
            "'self'" if app else 'https://packettriage.com/app/vt/ https://packettriage.com/app/ai/',
            "manifest-src 'self'; " if app else '',
        )
    )


def installable(pages):
    """Manifest, icons and the script that keeps the page for offline use. Only a hosted copy has a use for them."""
    icon = lambda f, n, **k: {'src': f + '.png', 'sizes': '%dx%d' % (n, n), 'type': 'image/png', **k}
    for f in ('icon-192', 'icon-512', 'maskable-512'):
        shutil.copy(ROOT / 'src/app' / (f + '.png'), DIST / (f + '.png'))
    m = {
        'name': 'PacketTriage',
        'short_name': 'PacketTriage',
        'description': LANGS['en'][2],
        'id': './',
        'start_url': './',
        'scope': './',
        'display': 'standalone',
        'background_color': '#080c12',
        'theme_color': '#080c12',
        'categories': ['utilities', 'security'],
        'icons': [icon('icon-192', 192), icon('icon-512', 512), icon('maskable-512', 512, purpose='maskable')],
        'file_handlers': [
            {
                'action': './',
                'accept': {'application/vnd.tcpdump.pcap': ['.pcap', '.cap'], 'application/x-pcapng': ['.pcapng']},
            }
        ],
        'launch_handler': {'client_mode': 'navigate-new'},
    }
    (DIST / 'manifest.webmanifest').write_text(json.dumps(m, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    build = VERSION + '-' + hashlib.sha256(''.join(pages).encode()).hexdigest()[:12]
    (DIST / 'sw.js').write_text(
        R('src/app/sw.js')
        .replace('/*BUILD*/', build)
        .replace('/*KEEP*/', json.dumps(['./', 'manifest.webmanifest', 'icon-192.png'])[1:-1]),
        encoding='utf-8',
    )


def lookup():
    """The small page that asks VirusTotal, apart from the app. It only talks to its own server (tools/vt-relay.js)"""
    p = R('src/vt.html')
    h = b64(hashlib.sha256(re.search(r'<script>(.*?)</script>', p, re.S).group(1).encode()).digest())
    f = DIST / 'vt' / 'index.html'
    f.parent.mkdir()
    f.write_text(
        p.replace(
            '<!--HEAD-->',
            "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; script-src 'sha256-%s'; connect-src 'self'; form-action 'none'; base-uri 'none'\">"
            % h,
            1,
        ),
        encoding='utf-8',
    )


def flima():
    """The small page that talks to the AI providers, apart from the app. It reaches these three addresses and nothing else"""
    p = R('src/ai.html')
    h = b64(hashlib.sha256(re.search(r'<script>(.*?)</script>', p, re.S).group(1).encode()).digest())
    f = DIST / 'ai' / 'index.html'
    f.parent.mkdir()
    f.write_text(
        p.replace(
            '<!--HEAD-->',
            "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; script-src 'sha256-%s'; connect-src https://api.anthropic.com https://api.openai.com https://api.deepseek.com; form-action 'none'; base-uri 'none'\">"
            % h,
            1,
        ),
        encoding='utf-8',
    )


def site(url, app):
    app = app or bool(url)
    pages = []
    p = body()
    policy = csp(p, app)
    shutil.rmtree(DIST, ignore_errors=True)
    path = lambda l: '' if l == 'en' else l + '/'
    for l, (tag, title, desc) in LANGS.items():
        e = html.escape
        head = [
            '<meta http-equiv="Content-Security-Policy" content="%s">' % policy,
            '<title>%s</title>' % e(title),
            '<meta name="description" content="%s">' % e(desc),
            '<meta property="og:type" content="website">',
            '<meta property="og:title" content="%s">' % e(title),
            '<meta property="og:description" content="%s">' % e(desc),
            '<meta name="twitter:card" content="summary_large_image">',
            '<meta name="theme-color" content="#080c12">',
            '<link rel="icon" href="data:image/svg+xml;base64,%s">' % b64((ROOT / 'src/icon.svg').read_bytes()),
        ]
        if app:
            head += [
                '<link rel="manifest" href="%smanifest.webmanifest">' % ('../' if path(l) else ''),
                '<link rel="apple-touch-icon" href="%sicon-192.png">' % ('../' if path(l) else ''),
            ]
        if url:
            head += [
                '<link rel="canonical" href="%s/%s">' % (url, path(l)),
                '<meta property="og:url" content="%s/%s">' % (url, path(l)),
                '<meta property="og:image" content="%s/og.png">' % url,
            ]
            head += [
                '<link rel="alternate" hreflang="%s" href="%s/%s">' % (LANGS[k][0], url, path(k)) for k in LANGS
            ] + ['<link rel="alternate" hreflang="x-default" href="%s/">' % url]
        ld = {
            '@context': 'https://schema.org',
            '@type': 'SoftwareApplication',
            'name': 'PacketTriage',
            'description': desc,
            'applicationCategory': 'SecurityApplication',
            'operatingSystem': 'Any (web browser)',
            'softwareVersion': VERSION,
            'offers': {'@type': 'Offer', 'price': '0', 'priceCurrency': 'USD'},
        }
        head.append(
            '<script type="application/ld+json">%s</script>'
            % json.dumps(ld, ensure_ascii=False).replace('<', '\\u003c')
        )
        out = p.replace('<!--HEAD-->', '\n'.join(head), 1).replace(
            '<html lang="en" data-lang="en">', '<html lang="%s" data-lang="%s">' % (tag, l), 1
        )
        f = DIST / path(l) / 'index.html'
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(out, encoding='utf-8')
        pages.append(out)
        print(f.relative_to(ROOT), f.stat().st_size)
    if (ROOT / 'docs/media/og.png').exists():
        shutil.copy(ROOT / 'docs/media/og.png', DIST / 'og.png')
    (DIST / '.htaccess').write_text(
        '# Apache / LiteSpeed (Hostinger): security headers and compression\n<IfModule mod_headers.c>\nHeader always set X-Content-Type-Options "nosniff"\nHeader always set Referrer-Policy "no-referrer"\nHeader always set Content-Security-Policy "frame-ancestors \'none\'" "expr=%{REQUEST_URI} !~ m#/(vt|ai)/#"\nHeader always set Permissions-Policy "camera=(), microphone=(), geolocation=()"\n</IfModule>\n<IfModule mod_deflate.c>\nAddOutputFilterByType DEFLATE text/html text/javascript application/javascript\n</IfModule>\nAddType application/manifest+json .webmanifest\n'
    )
    if app:
        installable(pages)
        lookup()
        flima()
    c = DIST / 'cli' / 'packettriage.js'
    c.parent.mkdir()
    c.write_text(cli(), encoding='utf-8')
    c.chmod(0o755)
    print(c.relative_to(ROOT), c.stat().st_size)
    if url:
        (DIST / 'robots.txt').write_text('User-agent: *\nAllow: /\nSitemap: %s/sitemap.xml\n' % url)
        (DIST / 'sitemap.xml').write_text(
            '<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
            + ''.join('<url><loc>%s/%s</loc></url>\n' % (url, path(l)) for l in LANGS)
            + '</urlset>\n'
        )


if __name__ == '__main__':
    a = argparse.ArgumentParser()
    a.add_argument('--url', default='')
    a.add_argument('--app', action='store_true', help='installable, for a hosted copy')
    a.add_argument('--no-geoip', action='store_true', help='leave the GeoIP database out')
    a.add_argument(
        '--ai-demo',
        action='store_true',
        help='Flima AI with example answers kept in the page, without key or connection',
    )
    a.add_argument(
        '--fragment', help='also write the page without title, icon and policy to this file (for embedding hosts)'
    )
    o = a.parse_args()
    site(o.url.rstrip('/'), o.app)
    if o.fragment:
        pathlib.Path(o.fragment).write_text(
            body().replace('<!--HEAD-->', '<title>PacketTriage</title>', 1), encoding='utf-8'
        )

#!/usr/bin/env python3
"""Builds the single-file site into dist/. Standard library only.

  python3 build.py                                  dist/index.html, dist/pt/, dist/es/
  python3 build.py --app                            same, plus what lets a hosted copy be installed and work offline
  python3 build.py --no-geoip                       without the GeoIP database (3.7 MB): the person opens one
  python3 build.py --url https://packettriage.com   same as --app, plus canonical, hreflang, social image and sitemap
"""
import argparse, base64, gzip, hashlib, html, json, pathlib, re, shutil, sys
ROOT = pathlib.Path(__file__).resolve().parent; DIST = ROOT / 'dist'
R = lambda p: (ROOT / p).read_text(encoding='utf-8')
b64 = lambda b: base64.b64encode(b).decode()
VERSION = R('VERSION').strip()
LANGS = {
    'en': ('en', 'PacketTriage: find what is wrong in a PCAP, in your browser', 'Free, open source network troubleshooting and DFIR triage. Open a Wireshark or tcpdump capture and see what is wrong, in plain language. The file never leaves your computer.'),
    'pt': ('pt-BR', 'PacketTriage: descubra o que há de errado em um PCAP, no navegador', 'Troubleshooting de rede e triagem de DFIR, grátis e de código aberto. Abra uma captura do Wireshark ou do tcpdump e veja o que está errado, em linguagem simples. O arquivo não sai do seu computador.'),
    'es': ('es', 'PacketTriage: descubra qué falla en un PCAP, en su navegador', 'Diagnóstico de red y triaje DFIR, gratis y de código abierto. Abra una captura de Wireshark o tcpdump y vea qué está mal, en lenguaje sencillo. El archivo no sale de su computadora.'),
}
GEOIP = '--no-geoip' not in sys.argv
EXAMPLES = {'COMPANY': 'company-incident', 'OFFICE': 'office-incident', 'BEFORE': 'before-change', 'AFTER': 'after-change', 'INTRUSION': 'intrusion-exercise'}

def engine():
    """decode + TCP streams + signature table + analysis (with the comparison placed inside)"""
    return R('src/hash.js') + R('src/decode.js') + R('src/packets.js') + R('src/stream.js') + R('src/boss.js') + R('src/quic.js') + R('src/files.js') + R('src/logins.js') + R('src/search.js') + R('src/proto.js') + R('src/lan.js') + R('src/serv.js') + R('src/netflow.js') + R('src/frames.js') + R('src/anon.js') + R('src/sigs.js') + R('src/intel.js') + R('src/signs.js') + R('src/episodes.js') + R('src/proof.js') + R('src/story.js') + R('src/causes.js') + R('src/sight.js') + R('src/quality.js') + R('src/known.js') + R('src/order.js') + R('src/lookup.js') + R('src/finds.js') + R('src/sources.js') + R('src/geo.js') + R('src/graph.js') + R('src/rules.js') + R('src/analyze.js').replace('/*COMPARE*/', R('src/compare.js') + R('src/validate.js') + R('src/points.js'))

def fonts():
    f = lambda fam, name, w: "@font-face{font-family:'%s';font-weight:%s;font-display:swap;src:url(data:font/woff2;base64,%s) format('woff2')}" % (fam, w, b64((ROOT / 'fonts' / name).read_bytes()))
    return f('Inter Variable', 'inter-latin-wght-normal.woff2', '100 900') + '\n' + f('JetBrains Mono Variable', 'jetbrains-mono-latin-wght-normal.woff2', '100 800') + ''.join('\n' + f('Chakra Petch', 'chakra-petch-latin-%d-normal.woff2' % w, w) for w in (500, 700))

# what a copy that travels alone has to say about its license
TERMS = 'PacketTriage ' + VERSION + '. SPDX-License-Identifier: AGPL-3.0-only\nFree software under the GNU Affero General Public License, version 3, without any warranty.\nLicense: https://github.com/devzeroo/PacketTriage/blob/main/LICENSE\nSource code: https://github.com/devzeroo/PacketTriage\n\n'

def body():
    p = R('src/page.html')
    for k in ('country', 'asn'): p = p.replace('/*GEO_%s*/' % k.upper(), b64((ROOT / 'vendor' / ('dbip-%s.gz' % k)).read_bytes()) if GEOIP else '')
    for k, f in (('I18N', 'src/i18n.js'), ('UI', 'src/ui.js'), ('JOB', 'src/job.js'), ('APP', 'src/app.js')):
        s = R(f) + (R('src/ui-intel.js') + '\n' + R('src/ui-tools.js') + '\n' + R('src/ui-map.js') + '\n' + R('src/ui-vt.js') + '\n' + R('src/ui-ai.js') + '\n' + R('src/ui-boss.js') + '\n' + R('src/ui-files.js') + '\n' + R('src/ui-content.js') if k == 'UI' else '')
        if k == 'APP': s = s.replace('/*VIEWS*/', 'const DEMO=' + json.dumps({f: R('examples/' + f) for f in ('example-indicators.csv', 'example-alerts.json')}) + ';\nconst OUI=' + json.dumps(R('src/oui.txt'), ensure_ascii=False) + ';\n' + R('src/pdf.js') + R('src/report.js') + R('src/twin.js') + R('src/views.js') + R('src/tools.js') + R('src/world.js') + R('src/pane.js') + R('src/graph-iso.js') + R('src/graph-view.js') + R('src/geo-view.js') + R('src/vt.js') + R('src/ai.js') + R('src/boss-view.js') + R('src/files-view.js') + R('src/content-view.js') + R('src/runner.js') + (R('tools/ai-demo.js') if '--ai-demo' in sys.argv else ''))
        p = p.replace('/*%s*/' % k, s.replace('</script', '<\\/script'), 1)
    p = p.replace('/*ENGINE*/', engine().replace('</script', '<\\/script'), 1).replace('/*FONTS*/', fonts(), 1).replace('/*SKIN*/', R('src/skin.css') + R('src/cyber.css'), 1).replace('/*VERSION*/', VERSION)
    for l in LANGS: p = p.replace('/*SIG_%s*/' % l.upper(), R('src/catalog/%s.txt' % l).replace('\\', '\\\\').replace('`', '\\`').replace('${', '\\${').strip())
    for k, f in EXAMPLES.items(): p = p.replace('/*%s*/' % k, b64(gzip.compress((ROOT / 'examples' / (f + '.pcap')).read_bytes(), 9, mtime=0)))
    third = 'This product' + R('NOTICE').split('This product', 1)[1] + '\n' + R('vendor/oui-data-LICENSE.txt') + '\n' + R('vendor/attack-LICENSE.txt') # licenses that must travel with the page
    return p.rstrip() + '\n<!--\n' + TERMS + third.replace('--', '- -').strip() + '\n-->\n'

def cli():
    """The same engine, texts and reports as one script for Node.js"""
    texts = ''.join('I18N.load(%s,%s);\n' % (json.dumps(l), json.dumps(R('src/catalog/%s.txt' % l), ensure_ascii=False)) for l in LANGS)
    third = 'This product' + R('NOTICE').split('This product', 1)[1] + '\n' + R('vendor/attack-LICENSE.txt')
    src = [R(f) for f in ('src/i18n.js', 'src/ui.js', 'src/ui-intel.js', 'src/ui-tools.js', 'src/ui-map.js', 'src/ui-vt.js', 'src/ui-boss.js')] + ['/*ENGINE-*/' + engine() + '/*-ENGINE*/', texts, R('src/pdf.js'), R('src/report.js'), R('src/cli.js')]
    return '#!/usr/bin/env node\n/*! ' + TERMS + third.replace('*/', '* /').strip() + '\n*/\n(()=>{\nconst module=undefined, VERSION=' + json.dumps(VERSION) + ';\n' + '\n'.join(src) + '\n})();\n'

def csp(page, app=False):
    """No connection is allowed, so the capture has no way out. Scripts are pinned by hash. The one frame is the lookup on VirusTotal (src/vt.html)."""
    h = ["'sha256-%s'" % b64(hashlib.sha256(s.encode()).digest()) for s in re.findall(r'<script[^>]*>(.*?)</script>', page, re.S)]
    return "default-src 'none'; script-src %s; worker-src %sblob:; style-src 'unsafe-inline'; font-src data:; img-src data: blob: 'self'; connect-src 'none'; frame-src %s; %sform-action 'none'; base-uri 'none'" % (' '.join(h), "'self' " if app else '', "'self'" if app else 'https://packettriage.com/app/vt/ https://packettriage.com/app/ai/', "manifest-src 'self'; " if app else '')

def installable(pages):
    """Manifest, icons and the script that keeps the page for offline use. Only a hosted copy has a use for them."""
    icon = lambda f, n, **k: {'src': f + '.png', 'sizes': '%dx%d' % (n, n), 'type': 'image/png', **k}
    for f in ('icon-192', 'icon-512', 'maskable-512'): shutil.copy(ROOT / 'src/app' / (f + '.png'), DIST / (f + '.png'))
    m = {'name': 'PacketTriage', 'short_name': 'PacketTriage', 'description': LANGS['en'][2], 'id': './', 'start_url': './', 'scope': './', 'display': 'standalone', 'background_color': '#080c12', 'theme_color': '#080c12', 'categories': ['utilities', 'security'],
         'icons': [icon('icon-192', 192), icon('icon-512', 512), icon('maskable-512', 512, purpose='maskable')],
         'file_handlers': [{'action': './', 'accept': {'application/vnd.tcpdump.pcap': ['.pcap', '.cap'], 'application/x-pcapng': ['.pcapng']}}], 'launch_handler': {'client_mode': 'navigate-new'}}
    (DIST / 'manifest.webmanifest').write_text(json.dumps(m, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    build = VERSION + '-' + hashlib.sha256(''.join(pages).encode()).hexdigest()[:12]
    (DIST / 'sw.js').write_text(R('src/app/sw.js').replace('/*BUILD*/', build).replace('/*KEEP*/', json.dumps(['./', 'manifest.webmanifest', 'icon-192.png'])), encoding='utf-8')

def lookup():
    """The small page that asks VirusTotal, apart from the app. It only talks to its own server (tools/vt-relay.js)"""
    p = R('src/vt.html'); h = b64(hashlib.sha256(re.search(r'<script>(.*?)</script>', p, re.S).group(1).encode()).digest())
    f = DIST / 'vt' / 'index.html'; f.parent.mkdir(); f.write_text(p.replace('<!--HEAD-->', '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; script-src \'sha256-%s\'; connect-src \'self\'; form-action \'none\'; base-uri \'none\'">' % h, 1), encoding='utf-8')

def flima():
    """The small page that talks to the AI providers, apart from the app. It reaches these three addresses and nothing else"""
    p = R('src/ai.html'); h = b64(hashlib.sha256(re.search(r'<script>(.*?)</script>', p, re.S).group(1).encode()).digest())
    f = DIST / 'ai' / 'index.html'; f.parent.mkdir(); f.write_text(p.replace('<!--HEAD-->', '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; script-src \'sha256-%s\'; connect-src https://api.anthropic.com https://api.openai.com https://api.deepseek.com; form-action \'none\'; base-uri \'none\'">' % h, 1), encoding='utf-8')

def site(url, app):
    app = app or bool(url); pages = []; p = body(); policy = csp(p, app); shutil.rmtree(DIST, ignore_errors=True); path = lambda l: '' if l == 'en' else l + '/'
    for l, (tag, title, desc) in LANGS.items():
        e = html.escape
        head = ['<meta http-equiv="Content-Security-Policy" content="%s">' % policy, '<title>%s</title>' % e(title), '<meta name="description" content="%s">' % e(desc),
                '<meta property="og:type" content="website">', '<meta property="og:title" content="%s">' % e(title), '<meta property="og:description" content="%s">' % e(desc), '<meta name="twitter:card" content="summary_large_image">', '<meta name="theme-color" content="#080c12">',
                "<link rel=\"icon\" href=\"data:image/svg+xml;base64,%s\">" % b64((ROOT / 'src/icon.svg').read_bytes())]
        if app: head += ['<link rel="manifest" href="%smanifest.webmanifest">' % ('../' if path(l) else ''), '<link rel="apple-touch-icon" href="%sicon-192.png">' % ('../' if path(l) else '')]
        if url:
            head += ['<link rel="canonical" href="%s/%s">' % (url, path(l)), '<meta property="og:url" content="%s/%s">' % (url, path(l)), '<meta property="og:image" content="%s/og.png">' % url]
            head += ['<link rel="alternate" hreflang="%s" href="%s/%s">' % (LANGS[k][0], url, path(k)) for k in LANGS] + ['<link rel="alternate" hreflang="x-default" href="%s/">' % url]
        ld = {'@context': 'https://schema.org', '@type': 'SoftwareApplication', 'name': 'PacketTriage', 'description': desc, 'applicationCategory': 'SecurityApplication', 'operatingSystem': 'Any (web browser)', 'softwareVersion': VERSION, 'offers': {'@type': 'Offer', 'price': '0', 'priceCurrency': 'USD'}}
        head.append('<script type="application/ld+json">%s</script>' % json.dumps(ld, ensure_ascii=False).replace('<', '\\u003c'))
        out = p.replace('<!--HEAD-->', '\n'.join(head), 1).replace('<html lang="en" data-lang="en">', '<html lang="%s" data-lang="%s">' % (tag, l), 1)
        f = DIST / path(l) / 'index.html'; f.parent.mkdir(parents=True, exist_ok=True); f.write_text(out, encoding='utf-8'); pages.append(out); print(f.relative_to(ROOT), f.stat().st_size)
    if (ROOT / 'docs/media/og.png').exists(): shutil.copy(ROOT / 'docs/media/og.png', DIST / 'og.png')
    (DIST / '.htaccess').write_text('# Apache / LiteSpeed (Hostinger): security headers and compression\n<IfModule mod_headers.c>\nHeader always set X-Content-Type-Options "nosniff"\nHeader always set Referrer-Policy "no-referrer"\nHeader always set Content-Security-Policy "frame-ancestors \'none\'" "expr=%{REQUEST_URI} !~ m#/(vt|ai)/#"\nHeader always set Permissions-Policy "camera=(), microphone=(), geolocation=()"\n</IfModule>\n<IfModule mod_deflate.c>\nAddOutputFilterByType DEFLATE text/html text/javascript application/javascript\n</IfModule>\nAddType application/manifest+json .webmanifest\n')
    if app: installable(pages); lookup(); flima()
    c = DIST / 'cli' / 'packettriage.js'; c.parent.mkdir(); c.write_text(cli(), encoding='utf-8'); c.chmod(0o755); print(c.relative_to(ROOT), c.stat().st_size)
    if url:
        (DIST / 'robots.txt').write_text('User-agent: *\nAllow: /\nSitemap: %s/sitemap.xml\n' % url)
        (DIST / 'sitemap.xml').write_text('<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n' + ''.join('<url><loc>%s/%s</loc></url>\n' % (url, path(l)) for l in LANGS) + '</urlset>\n')

if __name__ == '__main__':
    a = argparse.ArgumentParser(); a.add_argument('--url', default=''); a.add_argument('--app', action='store_true', help='installable, for a hosted copy'); a.add_argument('--no-geoip', action='store_true', help='leave the GeoIP database out'); a.add_argument('--ai-demo', action='store_true', help='Flima AI with example answers kept in the page, without key or connection'); a.add_argument('--fragment', help='also write the page without title, icon and policy to this file (for embedding hosts)'); o = a.parse_args()
    site(o.url.rstrip('/'), o.app)
    if o.fragment: pathlib.Path(o.fragment).write_text(body().replace('<!--HEAD-->', '<title>PacketTriage</title>', 1), encoding='utf-8')

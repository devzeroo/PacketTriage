/* PDF of a report, without any library: text, headings, lists and tables on A4 pages, with the fonts every PDF reader has.
   It walks the same HTML that the report uses, so the two never say different things. */
const Pdf = (() => {
  const W = 595.28;
  const H = 841.89;
  const L = 46;
  const RT = 46;
  const TOP = 52;
  const BOT = 54;
  // widths of Helvetica and Helvetica Bold in WinAnsi, from space to ~, and of the accented letters by their base letter
  const N =
    '278 278 355 556 556 889 667 191 333 333 389 584 278 333 278 278 556 556 556 556 556 556 556 556 556 556 278 278 584 584 584 556 1015 667 667 722 722 667 611 778 722 278 500 667 556 833 722 778 667 778 722 667 611 722 667 944 667 667 611 278 278 278 469 556 333 556 556 500 556 556 278 556 556 222 222 500 222 833 556 556 556 556 333 500 278 556 500 722 500 500 500 334 260 334 584'
      .split(' ')
      .map(Number);
  const B =
    '278 333 474 556 556 889 722 238 333 333 389 584 278 333 278 278 556 556 556 556 556 556 556 556 556 556 333 333 584 584 584 611 975 722 722 722 722 667 611 778 722 278 556 722 611 833 722 778 667 778 722 667 611 722 667 944 667 667 611 333 278 333 584 556 333 556 611 556 611 556 333 611 611 278 278 556 278 889 611 611 611 611 389 556 333 611 556 778 556 556 500 389 280 389 584'
      .split(' ')
      .map(Number);
  const EXTRA = {
    '€': 128,
    '‚': 130,
    '„': 132,
    '…': 133,
    '†': 134,
    '•': 149,
    '–': 150,
    '—': 151,
    '™': 153,
    '‘': 145,
    '’': 146,
    '“': 147,
    '”': 148,
    Œ: 140,
    œ: 156,
    Š: 138,
    š: 154,
    Ž: 142,
    ž: 158,
    Ÿ: 159,
  };
  const SWAP = {
    '→': '->',
    '←': '<-',
    '↔': '<->',
    '≥': '>=',
    '≤': '<=',
    '✓': '+',
    '✕': 'x',
    '★': '*',
    '☆': '*',
    '×': '\xd7',
    '−': '-',
    '\u00a0': ' ',
    '\u202f': ' ',
    '\u2009': ' ',
    '●': '\u2022',
  };
  const code = (c) => {
    const n = c.codePointAt(0);
    return (n >= 32 && n < 127) || (n >= 160 && n < 256) ? n : EXTRA[c] || 0;
  };
  const norm = (s) => {
    let o = '';
    for (const c of String(s)) {
      const x = SWAP[c] || c;
      for (const y of x) {
        if (code(y)) o += y;
        else if (/\s/.test(y)) o += ' ';
        else {
          const b = y.normalize('NFD')[0];
          o += code(b) ? b : '?';
        }
      }
    }
    return o;
  };
  const width = (c, f) => {
    if (f === 2) return 600;
    const T = f === 1 ? B : N;
    const n = code(c);
    if (n < 127) return T[n - 32];
    if (n === 133 || n === 151 || n === 153) return 1000;
    if (n >= 192 && n !== 215 && n !== 247) {
      const b = c.normalize('NFD')[0].codePointAt(0);
      if (b < 127) return T[b - 32];
    }
    return n === 150 || n === 128 ? 556 : n === 149 ? 350 : n >= 145 && n <= 148 ? (n < 147 ? 222 : 333) : 556;
  };
  const len = (s, f, z) => {
    let w = 0;
    for (const c of s) w += width(c, f);
    return (w * z) / 1000;
  };
  const lit = (s) => {
    let o = '(';
    for (const c of s) {
      const n = code(c);
      o += n === 40 || n === 41 || n === 92 ? '\\' + c : n < 127 ? c : '\\' + n.toString(8).padStart(3, '0');
    }
    return o + ')';
  };
  function wrap(t, f, z, w) {
    const out = [];
    let l = '';
    for (let x of t.split(/ +/)) {
      if (!x) continue;
      for (;;) {
        const y = l ? l + ' ' + x : x;
        if (len(y, f, z) <= w) {
          l = y;
          break;
        }
        if (l && len(x, f, z) <= w) {
          out.push(l);
          l = x;
          break;
        } // a word longer than the line is cut
        let k = 0;
        let c = l ? len(l + ' ', f, z) : 0;
        while (k < x.length && c + (width(x[k], f) * z) / 1000 <= w) c += (width(x[k++], f) * z) / 1000;
        if (k < 4 && l) {
          out.push(l);
          l = '';
          continue;
        }
        k = Math.max(1, k);
        out.push((l ? l + ' ' : '') + x.slice(0, k));
        l = '';
        x = x.slice(k);
        if (!x) break;
      }
    }
    if (l) out.push(l);
    return out.length ? out : [''];
  }
  // blocks: {k:'h1|h2|h3|p|li|pre|table|gap', t, rows, head}
  function make(blocks, o = {}) {
    const pages = [];
    let c = '';
    let y = 0;
    const col = (x) => x.map((v) => (v / 255).toFixed(3)).join(' ');
    const INK = [26, 41, 60];
    const MUT = [92, 112, 136];
    const LINE = [220, 227, 237];
    const page = () => {
      if (c) pages.push(c);
      c = '';
      y = H - TOP;
    };
    const need = (h) => {
      if (y - h < BOT) page();
    };
    const text = (s, x, yy, f, z, k) => {
      c += `BT /F${f + 1} ${z} Tf ${col(k)} rg 1 0 0 1 ${x.toFixed(2)} ${yy.toFixed(2)} Tm ${lit(s)} Tj ET\n`;
    };
    const rule = (yy, x0 = L, x1 = W - RT) => {
      c += `${col(LINE)} RG .6 w ${x0.toFixed(2)} ${yy.toFixed(2)} m ${x1.toFixed(2)} ${yy.toFixed(2)} l S\n`;
    };
    const para = (t, f, z, k, x = L, w = W - RT - L, lh = 1.42) => {
      for (const l of wrap(norm(t), f, z, w)) {
        need(z * lh);
        y -= z * lh;
        text(l, x, y + z * 0.32, f, z, k);
      }
    };
    page();
    for (const b of blocks) {
      if (b.k === 'h1') {
        para(b.t, 1, 20, INK);
        y -= 6;
      } else if (b.k === 'h2') {
        need(60);
        y -= 14;
        para(b.t, 1, 13.5, INK);
        y -= 3;
        rule(y);
        y -= 5;
      } else if (b.k === 'h3') {
        need(38);
        y -= 6;
        para(b.t, 1, 10.5, INK);
        y -= 1;
      } else if (b.k === 'v') {
        y -= 2;
        para(b.t, 1, 14, { fail: [198, 56, 64], degr: [165, 101, 19], pass: [22, 132, 91] }[b.c] || INK);
        y -= 3;
      } else if (b.k === 'p') {
        para(b.t, b.b ? 1 : 0, 9.5, b.m ? MUT : INK);
        y -= 3;
      } else if (b.k === 'li') {
        need(14);
        const s = y;
        text(b.n ? b.n + '.' : '\u2022', L + 4, y - 9.5 * 1.42 + 3, 0, 9.5, MUT);
        y = s;
        para(b.t, 0, 9.5, INK, L + 18, W - RT - L - 18);
        y -= 1;
      } else if (b.k === 'pre') {
        para(b.t, 2, 8, INK, L + 6, W - RT - L - 6);
        y -= 3;
      } else if (b.k === 'table') {
        const n = Math.max(...[b.head || [], ...b.rows].map((r) => r.length));
        if (!n) continue;
        const z = n > 6 ? 7 : n > 4 ? 7.6 : 8.4;
        const all = [...(b.head ? [b.head] : []), ...b.rows].map((r) =>
          Array.from({ length: n }, (_, i) => norm(r[i] ?? '')),
        );
        const nat = Array.from({ length: n }, (_, i) =>
          Math.min(230, Math.max(...all.slice(0, 200).map((r) => len(r[i], 0, z))) * 1.08 + 8),
        );
        const min = Array.from({ length: n }, (_, i) =>
          Math.min(
            90,
            Math.max(...all.slice(0, 200).map((r) => Math.max(0, ...r[i].split(' ').map((w) => len(w, 0, z))))) + 8,
          ),
        );
        const T = W - L - RT;
        const S = nat.reduce((a, v) => a + v, 0);
        const M = min.reduce((a, v) => a + v, 0);
        const w =
          S <= T
            ? nat.map((v) => v + ((T - S) * v) / S)
            : M >= T
              ? min.map((v) => (v * T) / M)
              : nat.map((v, i) => min[i] + ((T - M) * (v - min[i])) / Math.max(1, S - M));
        const row = (r, h) => {
          const C = r.map((t, i) => wrap(t, h ? 1 : 0, z, w[i] - 7));
          let i0 = 0;
          const max = Math.max(...C.map((x) => x.length));
          while (i0 < max) {
            let room = Math.floor((y - BOT - 8) / (z * 1.35));
            if (room < Math.min(3, max - i0)) {
              page();
              if (!h && b.head) row(all[0], 1);
              room = Math.floor((y - BOT - 8) / (z * 1.35));
            }
            const k = Math.min(room, max - i0);
            const hh = k * z * 1.35 + 7;
            if (h) {
              c += `${col([240, 244, 249])} rg ${L} ${(y - hh).toFixed(2)} ${T.toFixed(2)} ${hh.toFixed(2)} re f\n`;
            }
            let x = L + 4;
            C.forEach((ls, i) => {
              ls.slice(i0, i0 + k).forEach((l, j) =>
                text(l, x, y - 4 - (j + 1) * z * 1.35 + z * 0.35, h ? 1 : 0, z, h ? MUT : INK),
              );
              x += w[i];
            });
            y -= hh;
            rule(y);
            i0 += k;
          }
        };
        y -= 2;
        if (b.head) row(all[0], 1);
        for (const r of all.slice(b.head ? 1 : 0)) row(r, 0);
        y -= 8;
      } else if (b.k === 'gap') y -= b.h || 8;
    }
    pages.push(c);
    const foot = norm(o.foot || '');
    const out = ['%PDF-1.4\n%\xe2\xe3\xcf\xd3\n'];
    const at = [];
    let pos = out[0].length;
    const obj = (n, s) => {
      at[n] = pos;
      const t = `${n} 0 obj\n${s}\nendobj\n`;
      out.push(t);
      pos += t.length;
    };
    const P = pages.length;
    obj(
      1,
      '<< /Type /Catalog /Pages 2 0 R /Lang ' +
        lit(o.lang || 'en') +
        ' /ViewerPreferences << /DisplayDocTitle true >> >>',
    );
    obj(2, `<< /Type /Pages /Count ${P} /Kids [${pages.map((_, i) => `${7 + i * 2} 0 R`).join(' ')}] >>`);
    ['Helvetica', 'Helvetica-Bold', 'Courier'].forEach((f, i) =>
      obj(3 + i, `<< /Type /Font /Subtype /Type1 /BaseFont /${f} /Encoding /WinAnsiEncoding >>`),
    );
    obj(
      6,
      `<< /Title ${lit(norm(o.title || 'PacketTriage'))} /Producer (PacketTriage) /CreationDate (D:${new Date().toISOString().replace(/[-:T]/g, '').slice(0, 14)}Z) >>`,
    );
    pages.forEach((p, i) => {
      const n = `${i + 1} / ${P}`;
      p += `BT /F1 7.5 Tf ${col(MUT)} rg 1 0 0 1 ${L} 30 Tm ${lit(foot)} Tj ET\nBT /F1 7.5 Tf ${col(MUT)} rg 1 0 0 1 ${(W - RT - len(n, 0, 7.5)).toFixed(2)} 30 Tm ${lit(n)} Tj ET\n`;
      obj(
        7 + i * 2,
        `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${W} ${H}] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents ${8 + i * 2} 0 R >>`,
      );
      obj(8 + i * 2, `<< /Length ${p.length} >>\nstream\n${p}\nendstream`);
    });
    const n = 7 + P * 2;
    out.push(
      `xref\n0 ${n}\n0000000000 65535 f \n${Array.from({ length: n - 1 }, (_, i) => String(at[i + 1]).padStart(10, '0') + ' 00000 n \n').join('')}trailer\n<< /Size ${n} /Root 1 0 R /Info 6 0 R >>\nstartxref\n${pos}\n%%EOF\n`,
    );
    const s = out.join('');
    const u = new Uint8Array(s.length);
    for (let i = 0; i < s.length; i++) u[i] = s.charCodeAt(i);
    return u;
  }
  // HTML of a report (made by this page) -> blocks
  const ent = (s) =>
    s
      .replace(/<br\s*\/?>/gi, ' ')
      .replace(/<[^>]*>/g, '')
      .replace(/&#(\d+);/g, (_, n) => String.fromCodePoint(+n))
      .replace(/&amp;/g, '&')
      .replace(/&lt;/g, '<')
      .replace(/&gt;/g, '>')
      .replace(/&nbsp;/g, ' ')
      .replace(/\s+/g, ' ')
      .trim();
  function blocks(html) {
    html = (/<body[^>]*>([\s\S]*)<\/body>/i.exec(html) || [0, html])[1].replace(
      /<(style|script|svg)[\s\S]*?<\/\1>/gi,
      '',
    );
    const out = [];
    let ol = 0;
    const re = /<(h1|h2|h3|h4|p|li|pre|dt|dd|table|ol|ul|\/ol)\b([^>]*)>/gi;
    let m;
    while ((m = re.exec(html))) {
      const t = m[1].toLowerCase();
      if (t === 'ol' || t === 'ul') {
        ol = t === 'ol' ? 1 : 0;
        continue;
      }
      if (t === '/ol') {
        ol = 0;
        continue;
      }
      const e = html.indexOf('</' + t + '>', re.lastIndex);
      if (e < 0) continue;
      const x = html.slice(re.lastIndex, e);
      if (t === 'table') {
        const R = [...x.matchAll(/<tr[^>]*>([\s\S]*?)(?=<tr|<\/tbody|<\/thead|$)/gi)]
          .map((r) => ({
            h: /<th/i.test(r[1]),
            c: [...r[1].matchAll(/<t[hd][^>]*>([\s\S]*?)(?=<t[hd]\b|<\/tr|<\/t[hd]>|$)/gi)].map((c) => ent(c[1])),
          }))
          .filter((r) => r.c.length);
        const h = R[0] && R[0].h ? R.shift().c : null;
        if (R.length) out.push({ k: 'table', head: h, rows: R.map((r) => r.c) });
        re.lastIndex = e;
        continue;
      }
      if (/<(p|ol|ul|table|dt|h3)\b/i.test(x)) continue;
      const s = ent(x);
      if (!s) continue;
      re.lastIndex = e;
      if (t === 'dt') {
        const d = /^<\/dt>\s*<dd[^>]*>([\s\S]*?)<\/dd>/i.exec(html.slice(e));
        if (d) {
          const v = ent(d[1]);
          const l = out[out.length - 1];
          if (l && l.dl) l.rows.push([s, v]);
          else out.push({ k: 'table', dl: 1, rows: [[s, v]] });
          re.lastIndex = e + d[0].length;
          continue;
        }
      }
      const vd = /class="v (\w+)"/.exec(m[2]);
      if (vd) {
        out.push({ k: 'v', c: vd[1], t: s });
        continue;
      }
      out.push({
        k: t === 'h4' ? 'h3' : t === 'dd' || t === 'dt' ? 'p' : t,
        t: s,
        m: /class="[^"]*mut/.test(m[2]),
        n: t === 'li' && ol ? ol++ : 0,
      });
    }
    return out;
  }
  return { make, blocks, from: (html, o) => make(blocks(html), o) };
})();

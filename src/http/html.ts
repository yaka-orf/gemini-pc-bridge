export function escapeHtml(s: string): string {
  return s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!);
}

/** Minimal page shell. `body` must already be escaped. */
export function page(title: string, body: string, opts?: { lang?: 'en' | 'ja'; includeIcons?: boolean }): string {
  const lang = opts?.lang ?? 'ja';
  const icons =
    opts?.includeIcons === false
      ? ''
      : '\n<link rel="icon" href="/icon.svg" type="image/svg+xml"><link rel="icon" href="/favicon.ico" sizes="any">';
  return `<!DOCTYPE html>
<html lang="${lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">${icons}
<title>${escapeHtml(title)}</title>
<style>
body{font-family:system-ui,"Segoe UI","Yu Gothic UI",sans-serif;max-width:72rem;margin:2rem auto;padding:0 1rem;line-height:1.6;color:#1b1b1b;background:#fafafa}
h1{font-size:1.4rem}h2{font-size:1.15rem;margin-top:2rem}dl{display:grid;grid-template-columns:max-content 1fr;gap:.25rem 1rem}dt{color:#555}dd{margin:0;word-break:break-all}
form{display:inline-block;margin:.5rem .5rem 0 0}button{font-size:1rem;padding:.5rem 1.2rem;border-radius:.4rem;border:1px solid #888;cursor:pointer;white-space:nowrap}
.primary{background:#0b57d0;color:#fff;border-color:#0b57d0}.danger{background:#b3261e;color:#fff;border-color:#b3261e}
.note{color:#555;font-size:.9rem}
.warn-banner{background:#fef7e0;border:1px solid #f9ab00;color:#6c4a00;padding:.75rem 1rem;border-radius:.4rem;margin:1rem 0}
.table-wrap{overflow-x:auto;margin-top:.5rem}
table{width:100%;border-collapse:collapse;font-size:.875rem;background:#fff}
th,td{border:1px solid #ddd;padding:.4rem .5rem;text-align:left;vertical-align:top;word-break:break-word}
th{background:#f1f3f4;white-space:nowrap}
td form{margin:0}td button{font-size:.85rem;padding:.3rem .75rem}
.mono{font-family:ui-monospace,Consolas,monospace;font-size:.82rem}
.nowrap{white-space:nowrap;word-break:normal}
.wrap-cell{min-width:16rem;word-break:break-word}
.badge-ok{color:#137333;font-weight:600}.badge-ng{color:#b3261e;font-weight:600}
.filter-bar{display:flex;flex-wrap:wrap;gap:.5rem;align-items:center;margin:.5rem 0}
.filter-bar input,.filter-bar select{font-size:.875rem;padding:.35rem .5rem;border:1px solid #bbb;border-radius:.35rem;background:#fff}
.filter-bar button{font-size:.875rem;padding:.35rem .85rem}
.filter-bar a{font-size:.875rem;color:#0b57d0;text-decoration:none}
.log-detail summary{cursor:pointer}
.log-full{margin:.4rem 0 0;padding:.5rem;background:#f6f8fa;border:1px solid #e1e4e8;border-radius:.3rem;white-space:pre-wrap;word-break:break-word;max-height:24rem;overflow:auto;font-family:ui-monospace,Consolas,monospace;font-size:.8rem}
@media (max-width:640px){body{margin:1rem auto}table{font-size:.8rem}th,td{padding:.3rem .35rem}.wrap-cell{min-width:12rem}}
</style></head><body>
<h1>${escapeHtml(title)}</h1>
${body}
</body></html>`;
}

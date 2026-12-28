// Zapis tabeli do pliku XLSX bez bibliotek: kilka plików XML w archiwum ZIP.
// Tekst trafia do arkusza jako tekst, więc treść logów nie stanie się formułą.
const enc = new TextEncoder()
const CRC = Uint32Array.from({ length: 256 }, (_, n) => { for (let k = 0; k < 8; k++) n = n & 1 ? 0xedb88320 ^ (n >>> 1) : n >>> 1; return n >>> 0 })
const crc = b => { let c = 0xffffffff; for (let i = 0; i < b.length; i++) c = CRC[(c ^ b[i]) & 255] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0 }
const deflate = async b => new Uint8Array(await new Response(new Blob([b]).stream().pipeThrough(new CompressionStream('deflate-raw'))).arrayBuffer())

async function zip(files) {
  const parts = [], dir = [], d = new Date(); let at = 0
  const time = d.getHours() << 11 | d.getMinutes() << 5 | d.getSeconds() >> 1, date = (d.getFullYear() - 1980) << 9 | (d.getMonth() + 1) << 5 | d.getDate()
  const rec = (sig, len) => { const v = new DataView(new ArrayBuffer(len)); v.setUint32(0, sig, true); return v }
  for (const [name, text] of files) {
    const n = enc.encode(name), raw = enc.encode(text), pack = typeof CompressionStream === 'function', data = pack ? await deflate(raw) : raw
    const put = (v, o) => { v.setUint16(o, 20, true); v.setUint16(o + 2, 0x800, true); v.setUint16(o + 4, pack ? 8 : 0, true); v.setUint16(o + 6, time, true); v.setUint16(o + 8, date, true); v.setUint32(o + 10, crc(raw), true); v.setUint32(o + 14, data.length, true); v.setUint32(o + 18, raw.length, true); v.setUint16(o + 22, n.length, true) }
    const l = rec(0x04034b50, 30), c = rec(0x02014b50, 46)
    put(l, 4); c.setUint16(4, 20, true); put(c, 6); c.setUint32(42, at, true)
    parts.push(l, n, data); dir.push(c, n); at += 30 + n.length + data.length
  }
  const size = dir.reduce((a, x) => a + x.byteLength, 0), e = rec(0x06054b50, 22)
  e.setUint16(8, files.length, true); e.setUint16(10, files.length, true); e.setUint32(12, size, true); e.setUint32(16, at, true)
  return new Blob([...parts, ...dir, e], { type: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet' })
}

const HEAD = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n', NS = 'http://schemas.openxmlformats.org/', M = `xmlns="${NS}spreadsheetml/2006/main"`, R = `${NS}officeDocument/2006/relationships`, P = `${NS}package/2006`
// znaki sterujące i połówki par zastępczych psują XML; Excel mieści 32767 znaków w komórce
const esc = t => String(t).slice(0, 32000).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\ufffe\uffff]|[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/g, '').replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c])
const col = i => (i > 25 ? String.fromCharCode(64 + Math.floor(i / 26)) : '') + String.fromCharCode(65 + i % 26)
const serial = d => (d.getTime() - d.getTimezoneOffset() * 60000) / 864e5 + 25569 // Excel liczy dni od 1900 roku, w czasie lokalnym

// rows: komórki to liczba, Date albo tekst.
export function xlsx(sheet, head, rows) {
  const cell = (v, r, c, s = 0) => {
    const at = `${col(c)}${r}`
    if (v instanceof Date) return `<c r="${at}" s="2"><v>${serial(v)}</v></c>`
    if (typeof v === 'number' && isFinite(v)) return `<c r="${at}"><v>${v}</v></c>`
    return v === '' || v == null ? '' : `<c r="${at}" s="${s}" t="inlineStr"><is><t xml:space="preserve">${esc(v)}</t></is></c>`
  }
  const wide = head.map((t, c) => Math.min(70, Math.max(String(t).length + 4, ...rows.slice(0, 300).map(r => r[c] instanceof Date ? 20 : String(r[c] ?? '').length + 2))))
  const last = `${col(head.length - 1)}${rows.length + 1}`
  const data = `${HEAD}<worksheet ${M}><sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews><cols>${wide.map((w, i) => `<col min="${i + 1}" max="${i + 1}" width="${w}" customWidth="1"/>`).join('')}</cols><sheetData><row r="1">${head.map((t, c) => cell(String(t), 1, c, 1)).join('')}</row>${rows.map((r, i) => `<row r="${i + 2}">${r.map((v, c) => cell(v, i + 2, c)).join('')}</row>`).join('')}</sheetData><autoFilter ref="A1:${last}"/></worksheet>`
  return zip([
    ['[Content_Types].xml', `${HEAD}<Types xmlns="${P}/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/></Types>`],
    ['_rels/.rels', `${HEAD}<Relationships xmlns="${P}/relationships"><Relationship Id="rId1" Type="${R}/officeDocument" Target="xl/workbook.xml"/></Relationships>`],
    ['xl/workbook.xml', `${HEAD}<workbook ${M} xmlns:r="${R}"><sheets><sheet name="${esc(sheet).replace(/[\\/?*[\]:]/g, ' ').slice(0, 31)}" sheetId="1" r:id="rId1"/></sheets></workbook>`],
    ['xl/_rels/workbook.xml.rels', `${HEAD}<Relationships xmlns="${P}/relationships"><Relationship Id="rId1" Type="${R}/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="${R}/styles" Target="styles.xml"/></Relationships>`],
    ['xl/styles.xml', `${HEAD}<styleSheet ${M}><numFmts count="1"><numFmt numFmtId="164" formatCode="yyyy\\-mm\\-dd\\ hh:mm:ss"/></numFmts><fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font></fonts><fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill></fills><borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="3"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"/><xf numFmtId="164" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1"/></cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>`],
    ['xl/worksheets/sheet1.xml', data]])
}

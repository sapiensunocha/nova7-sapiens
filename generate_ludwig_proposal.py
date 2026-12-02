from docx import Document
from docx.shared import Pt, RGBColor, Cm
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT, WD_ALIGN_VERTICAL
from docx.oxml.ns import qn
from docx.oxml import OxmlElement

doc = Document()

# ── Page setup ──
section = doc.sections[0]
section.page_width    = Cm(21.0)
section.page_height   = Cm(29.7)
section.top_margin    = Cm(1.6)
section.bottom_margin = Cm(1.4)
section.left_margin   = Cm(2.0)
section.right_margin  = Cm(2.0)

# ── Colours ──
DARK  = RGBColor(0x08,0x10,0x1F)
BLUE  = RGBColor(0x1A,0x73,0xE8)
TEXT  = RGBColor(0x0F,0x16,0x23)
MUTED = RGBColor(0x4B,0x55,0x63)
GREEN = RGBColor(0x0F,0x5C,0x2E)
WHITE = RGBColor(0xFF,0xFF,0xFF)
LGREY = RGBColor(0xC0,0xC0,0xC0)
STEEL = RGBColor(0x99,0xA5,0xB5)

# ── Normal style ──
ns = doc.styles['Normal']
ns.font.name = 'Helvetica Neue'
ns.font.size = Pt(9)
ns.font.color.rgb = TEXT
ns.paragraph_format.space_before = Pt(0)
ns.paragraph_format.space_after  = Pt(0)

# ───────────────────────────────────────────────
# HELPERS
# ───────────────────────────────────────────────

def set_bg(cell, hex_color):
    tc = cell._tc
    tcPr = tc.get_or_add_tcPr()
    shd = OxmlElement('w:shd')
    shd.set(qn('w:val'), 'clear')
    shd.set(qn('w:color'), 'auto')
    shd.set(qn('w:fill'), hex_color)
    tcPr.append(shd)

def set_borders(cell, color='DDE1EA', sz=4, sides=None):
    if sides is None:
        sides = ['top','bottom','left','right']
    tc = cell._tc
    tcPr = tc.get_or_add_tcPr()
    tcB = OxmlElement('w:tcBorders')
    for s in sides:
        el = OxmlElement(f'w:{s}')
        el.set(qn('w:val'), 'single')
        el.set(qn('w:sz'), str(sz))
        el.set(qn('w:color'), color)
        tcB.append(el)
    tcPr.append(tcB)

def no_borders(table):
    tbl = table._tbl
    tblPr = tbl.find(qn('w:tblPr'))
    if tblPr is None:
        tblPr = OxmlElement('w:tblPr')
        tbl.insert(0, tblPr)
    tblB = OxmlElement('w:tblBorders')
    for s in ['top','left','bottom','right','insideH','insideV']:
        el = OxmlElement(f'w:{s}')
        el.set(qn('w:val'), 'none')
        tblB.append(el)
    tblPr.append(tblB)

def sp(para, before=0, after=0):
    para.paragraph_format.space_before = Pt(before)
    para.paragraph_format.space_after  = Pt(after)

def run(para, text, bold=False, size=9, color=None, italic=False):
    r = para.add_run(text)
    r.bold = bold; r.italic = italic
    r.font.size = Pt(size)
    r.font.color.rgb = color or TEXT
    r.font.name = 'Helvetica Neue'
    return r

def gap(before=4):
    p = doc.add_paragraph()
    sp(p, before, 0)
    return p

def section_label(text, before=10, after=4):
    p = doc.add_paragraph()
    sp(p, before, after)
    r = p.add_run(text.upper())
    r.bold = True; r.font.size = Pt(6.5)
    r.font.color.rgb = BLUE; r.font.name = 'Helvetica Neue'
    rPr = r._r.get_or_add_rPr()
    spacing = OxmlElement('w:spacing')
    spacing.set(qn('w:val'), '28')
    rPr.append(spacing)

def hrule(color='DDE1EA', sz=4):
    p = doc.add_paragraph()
    sp(p, 2, 2)
    pPr = p._p.get_or_add_pPr()
    pBdr = OxmlElement('w:pBdr')
    bot = OxmlElement('w:bottom')
    bot.set(qn('w:val'), 'single')
    bot.set(qn('w:sz'), str(sz))
    bot.set(qn('w:color'), color)
    pBdr.append(bot)
    pPr.append(pBdr)

# ───────────────────────────────────────────────
# HEADER
# ───────────────────────────────────────────────
hdr = doc.add_table(rows=1, cols=2)
no_borders(hdr)
hdr.columns[0].width = Cm(9)
hdr.columns[1].width = Cm(8)

# Left — brand
lc = hdr.cell(0,0)
set_bg(lc, '08101F')
lc.vertical_alignment = WD_ALIGN_VERTICAL.BOTTOM
lp = lc.paragraphs[0]
lp.paragraph_format.left_indent = Cm(0.3)
sp(lp, 8, 1)
r1 = lp.add_run('IFB')
r1.bold = True; r1.font.size = Pt(22); r1.font.color.rgb = WHITE; r1.font.name = 'Georgia'
r2 = lp.add_run('  VentureX Division')
r2.font.size = Pt(7.5); r2.font.color.rgb = RGBColor(0x45,0x9C,0xE0); r2.font.name = 'Helvetica Neue'
lp2 = lc.add_paragraph()
lp2.paragraph_format.left_indent = Cm(0.3)
sp(lp2, 0, 8)
r3 = lp2.add_run('Transaction Advisory  ·  Xeltis Intelligence S.A.S.')
r3.font.size = Pt(6.5); r3.font.color.rgb = STEEL; r3.font.name = 'Helvetica Neue'

# Right — addressee
rc = hdr.cell(0,1)
set_bg(rc, '08101F')
rc.vertical_alignment = WD_ALIGN_VERTICAL.BOTTOM
rp = rc.paragraphs[0]
rp.alignment = WD_ALIGN_PARAGRAPH.RIGHT
rp.paragraph_format.right_indent = Cm(0.3)
sp(rp, 8, 0)

def hline(para, label, value):
    rb = para.add_run(label + ' ')
    rb.bold = True; rb.font.size = Pt(7); rb.font.color.rgb = STEEL; rb.font.name = 'Helvetica Neue'
    rv = para.add_run(value + '\n')
    rv.font.size = Pt(7); rv.font.color.rgb = RGBColor(0x65,0x75,0x88); rv.font.name = 'Helvetica Neue'

hline(rp, 'To:',   'Andrew Stoll / Barbara Ludwig')
hline(rp, 'From:', 'Sapiens Ndatabaye, IFB VentureX')
hline(rp, 'Date:', 'September 23, 2026')

rp2 = rc.add_paragraph()
rp2.alignment = WD_ALIGN_PARAGRAPH.RIGHT
rp2.paragraph_format.right_indent = Cm(0.3)
sp(rp2, 3, 8)
rref = rp2.add_run('ENG-LUDWIG-20260923  ·  Strictly Confidential')
rref.font.size = Pt(6); rref.font.color.rgb = RGBColor(0x45,0x9C,0xE0); rref.font.name = 'Helvetica Neue'

# ───────────────────────────────────────────────
# TITLE
# ───────────────────────────────────────────────
gap(10)

tp = doc.add_paragraph()
sp(tp, 0, 2)
run(tp, 'PROPOSAL', bold=True, size=28, color=TEXT)

sp2 = doc.add_paragraph()
sp(sp2, 0, 2)
run(sp2, 'Transaction Advisory Engagement — Ludwig Quarry', bold=True, size=10.5, color=BLUE)

mp = doc.add_paragraph()
sp(mp, 0, 4)
run(mp, 'GPID 444  ·  108.9 Acres  ·  Knox County, Maine  ·  Maine DEP Active Permit (April 2026)  ·  Target Close: March 2027', size=7.5, color=MUTED)

hrule('1A73E8', sz=8)

# ───────────────────────────────────────────────
# OPPORTUNITY BAR
# ───────────────────────────────────────────────
gap(6)

opp = doc.add_table(rows=1, cols=5)
no_borders(opp)
for i, w in enumerate([Cm(2.8), Cm(2.8), Cm(2.8), Cm(2.8), Cm(6.1)]):
    opp.columns[i].width = w

stats = [
    ('$30.2M', 'Nova7 Conceptual NPV'),
    ('$1.25M', 'Current Asking Price'),
    ('12 Mt',  'Inferred Resource'),
    ('87%',    'MCDA Confidence'),
]

for i, (val, lbl) in enumerate(stats):
    c = opp.cell(0, i)
    set_bg(c, 'F5F7FA')
    set_borders(c, color='DDE1EA', sz=4)
    c.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
    vp = c.paragraphs[0]
    vp.alignment = WD_ALIGN_PARAGRAPH.CENTER
    sp(vp, 7, 1)
    rv = vp.add_run(val)
    rv.bold = True; rv.font.size = Pt(17); rv.font.color.rgb = TEXT; rv.font.name = 'Helvetica Neue'
    lp3 = c.add_paragraph()
    lp3.alignment = WD_ALIGN_PARAGRAPH.CENTER
    sp(lp3, 0, 7)
    rl = lp3.add_run(lbl.upper())
    rl.font.size = Pt(5.5); rl.font.color.rgb = MUTED; rl.font.name = 'Helvetica Neue'

tc = opp.cell(0, 4)
tc.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
set_borders(tc, color='DDE1EA', sz=4, sides=['top','bottom','right'])
set_borders(tc, color='1A73E8', sz=14, sides=['left'])
txp = tc.paragraphs[0]
sp(txp, 6, 6)
txp.paragraph_format.left_indent = Cm(0.3)
run(txp, "IFB's independent Nova7 satellite analysis identifies a ", size=8, color=MUTED)
run(txp, '24× gap', bold=True, size=8, color=TEXT)
run(txp, ' between Ludwig Quarry\'s conceptual NPV and its current asking price. This proposal explains how IFB VentureX bridges that gap and delivers a transaction that reflects the true worth of this asset.', size=8, color=MUTED)

gap(6)

# ───────────────────────────────────────────────
# WHAT WE DO TOGETHER — COLLABORATION
# ───────────────────────────────────────────────
section_label('How We Work Together', before=4, after=5)

collab = doc.add_table(rows=1, cols=2)
no_borders(collab)
collab.columns[0].width = Cm(8.3)
collab.columns[1].width = Cm(8.3)

collab_points = [
    ('You stay in full control.',
     'Every decision — every offer, every counter, every document released to a buyer — requires your explicit written approval. IFB acts on your behalf, never without you.'),
    ('We handle all buyer contact.',
     'You never need to engage directly with buyers, operators, or investors unless you choose to. IFB is the single point of contact on your behalf throughout the process.'),
    ('Weekly updates, always in writing.',
     'You receive a written status report every week — who was contacted, what was said, what is pending. Nothing happens in silence.'),
    ('Your data stays yours.',
     'All documents, records, and financial information you share with IFB remain strictly confidential. Nothing is disclosed to any third party without your written consent.'),
    ('You only pay if we deliver.',
     'The success fee is due only when a transaction closes. If no deal closes, IFB retains only the fees paid to date. No penalty, no obligation beyond that.'),
    ('One advisor, full scope.',
     'IFB manages the entire process end-to-end — data room, outreach, negotiation, due diligence, and close — so you are never left to coordinate between parties on your own.'),
]

for ci in range(2):
    cell = collab.cell(0, ci)
    cell.vertical_alignment = WD_ALIGN_VERTICAL.TOP
    first = True
    for label, body in collab_points[ci*3:(ci+1)*3]:
        p = cell.paragraphs[0] if first else cell.add_paragraph()
        first = False
        sp(p, 0 if ci==0 and label==collab_points[0][0] else 5, 1)
        p.paragraph_format.left_indent = Cm(0.1)
        run(p, label + '  ', bold=True, size=8, color=TEXT)
        run(p, body, size=8, color=MUTED)

gap(4)
hrule()

# ───────────────────────────────────────────────
# THREE OPTIONS
# ───────────────────────────────────────────────
section_label('Three Options — What You Walk Away With', before=6, after=5)

paths = doc.add_table(rows=1, cols=3)
no_borders(paths)
for c in paths.columns:
    c.width = Cm(5.5)

path_data = [
    ('OPTION A — PRODUCTION LEASE',
     'Up to $1,000,000',
     'at signing',
     'A qualified operator leases the quarry and pays an upfront advance royalty of up to $1,000,000 at signing — supported by the asset\'s verified $3.25M/yr net cash flow potential at mid-scale operations. You retain full ownership and receive ongoing royalty income. You can sell the producing asset at a premium at any point.',
     'USGS MCS 2026  ·  CIM Net Cash Flow Model'),
    ('OPTION B — STRATEGIC SALE',
     'Min. $2,000,000',
     'first payment',
     'A structured sale to a qualified buyer. Based on the asset\'s operational potential and comparable Maine granite transactions, IFB targets a deal where the seller receives a minimum of $2,000,000 as the first payment at signing, with the balance at close. Clean exit, full proceeds wired to seller.',
     'Maine dimension granite comparables  ·  CIM EBITDA model'),
    ('OPTION C — PUBLIC LISTING',
     '$8,500,000',
     'at listing (shares)',
     'Ludwig Quarry is advanced to a TSX-V or CSE public listing as an industrial minerals junior. Based on 12 Mt inferred resource and comparable junior miner valuations. Seller receives founding shares at listing. Requires full NI 43-101 certification and approximately 9 additional months. IFB manages the full listing.',
     'TSX-V junior miner comparables  ·  Nova7 12 Mt estimate'),
]

for i, (title, val, sub, body, src) in enumerate(path_data):
    cell = paths.cell(0, i)
    set_bg(cell, 'F5F7FA')
    set_borders(cell, color='DDE1EA', sz=4)
    cell.vertical_alignment = WD_ALIGN_VERTICAL.TOP

    p1 = cell.paragraphs[0]
    sp(p1, 6, 2); p1.paragraph_format.left_indent = Cm(0.2)
    run(p1, title, bold=True, size=6, color=MUTED)

    p2 = cell.add_paragraph()
    sp(p2, 0, 0); p2.paragraph_format.left_indent = Cm(0.2)
    run(p2, val, bold=True, size=15, color=TEXT)

    p3 = cell.add_paragraph()
    sp(p3, 0, 4); p3.paragraph_format.left_indent = Cm(0.2)
    run(p3, sub, size=7, color=MUTED)

    p4 = cell.add_paragraph()
    sp(p4, 0, 3); p4.paragraph_format.left_indent = Cm(0.2)
    run(p4, body, size=7.5, color=MUTED)

    p5 = cell.add_paragraph()
    sp(p5, 0, 6); p5.paragraph_format.left_indent = Cm(0.2)
    run(p5, src, size=6.5, color=BLUE)

gap(4)
hrule()

# ───────────────────────────────────────────────
# WORK OPTIONS (renamed from phases)
# ───────────────────────────────────────────────
section_label('Our Work — Six Steps to Close', before=6, after=5)

steps_data = [
    ('Step 1', 'Month 1',     'Historical Data',      'Secure all production records, block yield logs, and extraction data from the former operator — the foundation of the entire valuation.'),
    ('Step 2', 'Months 1–2',  'Data Room',            'Build the full investment-grade package: Nova7 resource report, DEP permit verification, easement legal analysis, 2019 appraisal integration, and a two-page investor teaser. You approve everything before it goes to any buyer.'),
    ('Step 3', 'Months 2–3',  'Buyer Outreach',       'Targeted outreach to qualified operators, PE funds, and listed miners — all under NDA. No one accesses your data without signing first. You receive a written update every week.'),
    ('Step 4', 'Months 3–4',  'Offers & Negotiation', 'IFB manages all negotiations. Every offer comes to you with a plain-language summary of every term. No counter-offer is made without your explicit approval.'),
    ('Step 5', 'Months 4–5',  'Due Diligence',        'Full buyer due diligence coordination, title search at Knox County Registry, legal coordination memo, and written buyer sign-off before proceeding to close.'),
    ('Step 6', 'Month 6',     'Close',                'Final agreement signed alongside your counsel. Funds wired to you. Full closing statement delivered: final price, fees itemized, net proceeds. 30 days of post-close support at no additional charge.'),
]

st = doc.add_table(rows=len(steps_data)+1, cols=4)
no_borders(st)
st.columns[0].width = Cm(1.6)
st.columns[1].width = Cm(2.4)
st.columns[2].width = Cm(3.6)
st.columns[3].width = Cm(9.1)

hrow = st.rows[0]
for ci, ht in enumerate(['', 'Timeline', 'Deliverable', 'What Happens']):
    c = hrow.cells[ci]
    set_bg(c, '08101F')
    p = c.paragraphs[0]
    sp(p, 4, 4); p.paragraph_format.left_indent = Cm(0.15)
    r = p.add_run(ht.upper())
    r.bold = True; r.font.size = Pt(6.5)
    r.font.color.rgb = STEEL; r.font.name = 'Helvetica Neue'

for ri, (step, tl, dlv, desc) in enumerate(steps_data):
    row = st.rows[ri+1]
    bg = 'FFFFFF' if ri % 2 == 0 else 'F5F7FA'
    for ci in range(4):
        set_bg(row.cells[ci], bg)
        set_borders(row.cells[ci], color='DDE1EA', sz=2, sides=['bottom'])
        row.cells[ci].vertical_alignment = WD_ALIGN_VERTICAL.TOP

    def sc(ci, text, bold=False, color=None, sz=8):
        p = row.cells[ci].paragraphs[0]
        sp(p, 4, 4); p.paragraph_format.left_indent = Cm(0.15)
        r = p.add_run(text)
        r.bold = bold; r.font.size = Pt(sz)
        r.font.color.rgb = color or MUTED; r.font.name = 'Helvetica Neue'

    sc(0, step, bold=True, color=TEXT, sz=7.5)
    sc(1, tl,   color=BLUE, sz=7.5)
    sc(2, dlv,  bold=True, color=TEXT)
    sc(3, desc)

gap(4)
hrule()

# ───────────────────────────────────────────────
# FEE SCHEDULE
# ───────────────────────────────────────────────
section_label('Fee Schedule', before=6, after=5)

ft = doc.add_table(rows=4+1, cols=4)
no_borders(ft)
ft.columns[0].width = Cm(3.2)
ft.columns[1].width = Cm(2.2)
ft.columns[2].width = Cm(8.8)
ft.columns[3].width = Cm(2.5)

fhrow = ft.rows[0]
for ci, ht in enumerate(['Component', 'Amount', 'Terms', 'At Close']):
    c = fhrow.cells[ci]
    set_bg(c, '08101F')
    p = c.paragraphs[0]
    sp(p, 4, 4); p.paragraph_format.left_indent = Cm(0.15)
    r = p.add_run(ht.upper())
    r.bold = True; r.font.size = Pt(6.5)
    r.font.color.rgb = STEEL; r.font.name = 'Helvetica Neue'

fee_data = [
    ('Engagement Fee',
     '$2,500',
     'One-time, due at signing. Work begins within 48 hours.',
     '✔  Credited in full'),
    ('Monthly Retainer',
     '$2,500 / mo',
     '3-month minimum ($7,500 total). Covers all active work. Ceases the month the deal closes.',
     '✔  Every dollar credited'),
    ('Success Fee\n(Double Lehman)',
     '2% – 10%',
     '10% on first $1,000,000  ·  8% on $1M–$2M  ·  6% on $2M–$3M  ·  4% on $3M–$4M  ·  2% above $4M.\nZero if no deal closes. All prior fees deducted from success fee — you never pay twice.',
     '✔  All prior fees deducted'),
    ('Equity',
     '3%',
     'In the operating entity or NewCo. Documented in a concurrent equity side letter signed at engagement.',
     '—'),
]

for ri, (comp, amt, terms, credit) in enumerate(fee_data):
    row = ft.rows[ri+1]
    bg = 'FFFFFF' if ri % 2 == 0 else 'F5F7FA'
    for ci in range(4):
        set_bg(row.cells[ci], bg)
        set_borders(row.cells[ci], color='DDE1EA', sz=2, sides=['bottom'])
        row.cells[ci].vertical_alignment = WD_ALIGN_VERTICAL.TOP

    def fc(ci, text, bold=False, color=None, sz=8):
        p = row.cells[ci].paragraphs[0]
        sp(p, 4, 4); p.paragraph_format.left_indent = Cm(0.15)
        r = p.add_run(text)
        r.bold = bold; r.font.size = Pt(sz)
        r.font.color.rgb = color or MUTED; r.font.name = 'Helvetica Neue'

    fc(0, comp, bold=True, color=TEXT)
    fc(1, amt,  bold=True, color=TEXT, sz=10)
    fc(2, terms)
    fc(3, credit, bold=True, color=GREEN if '✔' in credit else MUTED, sz=7.5)

gap(4)
hrule()

# ───────────────────────────────────────────────
# KEY TERMS
# ───────────────────────────────────────────────
section_label('Key Terms', before=6, after=5)

terms = [
    ('Exclusivity',       '90-day exclusive mandate from signing, renewable by mutual written consent.'),
    ('No deal, no fee',   'If no transaction closes, IFB retains only fees paid to date. No penalty. No obligation beyond that.'),
    ('Tail',              'Success fee applies to any transaction closing within 6 months of termination with a party IFB introduced during the mandate.'),
    ('Confidentiality',   'All seller documents and financial data are strictly confidential. Nothing is shared without your prior written consent.'),
    ('Governing law',     'State of Maine.'),
]

for label, text in terms:
    p = doc.add_paragraph()
    sp(p, 0, 4)
    run(p, label + ':  ', bold=True, size=8, color=TEXT)
    run(p, text, size=8, color=MUTED)

gap(8)
hrule(color='08101F', sz=8)
gap(6)

# ───────────────────────────────────────────────
# SIGNATURE
# ───────────────────────────────────────────────
sig = doc.add_table(rows=1, cols=2)
no_borders(sig)
sig.columns[0].width = Cm(9.5)
sig.columns[1].width = Cm(7.2)

sc = sig.cell(0,0)
set_borders(sc, color='08101F', sz=10, sides=['top'])
p1 = sc.paragraphs[0]; sp(p1, 6, 1)
run(p1, 'Sapiens Ndatabaye', bold=True, size=11, color=TEXT)
p2 = sc.add_paragraph(); sp(p2, 0, 1)
run(p2, 'Managing Director, IFB VentureX Division  ·  Xeltis Intelligence S.A.S.', size=7.5, color=MUTED)
p3 = sc.add_paragraph(); sp(p3, 0, 0)
run(p3, 'sapiens@infinitefuturebank.org  ·  invest@xeltis.org', size=7.5, color=MUTED)
p4 = sc.add_paragraph(); sp(p4, 12, 0)
run(p4, 'Signature: _________________________________________   Date: _______________', size=7.5, color=LGREY)

# ───────────────────────────────────────────────
# SAVE
# ───────────────────────────────────────────────
out = '/Users/sapiensndatabaye/Downloads/LUDWIG_PROPOSAL.docx'
doc.save(out)
print(f'Saved: {out}')

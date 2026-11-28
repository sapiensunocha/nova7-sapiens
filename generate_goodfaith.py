from docx import Document
from docx.shared import Pt, RGBColor, Cm
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_ALIGN_VERTICAL
from docx.oxml.ns import qn
from docx.oxml import OxmlElement

doc = Document()

section = doc.sections[0]
section.page_width    = Cm(21.0)
section.page_height   = Cm(29.7)
section.top_margin    = Cm(2.2)
section.bottom_margin = Cm(2.0)
section.left_margin   = Cm(2.5)
section.right_margin  = Cm(2.5)

DARK  = RGBColor(0x08,0x10,0x1F)
BLUE  = RGBColor(0x1A,0x73,0xE8)
TEXT  = RGBColor(0x0F,0x16,0x23)
MUTED = RGBColor(0x4B,0x55,0x63)
LGREY = RGBColor(0xC0,0xC0,0xC0)
WHITE = RGBColor(0xFF,0xFF,0xFF)
STEEL = RGBColor(0x99,0xA5,0xB5)

ns = doc.styles['Normal']
ns.font.name = 'Helvetica Neue'
ns.font.size = Pt(10)
ns.font.color.rgb = TEXT
ns.paragraph_format.space_before = Pt(0)
ns.paragraph_format.space_after  = Pt(0)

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

def run(para, text, bold=False, size=10, color=None, italic=False, underline=False):
    r = para.add_run(text)
    r.bold = bold; r.italic = italic; r.underline = underline
    r.font.size = Pt(size)
    r.font.color.rgb = color or TEXT
    r.font.name = 'Helvetica Neue'
    return r

def gap(before=6):
    p = doc.add_paragraph()
    sp(p, before, 0)
    return p

def hrule(color='DDE1EA', sz=4):
    p = doc.add_paragraph()
    sp(p, 4, 4)
    pPr = p._p.get_or_add_pPr()
    pBdr = OxmlElement('w:pBdr')
    bot = OxmlElement('w:bottom')
    bot.set(qn('w:val'), 'single')
    bot.set(qn('w:sz'), str(sz))
    bot.set(qn('w:color'), color)
    pBdr.append(bot)
    pPr.append(pBdr)

def body_para(text, before=0, after=8, indent=False):
    p = doc.add_paragraph()
    sp(p, before, after)
    if indent:
        p.paragraph_format.left_indent = Cm(0.6)
    r = p.add_run(text)
    r.font.size = Pt(10); r.font.color.rgb = MUTED; r.font.name = 'Helvetica Neue'
    return p

def clause(number, title, body, before=14):
    p = doc.add_paragraph()
    sp(p, before, 4)
    run(p, f'{number}.  ', bold=True, size=10, color=TEXT)
    run(p, title, bold=True, size=10, color=TEXT, underline=True)
    pb = doc.add_paragraph()
    sp(pb, 0, 0)
    pb.paragraph_format.left_indent = Cm(0.7)
    r = pb.add_run(body)
    r.font.size = Pt(10); r.font.color.rgb = MUTED; r.font.name = 'Helvetica Neue'

# ───────────────────────────────────────────────
# HEADER
# ───────────────────────────────────────────────
hdr = doc.add_table(rows=1, cols=2)
no_borders(hdr)
hdr.columns[0].width = Cm(8)
hdr.columns[1].width = Cm(7.5)

lc = hdr.cell(0,0)
set_bg(lc, '08101F')
lc.vertical_alignment = WD_ALIGN_VERTICAL.BOTTOM
lp = lc.paragraphs[0]
lp.paragraph_format.left_indent = Cm(0.3)
sp(lp, 8, 1)
r1 = lp.add_run('IFB')
r1.bold = True; r1.font.size = Pt(20); r1.font.color.rgb = WHITE; r1.font.name = 'Georgia'
r2 = lp.add_run('  VentureX Division')
r2.font.size = Pt(7.5); r2.font.color.rgb = RGBColor(0x45,0x9C,0xE0); r2.font.name = 'Helvetica Neue'
lp2 = lc.add_paragraph()
lp2.paragraph_format.left_indent = Cm(0.3)
sp(lp2, 0, 8)
r3 = lp2.add_run('Transaction Advisory  ·  Xeltis Intelligence S.A.S.')
r3.font.size = Pt(6.5); r3.font.color.rgb = STEEL; r3.font.name = 'Helvetica Neue'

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

hline(rp, 'Document:', 'Good Faith Advisory Agreement')
hline(rp, 'Ref:',      'GFA-LUDWIG-20260927')
hline(rp, 'Date:',     'September 27, 2026')

rp2 = rc.add_paragraph()
rp2.alignment = WD_ALIGN_PARAGRAPH.RIGHT
rp2.paragraph_format.right_indent = Cm(0.3)
sp(rp2, 3, 8)
rref = rp2.add_run('Strictly Confidential')
rref.font.size = Pt(6); rref.font.color.rgb = RGBColor(0x45,0x9C,0xE0); rref.font.name = 'Helvetica Neue'

# ───────────────────────────────────────────────
# TITLE
# ───────────────────────────────────────────────
gap(12)

tp = doc.add_paragraph()
sp(tp, 0, 2)
run(tp, 'GOOD FAITH ADVISORY AGREEMENT', bold=True, size=20, color=TEXT)

sp2 = doc.add_paragraph()
sp(sp2, 0, 2)
run(sp2, 'Mining Transaction Advisory — Ludwig Quarry', bold=True, size=11, color=BLUE)

mp = doc.add_paragraph()
sp(mp, 0, 4)
run(mp, 'GPID 444  ·  108.9 Acres  ·  Knox County, Maine  ·  Maine DEP Active Permit', size=8, color=MUTED)

hrule('1A73E8', sz=8)

# ───────────────────────────────────────────────
# PARTIES
# ───────────────────────────────────────────────
gap(10)

pp = doc.add_paragraph()
sp(pp, 0, 8)
run(pp, 'This Good Faith Advisory Agreement (the "Agreement") is entered into as of ', size=10, color=MUTED)
run(pp, 'September 27, 2026', bold=True, size=10, color=TEXT)
run(pp, ', by and between:', size=10, color=MUTED)

pt = doc.add_table(rows=2, cols=2)
no_borders(pt)
pt.columns[0].width = Cm(3.5)
pt.columns[1].width = Cm(12.5)

rows_data = [
    ('ADVISOR',  'IFB VentureX Division — Xeltis Intelligence S.A.S., represented by Sapiens Ndatabaye, Managing Director (the "Advisor")'),
    ('OWNER',    'Barbara Ludwig, Administrator of the Burton E. Ludwig Estate, Washington, Maine 04574 (the "Owner")'),
]
for ri, (label, text) in enumerate(rows_data):
    lc2 = pt.rows[ri].cells[0]
    rc2 = pt.rows[ri].cells[1]
    set_bg(lc2, 'F5F7FA')
    set_borders(lc2, color='DDE1EA', sz=4)
    set_borders(rc2, color='DDE1EA', sz=4, sides=['top','bottom','right'])
    p1 = lc2.paragraphs[0]
    sp(p1, 5, 5); p1.paragraph_format.left_indent = Cm(0.2)
    run(p1, label, bold=True, size=7.5, color=BLUE)
    p2 = rc2.paragraphs[0]
    sp(p2, 5, 5); p2.paragraph_format.left_indent = Cm(0.2)
    run(p2, text, size=10, color=MUTED)

gap(4)
body_para('Together referred to as the "Parties." Both Parties agree as follows:', before=4, after=10)

# ───────────────────────────────────────────────
# RECITALS
# ───────────────────────────────────────────────
rp3 = doc.add_paragraph()
sp(rp3, 0, 4)
run(rp3, 'RECITALS', bold=True, size=9, color=BLUE)

recitals = [
    'The Owner holds the Burton E. Ludwig Estate\'s interest in Ludwig Quarry (GPID 444, Knox County, Maine), a 108.9-acre dimension stone granite property operating under an active Maine DEP permit as of April 2026.',
    'The Advisor is a mining transaction advisory firm with a demonstrated track record in mineral asset transactions, quarry valuations, and operator engagement. The Advisor has already produced an independent Nova7 satellite-based technical analysis and an NI 43-101-aligned pre-assessment of Ludwig Quarry at its own cost.',
    'The Owner wishes to engage the Advisor to identify and deliver a qualified buyer or operator for Ludwig Quarry, and the Advisor agrees to act in that capacity under the terms of this Agreement.',
]
for i, rec in enumerate(recitals):
    p = doc.add_paragraph()
    sp(p, 0, 5)
    p.paragraph_format.left_indent = Cm(0.6)
    run(p, f'({chr(65+i)})  ', bold=True, size=10, color=TEXT)
    run(p, rec, size=10, color=MUTED)

hrule()

# ───────────────────────────────────────────────
# CLAUSES
# ───────────────────────────────────────────────

clause('1', 'Appointment',
    'The Owner hereby appoints IFB VentureX (Xeltis Intelligence S.A.S.) as exclusive Mining Transaction Advisor for Ludwig Quarry for the duration of this Agreement. The Advisor\'s role is to identify, qualify, and deliver a serious buyer or operator — not to list the property as a real estate broker. This appointment is made in recognition of the Advisor\'s specialized mining industry knowledge, existing technical work on this asset, and direct access to the operator and investor community relevant to this type of transaction.')

clause('2', 'Scope of Advisory Services',
    'The Advisor shall: (a) leverage its existing Nova7 technical analysis and NI 43-101-aligned pre-assessment to present the asset to qualified buyers; (b) identify and approach qualified quarry operators, mining PE funds, and strategic buyers from its industry network; (c) qualify all potential buyers before any disclosure of Owner documents; (d) structure and negotiate transaction terms on the Owner\'s behalf, subject always to the Owner\'s explicit written approval; (e) coordinate due diligence, title search requirements, and legal handoff through to close. The Owner approves all materials before distribution. The Owner receives written updates on outreach progress.')

clause('3', 'Transaction Fee',
    'The Advisor\'s compensation is contingent on a successfully closed transaction. No fee is due unless and until a transaction closes. Upon close, the Owner shall pay the Advisor:\n\n       (a)  6% of the first $1,250,000 of gross transaction value; and\n       (b)  7.5% of any amount above $1,250,000.\n\nAll fees are payable from the closing proceeds at the time of settlement. The Owner shall cover all legal costs associated with the transaction independently of the Advisor\'s fee. No engagement fee, retainer, or upfront payment of any kind is required of the Owner under this Agreement.')

clause('4', 'Transaction Structure',
    'The Parties acknowledge that the preferred transaction structures are: (a) a production lease with an upfront advance royalty payment; or (b) a structured sale of the property at land value with a 10-year royalty agreement, enabling conventional bank financing for the buyer. The Advisor shall structure its outreach and negotiation strategy around these frameworks. Any deviation from these structures requires the Owner\'s prior written consent.')

clause('5', 'Exclusivity',
    'For a period of 90 days from the date of signing (the "Exclusivity Period"), the Owner agrees not to engage any additional advisor or broker in connection with the sale or lease of Ludwig Quarry, except for the Owner\'s existing broker arrangement currently in place. Should the Owner\'s existing broker introduce a buyer during the Exclusivity Period, the Advisor\'s fee under this Agreement shall not apply to that transaction. The Exclusivity Period is renewable by mutual written consent.')

clause('6', 'Tail Provision',
    'If this Agreement expires or is terminated by either Party, the Advisor\'s fee shall remain applicable to any transaction that closes within 6 months of termination with a buyer or operator that the Advisor introduced, identified, or engaged during the term of this Agreement.')

clause('7', 'Confidentiality',
    'The Advisor shall treat all documents, financial data, legal records, and communications provided by the Owner as strictly confidential. No information shall be disclosed to any third party without the Owner\'s prior written consent. The Advisor shall require any prospective buyer or operator to execute a Non-Disclosure Agreement before receiving any Owner materials.')

clause('8', 'Good Faith Commitment',
    'Both Parties commit to act in good faith throughout the duration of this Agreement — to communicate openly, respond to each other\'s communications promptly, and pursue the objective of a successful transaction for the benefit of both Parties. Neither Party shall take any action designed to circumvent the other\'s legitimate interests under this Agreement.')

clause('9', 'No Broker Representation',
    'The Advisor is engaged as a mining transaction advisor, not as a licensed real estate broker. The Advisor\'s compensation is structured as a transaction advisory fee, not a real estate brokerage commission. The Owner acknowledges this distinction and agrees that the Advisor\'s services are specialized mining advisory services outside the scope of standard real estate brokerage.')

clause('10', 'Governing Law',
    'This Agreement shall be governed by and construed in accordance with the laws of the State of Maine. Any dispute arising under this Agreement shall be resolved by binding arbitration in Knox County, Maine.')

clause('11', 'Entire Agreement',
    'This Agreement constitutes the entire understanding between the Parties with respect to its subject matter and supersedes all prior discussions. Amendments must be made in writing and signed by both Parties.')

# ───────────────────────────────────────────────
# SIGNATURES
# ───────────────────────────────────────────────
gap(14)
hrule('08101F', sz=6)
gap(8)

sig_intro = doc.add_paragraph()
sp(sig_intro, 0, 10)
run(sig_intro, 'IN WITNESS WHEREOF, the Parties have executed this Good Faith Advisory Agreement as of the date first written above.', size=9, color=MUTED, italic=True)

sig = doc.add_table(rows=1, cols=2)
no_borders(sig)
sig.columns[0].width = Cm(8)
sig.columns[1].width = Cm(8)

for ci, (name, role, company) in enumerate([
    ('Sapiens Ndatabaye', 'Managing Director, IFB VentureX Division', 'Xeltis Intelligence S.A.S.'),
    ('Barbara Ludwig', 'Administrator, Burton E. Ludwig Estate', 'Ludwig Quarry — GPID 444, Knox County, Maine'),
]):
    cell = sig.cell(0, ci)
    set_borders(cell, color='08101F', sz=8, sides=['top'])
    p1 = cell.paragraphs[0]; sp(p1, 6, 1)
    run(p1, name, bold=True, size=11, color=TEXT)
    p2 = cell.add_paragraph(); sp(p2, 0, 0)
    run(p2, role, size=8, color=MUTED)
    p3 = cell.add_paragraph(); sp(p3, 0, 0)
    run(p3, company, size=8, color=MUTED)
    p4 = cell.add_paragraph(); sp(p4, 14, 0)
    run(p4, 'Signature: _________________________________', size=8, color=LGREY)
    p5 = cell.add_paragraph(); sp(p5, 6, 0)
    run(p5, 'Date: ______________________________________', size=8, color=LGREY)

out = '/Users/sapiensndatabaye/Downloads/LUDWIG_GOODFAITH_AGREEMENT.docx'
doc.save(out)
print(f'Saved: {out}')

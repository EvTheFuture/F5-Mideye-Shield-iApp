#!/usr/bin/env python3
"""Write the traffic diagrams in docs/images from fixed coordinates.

Run from the repository root: python docs/diagrams.py
"""

from pathlib import Path
from xml.sax.saxutils import escape

OUT = Path(__file__).resolve().parent / "images"

NAVY = "#0f2442"
SKY = "#7cc0f5"
WHITE = "#ffffff"
SLATE_50 = "#f8fafc"
SLATE_200 = "#e2e8f0"
SLATE_300 = "#cbd5e1"
SLATE_500 = "#64748b"
SLATE_600 = "#475569"
SLATE_700 = "#334155"
CARD_LINE = "#d3dce8"
SANS = "Inter, system-ui, sans-serif"
MONO = "'JetBrains Mono', ui-monospace, monospace"

# zone fill, zone line, tab fill, tab text, tile fill, glyph
OWNERS = {
    "client": (SLATE_50, SLATE_300, SLATE_200, SLATE_700, SLATE_600, WHITE),
    "bigip": ("#eef3f9", "#c3d0e2", NAVY, WHITE, NAVY, WHITE),
    "shield": ("#e9f5fe", "#a6d1f2", SKY, NAVY, SKY, NAVY),
}

CSS = [
    f"text {{ font-family: {SANS}; }}",
    f".mono {{ font-family: {MONO}; }}",
    f".title {{ font-size: 15px; font-weight: 600; fill: {NAVY}; }}",
    f".sub {{ font-size: 12px; fill: {SLATE_600}; }}",
    ".tab { font-size: 10.5px; font-weight: 700; letter-spacing: 0.08em; }",
    f".badge {{ font-size: 12px; font-weight: 700; fill: {WHITE}; }}",
    ".pill { font-size: 11.5px; font-weight: 500; }",
    f".note {{ font-size: 11px; fill: {SLATE_500}; }}",
    f".head {{ font-size: 13px; font-weight: 600; fill: {NAVY}; }}",
    f".code {{ font-size: 12px; fill: {NAVY}; }}",
]

STROKED = 'fill="none" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"'
ICONS = {
    "laptop": ['<rect x="7.5" y="9" width="17" height="11.5" rx="1.5"/>', '<path d="M5 24 H27"/>'],
    "server": ['<rect x="8" y="8" width="16" height="7" rx="2"/>', '<rect x="8" y="17" width="16" height="7" rx="2"/>',
               '<path d="M11.5 11.5 H12.5 M11.5 20.5 H12.5"/>'],
    "braces": ['<path d="M13 8.5 C10.5 8.5 10.5 10 10.5 12 V13.5 C10.5 15 9.5 16 8 16 C9.5 16 10.5 17 10.5 18.5 V20 C10.5 22 10.5 23.5 13 23.5"/>',
               '<path d="M19 8.5 C21.5 8.5 21.5 10 21.5 12 V13.5 C21.5 15 22.5 16 24 16 C22.5 16 21.5 17 21.5 18.5 V20 C21.5 22 21.5 23.5 19 23.5"/>'],
    "flush": ['<path d="M9 18.5 V23.5 H23 V18.5"/>', '<path d="M16 20 V8.5"/>', '<path d="M11.5 13 L16 8.5 L20.5 13"/>'],
    "lock": ['<rect x="9.5" y="15" width="13" height="9.5" rx="2"/>', '<path d="M12.5 15 V12 A3.5 3.5 0 0 1 19.5 12 V15"/>'],
    "shield": ['<path d="M16 7.5 L23.5 10.5 V16 C23.5 20.5 20.3 23.4 16 25 C11.7 23.4 8.5 20.5 8.5 16 V10.5 Z"/>',
               '<path d="M12.8 16.2 L15.2 18.6 L19.4 13.8"/>'],
    "clock": ['<circle cx="16" cy="16" r="8.5"/>', '<path d="M16 11.5 V16 L19 18"/>'],
    "renew": ['<path d="M23.5 16 A7.5 7.5 0 1 1 21.3 10.7"/>', '<path d="M22 6.5 V11 H17.5"/>'],
}


def width(s, size, mono=False):
    return len(s) * size * (0.6 if mono else 0.56)


def rounded(points, r=14):
    """An orthogonal polyline with each corner turned through a quarter circle."""
    sign = lambda v: (v > 0) - (v < 0)
    d = [f"M {points[0][0]} {points[0][1]}"]
    for (px, py), (cx, cy), (nx, ny) in zip(points, points[1:], points[2:]):
        ux, uy, vx, vy = sign(cx - px), sign(cy - py), sign(nx - cx), sign(ny - cy)
        d.append(f"L {cx - ux * r} {cy - uy * r} Q {cx} {cy} {cx + vx * r} {cy + vy * r}")
    d.append(f"L {points[-1][0]} {points[-1][1]}")
    return " ".join(d)


class Svg:
    def __init__(self, w, h, title, css=()):
        self.out = [
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}">',
            f"<title>{escape(title)}</title>",
            "<style>", *CSS, *css, "</style>",
            "<defs>",
            '<filter id="lift" x="-10%" y="-10%" width="120%" height="130%">',
            f'<feDropShadow dx="0" dy="1.5" stdDeviation="2" flood-color="{NAVY}" flood-opacity="0.08"/>',
            "</filter>",
            '<marker id="head" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="10" markerHeight="10" markerUnits="userSpaceOnUse" orient="auto">',
            f'<path d="M0.5 1 L9.5 5 L0.5 9 Z" fill="{NAVY}"/>',
            "</marker>",
            "</defs>",
            f'<rect x="0.5" y="0.5" width="{w - 1}" height="{h - 1}" rx="18" fill="{WHITE}" stroke="{SLATE_200}"/>',
        ]

    def add(self, line):
        self.out.append(line)

    def text(self, x, y, s, cls, anchor="start", fill=None):
        a = f' text-anchor="{anchor}"' if anchor != "start" else ""
        f = f' fill="{fill}"' if fill else ""
        self.add(f'<text x="{x:g}" y="{y:g}" class="{cls}"{a}{f}>{escape(s)}</text>')

    def save(self, name):
        OUT.mkdir(parents=True, exist_ok=True)
        (OUT / name).write_text("\n".join(self.out + ["</svg>"]) + "\n", encoding="utf-8")


def zone(d, x, y, w, h, owner, label):
    fill, line, tab, tab_text = OWNERS[owner][:4]
    d.add(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="16" fill="{fill}" stroke="{line}"/>')
    tw = round(len(label) * 10.5 * 0.78 + 22)
    d.add(f'<rect x="{x + 16}" y="{y - 11}" width="{tw}" height="22" rx="11" fill="{tab}"/>')
    d.text(x + 16 + tw / 2, y + 3.8, label.upper(), "tab", "middle", tab_text)


def icon(d, name, x, y, colour, bars=None):
    if name == "bars":
        d.add(f'<g transform="translate({x} {y})" fill="{colour}">')
        for i, by in enumerate((20.5, 14.5, 8.5)):
            cls = f' id="{bars[i]}" class="bar anim"' if bars else ""
            d.add(f'<rect{cls} x="8" y="{by}" width="16" height="3.5" rx="1.75"/>')
    elif name == "422":
        d.add(f'<g transform="translate({x} {y})">')
        d.add(f'<text x="16" y="20.2" class="mono" font-size="11" font-weight="700" text-anchor="middle" fill="{colour}">422</text>')
    else:
        d.add(f'<g transform="translate({x} {y})" stroke="{colour}" {STROKED}>')
        for part in ICONS[name]:
            d.add(part)
    d.add("</g>")


def card(d, x, y, w, n, owner, glyph, title, subs, h=118, bars=None):
    tile, colour = OWNERS[owner][4:]
    d.add(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="12" fill="{WHITE}" stroke="{CARD_LINE}" filter="url(#lift)"/>')
    d.add(f'<rect x="{x + 14}" y="{y + 14}" width="32" height="32" rx="9" fill="{tile}"/>')
    icon(d, glyph, x + 14, y + 14, colour, bars)
    d.add(f'<circle cx="{x + w - 25}" cy="{y + 30}" r="11" fill="{NAVY}"/>')
    d.text(x + w - 25, y + 34.2, str(n), "badge", "middle")
    d.text(x + 16, y + 72, title, "title")
    for i, s in enumerate(subs):
        d.text(x + 16, y + 92 + 17 * i, s, "sub")


def arrow(d, points, dash=False):
    a = ' stroke-dasharray="5 4"' if dash else ""
    d.add(f'<path d="{rounded(points)}" fill="none" stroke="{NAVY}" stroke-width="1.75"{a} marker-end="url(#head)"/>')


def pill(d, cx, cy, s, mono=False, fill=WHITE, line="#c3d0e2", colour=NAVY):
    w = width(s, 11.5, mono) + 24
    d.add(f'<rect x="{cx - w / 2:.1f}" y="{cy - 11}" width="{w:.1f}" height="22" rx="11" fill="{fill}" stroke="{line}"/>')
    d.text(cx, cy + 4, s, "pill mono" if mono else "pill", "middle", colour)


# --- How an event travels (animated) ---------------------------------------

T = 10.0  # seconds in one loop
EPS = 0.06


def at(p, opacity):
    return f"opacity: {opacity}; transform: translate({p[0]}px, {p[1]}px);"


def token_frames(moves):
    frames = [(0, at(moves[0][0], 0))]
    for p0, p1, t0, t1 in moves:
        frames += [(t0 - EPS, at(p0, 0)), (t0, at(p0, 1)), (t1, at(p1, 1)), (t1 + EPS, at(p1, 0))]
    return frames + [(T, at(moves[-1][1], 0))]


def level_frames(spans, low, high):
    frames = [(0, f"opacity: {low};")]
    for t0, t1 in spans:
        frames += [(t0 - 0.1, f"opacity: {low};"), (t0 + 0.1, f"opacity: {high};"),
                   (t1, f"opacity: {high};"), (t1 + 0.35, f"opacity: {low};")]
    return frames + [(T, f"opacity: {low};")]


def keyframes(name, frames):
    lines = [f"#{name} {{ animation-name: {name}; }}", f"@keyframes {name} {{"]
    lines += [f"{100 * t / T:.2f}% {{ {css} }}" for t, css in frames]
    return lines + ["}"]


def flow():
    client, vs, irule, buf = (44, 54, 172), (280, 54, 186), (525, 54, 186), (770, 54, 186)
    shield, hssr, flush = (44, 244, 172), (525, 244, 186), (770, 244, 186)
    a1, a2, a3 = ((216, 113), (280, 113)), ((466, 113), (525, 113)), ((711, 113), (770, 113))
    a4, a5, a6 = ((863, 172), (863, 244)), ((770, 303), (711, 303)), ((525, 303), (216, 303))

    starts = (0.4, 1.5, 2.6)
    events = [[(*a1, s, s + 0.5), (*a2, s + 0.85, s + 1.3), (*a3, s + 1.65, s + 2.1)] for s in starts]
    out_at = 5.55
    batch = [(*a4, out_at, 6.0), (*a5, 6.2, 6.6), (*a6, 7.05, 8.0)]
    glows = {
        "g-vs": [(s + 0.5, s + 0.8) for s in starts],
        "g-irule": [(s + 1.3, s + 1.6) for s in starts],
        "g-flush": [(5.4, 6.0)],
        "g-hssr": [(6.6, 6.95)],
        "g-shield": [(8.0, 8.7)],
    }
    css = [
        ".tok, .glow { opacity: 0; }",
        ".anim { animation-duration: 10s; animation-iteration-count: infinite; animation-timing-function: ease-in-out; }",
    ]
    for i, moves in enumerate(events):
        css += keyframes(f"e{i}", token_frames(moves))
    css += keyframes("batch", token_frames(batch))
    for name, spans in glows.items():
        css += keyframes(name, level_frames(spans, 0, 1))
    for i, s in enumerate(starts):
        css += keyframes(f"b{i}", level_frames([(s + 2.1, out_at)], 0.3, 1))
    css += ["@media (prefers-reduced-motion: reduce) {", ".anim { animation: none !important; }", ".motion { display: none; }", "}"]

    d = Svg(1000, 406, "How a traffic event travels from the client to the Shield API", css)
    zone(d, 24, 24, 212, 168, "client", "Client")
    zone(d, 24, 214, 212, 168, "shield", "Mideye Shield")
    zone(d, 260, 24, 716, 358, "bigip", "BIG-IP")
    for a in (a1, a2, a3, a4, a5, a6):
        arrow(d, a)
    for i in range(3):
        d.add(f'<g id="e{i}" class="tok anim">')
        d.add(f'<circle r="5.5" fill="{SKY}" stroke="{NAVY}" stroke-width="1.5"/>')
        d.add("</g>")
    d.add('<g id="batch" class="tok anim">')
    d.add(f'<rect x="-15" y="-7.5" width="30" height="15" rx="7.5" fill="{NAVY}"/>')
    for cx in (-7, 0, 7):
        d.add(f'<circle cx="{cx}" cy="0" r="2.3" fill="{SKY}"/>')
    d.add("</g>")
    pill(d, 373, 278, "POST /ips/events", mono=True)

    card(d, *client, 1, "client", "laptop", "Client", ["TLS handshake,", "then HTTP requests"])
    card(d, *vs, 2, "bigip", "server", "Virtual Server", ["HTTP profile required", "client speaks first"])
    card(d, *irule, 3, "bigip", "braces", "Traffic iRule", ["builds one event per", "request within budget"])
    card(d, *buf, 4, "bigip", "bars", "Event buffer", ["one buffer per TMM", "5000 events in all"], bars=["b0", "b1", "b2"])
    card(d, *flush, 5, "bigip", "flush", "Flush on close", ["at its share of 1000", "or 10 s since the last"])
    card(d, *hssr, 6, "bigip", "lock", "HSSR helper", ["sideband Virtual Server", "optional cert check"])
    card(d, *shield, 7, "shield", "shield", "Shield API", ["stores the context,", "no effect on scores"])
    for gid, (x, y, w) in (("g-vs", vs), ("g-irule", irule), ("g-flush", flush), ("g-hssr", hssr), ("g-shield", shield)):
        d.add(f'<rect id="{gid}" class="glow anim" x="{x - 3}" y="{y - 3}" width="{w + 6}" height="124" rx="15" fill="none" stroke="{SKY}" stroke-width="3"/>')

    d.add('<g class="motion">')
    d.add(f'<circle cx="309" cy="333" r="5" fill="{SKY}" stroke="{NAVY}" stroke-width="1.5"/>')
    d.text(320, 337, "one event", "note")
    d.add(f'<rect x="383" y="326" width="28" height="14" rx="7" fill="{NAVY}"/>')
    for cx in (390.5, 397, 403.5):
        d.add(f'<circle cx="{cx}" cy="333" r="2.1" fill="{SKY}"/>')
    d.text(419, 337, "one batch", "note")
    d.add("</g>")
    d.save("traffic-event-flow.svg")


# --- The switch to the old shape -------------------------------------------

def old_shape():
    d = Svg(1000, 406, "After a 422 that names an unknown field the traffic iRule sends the old event shape for 24 hours")
    zone(d, 24, 24, 952, 168, "bigip", "BIG-IP")
    zone(d, 194, 214, 250, 168, "shield", "Mideye Shield")

    px, py = 564, 214
    d.add(f'<rect x="{px}" y="{py}" width="412" height="168" rx="14" fill="{SLATE_50}" stroke="{SLATE_200}"/>')
    d.text(px + 20, py + 30, "Where the host, target and status go", "head")
    for cx, label, fill, colour, rows in (
        (px + 20, "New shape", SKY, NAVY, [("httpContext", ""), (".host", ""), (".uri", "query included"), (".statusCode", "")]),
        (px + 216, "Old shape", NAVY, WHITE, [("destination", ""), (".application", "the host"), (".resource", "path only"), (".statusCode", "")]),
    ):
        w = width(label, 11.5) + 24
        d.add(f'<rect x="{cx}" y="{py + 44}" width="{w:.1f}" height="22" rx="11" fill="{fill}"/>')
        d.text(cx + w / 2, py + 59, label, "pill", "middle", colour)
        for i, (field, note) in enumerate(rows):
            fx = cx + (0 if i == 0 else 12)
            d.text(fx, py + 90 + 19 * i, field, "code mono")
            if note:
                d.text(fx + width(field, 12, mono=True) + 8, py + 90 + 19 * i, note, "note")

    arrow(d, [(149, 172), (149, 303), (214, 303)])
    arrow(d, [(424, 303), (524, 303), (524, 172)])
    arrow(d, [(664, 113), (704, 113)])

    card(d, 44, 54, 210, 1, "bigip", "bars", "New-shape batch", ["a flush posts it", "to the Shield API"])
    card(d, 214, 244, 210, 2, "shield", "422", "422: unknown field", ["the iRule drops the batch", "and sets a 24-hour flag"])
    card(d, 384, 54, 280, 3, "bigip", "clock", "Old shape for 24 hours", ["on every TMM within 1 s", "a later 422 does not extend it"])
    card(d, 704, 54, 252, 4, "bigip", "renew", "New shape again", ["the flag expires,", "every TMM within 1 s"])
    d.save("traffic-old-shape.svg")


# --- The parts of the iApp --------------------------------------------------

BACKSTOP = "#5aa9e6"

# fill, line, text, dash
CHIPS = {
    "attach": (NAVY, NAVY, WHITE, ""),
    "iapp": (WHITE, NAVY, NAVY, ""),
    "called": (SLATE_50, SLATE_500, SLATE_700, ' stroke-dasharray="4 3"'),
    "shield": ("#e9f5fe", "#a6d1f2", NAVY, ""),
    "backstop": (WHITE, BACKSTOP, NAVY, ' stroke-dasharray="4 3"'),
    "no": (SLATE_200, SLATE_200, SLATE_700, ""),
    "yes": (NAVY, NAVY, WHITE, ""),
}


def chip(d, x, cy, s, kind, mono=True, centre=False):
    fill, line, colour, dash = CHIPS[kind]
    w = width(s, 11.5, mono) + 24
    if centre:
        x -= w / 2
    d.add(f'<rect x="{x:.1f}" y="{cy - 11}" width="{w:.1f}" height="22" rx="11" fill="{fill}" stroke="{line}"{dash}/>')
    d.text(x + w / 2, cy + 4, s, "pill mono" if mono else "pill", "middle", colour)
    return w


def box(d, x, y, w, h, fill=SLATE_50, line=SLATE_200):
    d.add(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="10" fill="{fill}" stroke="{line}"/>')


def parts():
    d = Svg(1040, 484, "The parts of the iApp, from the client through the BIG-IP to Mideye Shield")
    zone(d, 24, 40, 160, 168, "client", "Client")
    zone(d, 208, 40, 600, 372, "bigip", "BIG-IP")
    zone(d, 832, 40, 184, 372, "shield", "Mideye Shield")

    card(d, 38, 70, 132, 1, "client", "laptop", "Client", ["TCP, TLS, HTTP", "or a sign-in"])

    card(d, 224, 64, 176, 2, "bigip", "server", "Virtual Servers", ["the ones you protect"], h=332)
    for i, (name, note) in enumerate((("CONNECTION", "scores each connection"), ("APM", "gates a sign-in"),
                                      ("TRAFFIC", "events, virtual patching"))):
        chip(d, 240, 188 + 48 * i, name, "attach")
        d.text(240, 214 + 48 * i, note, "note")

    card(d, 432, 64, 168, 3, "bigip", "braces", "Libraries", ["called by the iRules"], h=332)
    for i, (name, note) in enumerate((("COMMON", "scoring and reporting"), ("VPATCH", "rule set and breaker"),
                                     ("FILTER", "the request check"))):
        chip(d, 448, 188 + 38 * i, name, "called")
        d.text(448, 212 + 38 * i, note, "note")
    for y, head, note in ((298, "Each TMM", "static:: variables"), (344, "All TMMs", "session table")):
        box(d, 448, y, 136, 42)
        d.text(460, y + 17, head, "head")
        d.text(460, y + 32, note, "note")

    card(d, 632, 64, 160, 4, "bigip", "flush", "Sideband", ["the caller waits"], h=332)
    chip(d, 648, 188, "HSSR", "called")
    d.text(648, 214, "HTTP from an iRule", "note")
    box(d, 644, 246, 136, 140, *OWNERS["bigip"][:2])
    d.text(656, 268, "Helper", "head")
    d.text(656, 284, "a Virtual Server", "note")
    for i, (name, mono) in enumerate((("HSSR_helper", True), ("CERT_CHECK", True), ("Server SSL", False))):
        chip(d, 656, 308 + 28 * i, name, "iapp", mono)

    card(d, 848, 64, 152, 5, "shield", "shield", "Shield API", ["over HTTPS"], h=248)
    for i, name in enumerate(("score", "events", "rule set", "hit reports")):
        chip(d, 864, 188 + 32 * i, name, "shield", mono=False)
    tile, colour = OWNERS["shield"][4:]
    d.add(f'<rect x="848" y="328" width="152" height="68" rx="12" fill="{WHITE}" stroke="{CARD_LINE}" filter="url(#lift)"/>')
    d.add(f'<rect x="862" y="346" width="32" height="32" rx="9" fill="{tile}"/>')
    icon(d, "lock", 862, 346, colour)
    d.add(f'<circle cx="975" cy="352" r="11" fill="{NAVY}"/>')
    d.text(975, 356.2, "6", "badge", "middle")
    d.text(906, 358, "Token", "title")
    d.text(906, 376, "OAuth2 server", "sub")

    for a in ([(170, 110), (224, 110)], [(400, 110), (432, 110)], [(600, 110), (632, 110)],
              [(712, 222), (712, 246)], [(780, 272), (848, 272)], [(780, 360), (848, 360)]):
        arrow(d, a)

    x = 40
    for kind, label in (("attach", "you attach it"), ("iapp", "the iApp attaches it"), ("called", "called, never attached")):
        w = chip(d, x, 440, "iRule", kind)
        d.text(x + w + 8, 444, label, "note")
        x += w + 28 + width(label, 11)
    d.text(1000, 436, "The iApp installs HSSR and the helper on request.", "note", "end")
    d.text(1000, 452, "CERT_CHECK only when the certificate check is on.", "note", "end")
    d.text(1000, 468, "Names drop the MIDEYE_SHIELD_ prefix.", "note", "end")
    d.save("architecture-parts.svg")


# --- A connection's life ----------------------------------------------------

def timeline():
    css = [f".ev {{ font-size: 10.5px; fill: {NAVY}; }}"]
    d = Svg(1040, 448, "Where a connection can wait for Mideye Shield, and what is sent after it closes", css)
    zone(d, 24, 28, 992, 72, "client", "Client")
    zone(d, 24, 124, 992, 124, "bigip", "BIG-IP")
    zone(d, 24, 272, 992, 132, "shield", "Mideye Shield")
    d.add(f'<path d="M 786 14 V 418" stroke="{SLATE_300}" stroke-width="1.5" stroke-dasharray="5 4"/>')

    d.add(f'<rect x="196" y="58" width="578" height="8" rx="4" fill="{SLATE_300}"/>')
    for x0, x1 in ((196, 252), (566, 622)):
        d.add(f'<rect x="{x0}" y="58" width="{x1 - x0}" height="8" rx="4" fill="{SKY}"/>')
    d.add(f'<rect x="708" y="58" width="50" height="8" rx="4" fill="{WHITE}" stroke="{BACKSTOP}" stroke-dasharray="3 2"/>')
    for x, s in ((224, "held on a cache miss"), (594, "held by APM")):
        d.text(x, 86, s, "note", "middle")
    d.text(780, 86, "if sent in a response", "note", "end")
    d.text(802, 66, "the client has gone", "note")

    d.add(f'<path d="M 150 160 H 846" stroke="{SLATE_300}" stroke-width="2"/>')
    for x, ev, note in ((196, "CLIENT_ACCEPTED", "CONNECTION, TRAFFIC"), (310, "CLIENT_DATA", "TRAFFIC"),
                        (424, "HTTP_REQUEST", "TRAFFIC"), (566, "ACCESS_POLICY_AGENT_EVENT", "APM"),
                        (708, "HTTP_RESPONSE", "TRAFFIC"), (846, "CLIENT_CLOSED", "sends what is due")):
        d.add(f'<circle cx="{x}" cy="160" r="6" fill="{NAVY}" stroke="{WHITE}" stroke-width="2"/>')
        d.text(x, 186, ev, "ev mono", "middle")
        d.text(x, 202, note, "note", "middle")

    chip(d, 196, 312, "score", "shield", False, True)
    chip(d, 196, 344, "block batch", "shield", False, True)
    d.text(196, 372, "score: cache miss only", "note", "middle")
    d.text(196, 388, "batch: refused, when due", "note", "middle")
    chip(d, 566, 312, "score", "shield", False, True)
    chip(d, 566, 344, "sign-in report", "shield", False, True)
    d.text(566, 372, "paused after no answer", "note", "middle")
    chip(d, 708, 312, "events", "backstop", False, True)
    d.text(708, 340, "if closes fall behind", "note", "middle")
    box(d, 888, 288, 120, 112, WHITE, "#a6d1f2")
    for i, name in enumerate(("block batch", "events batch", "rule set", "hit report")):
        chip(d, 948, 305 + 25 * i, name, "shield", False, True)

    arrow(d, [(196, 214), (196, 300)])
    arrow(d, [(566, 214), (566, 300)])
    arrow(d, [(708, 214), (708, 300)], dash=True)
    arrow(d, [(846, 214), (846, 344), (888, 344)])

    d.add(f'<rect x="40" y="424" width="40" height="8" rx="4" fill="{SKY}"/>')
    d.text(88, 432, "the client waits for Shield", "note")
    d.add(f'<rect x="270" y="424" width="40" height="8" rx="4" fill="{WHITE}" stroke="{BACKSTOP}" stroke-dasharray="3 2"/>')
    d.text(318, 432, "only when closes cannot keep up", "note")
    d.save("connection-timeline.svg")


# --- Batches from a closing connection --------------------------------------

def batching():
    d = Svg(1000, 384, "A POST with each request holds the client; a batch sent from the closing connection holds no one")
    for top, head, tag, kind, waits in ((24, "A POST with each request", "not chosen", "no", True),
                                        (204, "A batch from the closing connection", "chosen", "yes", False)):
        d.add(f'<rect x="24" y="{top}" width="952" height="156" rx="14" fill="{SLATE_50}" stroke="{SLATE_200}"/>')
        d.text(44, top + 30, head, "head")
        chip(d, 44 + width(head, 13) * 0.9 + 12, top + 26, tag, kind, mono=False)
        d.text(44, top + 74, "Client", "sub")
        d.text(44, top + 122, "Shield API", "sub")

        bar = top + 70
        d.add(f'<rect x="160" y="{bar - 4}" width="600" height="8" rx="4" fill="{SLATE_300}"/>')
        for x in (200, 380, 560):
            d.text(x, top + 56, "request", "note", "middle")
            if waits:
                d.add(f'<rect x="{x + 10}" y="{bar - 4}" width="80" height="8" rx="4" fill="{SKY}"/>')
                d.text(x + 50, top + 56, "waits", "note", "middle")
                arrow(d, [(x + 50, bar + 8), (x + 50, top + 106)])
                chip(d, x + 50, top + 118, "POST", "shield", False, True)
            else:
                d.text(x, top + 92, "buffered", "note", "middle")
            d.add(f'<circle cx="{x}" cy="{bar}" r="5.5" fill="{NAVY}" stroke="{WHITE}" stroke-width="2"/>')
        d.text(760, top + 56, "close", "note", "middle")
        if waits:
            d.text(660, top + 122, "every request waits for its POST", "note")
        else:
            d.text(776, top + 74, "the client has gone", "note")
            arrow(d, [(760, bar + 8), (760, top + 118), (806, top + 118)])
            chip(d, 806, top + 118, "POST batch", "shield", mono=False)
            d.text(850, top + 146, "nobody waits for it", "note", "middle")
    d.save("batch-on-close.svg")


if __name__ == "__main__":
    flow()
    old_shape()
    parts()
    timeline()
    batching()

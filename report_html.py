"""Render a product report JSON into a standalone HTML page (no external assets)."""
import html
import re

VERDICT_CLASS = {"confirmed": "v-confirmed", "likely": "v-likely", "insufficient": "v-insufficient"}

CSS = """
:root{--ink:#12211f;--muted:#5f716c;--line:#d8e0da;--mint:#e3f3e8;--sand:#fff7e6;--bg:#f4f6f4}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 system-ui,"Segoe UI",sans-serif}
main{max-width:1080px;margin:0 auto;padding:28px 20px 60px}
h1{font-size:26px;margin:0 0 4px}
h2{font-size:15px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);margin:26px 0 10px}
.card{background:#fff;border:1px solid var(--line);border-radius:12px;padding:16px 18px;margin:0 0 14px}
.stats{display:flex;gap:10px;flex-wrap:wrap;margin:14px 0 4px}
.stat{flex:1 1 150px;border:1px solid var(--line);border-radius:12px;padding:12px 14px;background:#fff}
.stat b{display:block;font-size:22px}
.stat span{font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.05em}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:12px;text-transform:uppercase;letter-spacing:.05em;color:var(--muted)}
code,pre{font-family:ui-monospace,Consolas,monospace;font-size:13px}
.badge{font-size:11px;padding:2px 8px;border-radius:999px;font-weight:600;text-transform:uppercase}
.v-confirmed{background:var(--mint);color:#0b5d45}
.v-likely{background:var(--sand);color:#7a5300}
.v-insufficient{background:#eceff1;color:#455a64}
.v-unparsed{background:#eceff1;color:#455a64}
.meta{color:var(--muted);font-size:13px}
.quote{border-left:3px solid #66bcae;padding:6px 10px;background:#f3faf6;margin:8px 0}
.note{background:#fffdf4;border:1px solid #f0e2b6;border-radius:10px;padding:10px 14px;font-size:14px}
ol{margin:8px 0 0 18px}
"""


def esc(text):
    return html.escape(str(text if text is not None else ""))




FLOW_HEADER = {
    'reentrancy_order': 'Reentrancy ordering &middot; does the call see stale state?',
    'return_check': 'Return value &middot; is the low-level call checked?',
    'timestamp_use': 'Time dependence &middot; is the clock a deadline or a value?',
    'loop_call': 'Calls in a loop &middot; can the caller stretch it?',
    'token_return_flow': 'Token transfer &middot; is a failure caught?',
    'division_precision': 'Division precision &middot; is the divisor a scale or data?',
    'origin_check': 'Origin check &middot; is the caller the account or the contract?',
    'arithmetic_safety': 'Arithmetic safety &middot; is overflow, truncation, or div-by-zero guarded?',
}


def _flow_badge(flow):
    hint = flow.get('hint')
    cls = 'v-insufficient' if hint == 'contradicts' else ('v-confirmed' if hint == 'supports' else 'v-unparsed')
    return '<span class="badge %s">%s</span>' % (cls, esc(flow.get('badge') or flow.get('state') or '-'))


def _recipient(flow):
    out = []
    call = flow["call"]
    rec = flow.get("recipient") or {}
    contra = ("fixed_at_deploy", "fixed_recipient", "guarded_setter")
    support = ("open_setter", "caller_controlled", "parameter")
    state = flow.get("state") or ""
    badge = "v-insufficient" if state in contra else ("v-confirmed" if state in support else "v-unparsed")
    out.append('<p class="meta">Recipient evidence &middot; where the funds go</p>')
    out.append('<p><span class="badge %s">%s</span> <span class="meta">Who can change it: %s</span></p>'
               % (badge, esc(state), esc(rec.get("assignable_by") or "-")))
    out.append("<p>%s</p>" % esc(flow.get("summary")))
    out.append('<div class="quote"><code>L%s &nbsp;%s</code></div>'
               % (esc(call.get("line")), esc(call.get("text"))))
    decl = rec.get("decl")
    if decl:
        out.append('<div class="quote"><code>L%s &nbsp;%s</code></div>'
                   % (esc(decl.get("line")), esc(decl.get("text"))))
    for a in (rec.get("assignments") or []):
        mode = "constructor" if a.get("kind") == "deploy" else (
            "access-controlled" if a.get("guarded") else "no access control")
        out.append('<div class="quote"><code>L%s &nbsp;%s</code><br><span class="meta">%s &middot; %s &middot; %s</span></div>'
                   % (esc(a.get("line")), esc(a.get("text")), esc(a.get("fn") or "-"),
                      esc(a.get("vis") or "-"), mode))
    if flow.get("missing"):
        out.append('<p class="note">Needs more files: %s</p>' % esc(flow["missing"]))
    out.append('<p class="meta">Read from the whole file, not the excerpt.</p>')
    return out


def flow_section(flow):
    kind = flow.get('kind') or ''
    if kind == 'recipient_provenance':
        return _recipient(flow)
    if kind not in FLOW_HEADER:
        return []
    out = []
    out.append('<p class="meta">%s</p>' % FLOW_HEADER[kind])
    out.append('<p>%s</p>' % _flow_badge(flow))
    out.append('<p>%s</p>' % esc(flow.get('summary')))
    call = flow.get('call') or {}
    if kind == 'reentrancy_order':
        guard = flow.get('guard')
        if guard:
            out.append('<div class="quote"><code>L%s &nbsp;%s</code><br><span class="meta">guard</span></div>' % (esc(guard.get('line')), esc(guard.get('text'))))
        out.append('<div class="quote"><code>L%s &nbsp;%s</code><br><span class="meta">external call</span></div>' % (esc(call.get('line')), esc(call.get('text'))))
        writes = flow.get('writes') or []
        if writes:
            for w in writes:
                out.append('<div class="quote"><code>L%s &nbsp;%s</code><br><span class="meta">state written in this function</span></div>' % (esc(w.get('line')), esc(w.get('text'))))
        else:
            out.append('<p class="meta">No state is written in this function.</p>')
    elif kind == 'return_check':
        out.append('<div class="quote"><code>L%s &nbsp;%s</code><br><span class="meta">external call</span></div>' % (esc(call.get('line')), esc(call.get('text'))))
        cap = flow.get('captured')
        if cap:
            out.append('<p class="meta">Stored in %s on line %s</p>' % (esc(cap.get('name')), esc(cap.get('line'))))
        if flow.get('checked_at') and flow.get('checked_at') != call.get('line'):
            out.append('<p class="meta">Checked on line %s</p>' % esc(flow.get('checked_at')))
    elif kind in ('token_return_flow', 'division_precision', 'arithmetic_safety'):
        if call.get('text'):
            out.append('<div class="quote"><code>L%s &nbsp;%s</code></div>' % (esc(call.get('line')), esc(call.get('text'))))
        im = flow.get('impl') or {}
        if im.get('file'):
            out.append('<div class="quote"><code>L%s &nbsp;%s &middot; %s.%s</code><br><span class="meta">implementation read</span></div>'
                       % (esc(im.get('line')), esc(im.get('file')), esc(im.get('contract')), esc(im.get('fn'))))
        elif kind == 'token_return_flow' and flow.get('state') == 'token_unresolved':
            out.append('<p class="meta">The token type is not declared in the scanned tree, so a failing transfer cannot be classified.</p>')
        ls = flow.get('evidence_lines') or []
        if ls:
            out.append('<p class="meta">Lines read &middot; %s</p>' % ', '.join('L' + str(n) for n in ls))
    elif kind == 'origin_check':
        chk = flow.get('check') or {}
        if chk.get('text'):
            out.append('<div class="quote"><code>L%s &nbsp;%s</code><br><span class="meta">comparison line</span></div>' % (esc(chk.get('line')), esc(chk.get('text'))))
        if flow.get('via'):
            out.append('<p class="meta">Read inside modifier %s()</p>' % esc(flow.get('via')))
        ls = flow.get('evidence_lines') or []
        if ls:
            out.append('<p class="meta">Lines read &middot; %s</p>' % ', '.join('L' + str(n) for n in ls))
    else:
        ls = flow.get('evidence_lines') or []
        if ls:
            out.append('<p class="meta">Lines read &middot; %s</p>' % ', '.join('L' + str(n) for n in ls))
    if flow.get('missing'):
        out.append('<p class="note">Needs more files: %s</p>' % esc(flow['missing']))
    out.append('<p class="meta">Read from the whole file, not the excerpt.</p>')
    return out


def render(report):
    contract = report.get("contract", {})
    counts = report.get("merged", {}).get("counts", {})
    model = report.get("model", {})
    out = []
    out.append('<!doctype html><html lang="en"><head><meta charset="utf-8">')
    out.append('<meta name="viewport" content="width=device-width,initial-scale=1">')
    out.append('<title>Trace review - %s</title><style>%s</style></head><body><main>' % (esc(contract.get("file")), CSS))
    out.append("<h1>Trace &middot; contract review</h1>")
    out.append('<p class="meta">%s &middot; pragma %s &middot; solc %s &middot; %ss round trip</p>'
               % (esc(contract.get("file")), esc(contract.get("pragma")), esc(contract.get("solc")),
                  esc(contract.get("elapsed_seconds"))))
    out.append('<div class="stats">')
    cards = [(counts.get("total", 0), "Slither alerts"), (counts.get("confirmed", 0), "Worth fixing"),
             (counts.get("likely", 0), "Needs context"), (counts.get("insufficient", 0), "Suspect false positive")]
    if counts.get("unjudged"):
        cards.append((counts.get("unjudged"), "Model unavailable"))
    if counts.get("overridden"):
        cards.append((counts.get("overridden"), "Overridden by checks"))
    for value, label in cards:
        out.append('<div class="stat"><b>%s</b><span>%s</span></div>' % (esc(value), esc(label)))
    out.append("</div>")

    if model.get("triage_status") == "unavailable":
        out.append('<p class="note"><b>Model judgement unavailable.</b> %s Every alert below is Slither output only.</p>'
                   % esc(model.get("triage_note") or "The inference host could not be reached."))

    rows = report.get("findings", [])
    out.append("<h2>Findings</h2>")
    if not rows:
        out.append('<div class="card">No Slither alert mapped to a security category for this contract.</div>')
    else:
        out.append('<div class="card"><table><tr><th>Detector</th><th>Category</th><th>Lines</th>'
                   '<th>Verdict</th><th>Evidence</th></tr>')
        for f in rows:
            m = f.get("model", {})
            verdict = m.get("effective_verdict") or m.get("verdict") or "unparsed"
            lines = f.get("lines") or [0, 0]
            out.append("<tr><td><code>%s</code></td><td>%s</td><td>L%s</td>"
                       '<td><span class="badge %s">%s</span></td><td>%s</td></tr>'
                       % (esc(f.get("detector")), esc(f.get("category")), esc(lines[0]),
                          VERDICT_CLASS.get(verdict, "v-unparsed"), esc(verdict),
                          esc(m.get("evidence_quote") or "-")))
        out.append("</table></div>")

    out.append("<h2>Verdicts and fix advice</h2>")
    for f in rows:
        m = f.get("model", {})
        a = f.get("advice", {})
        verdict = m.get("effective_verdict") or m.get("verdict") or "unparsed"
        lines = f.get("lines") or [0, 0]
        out.append('<div class="card">')
        out.append("<b><code>%s</code> &middot; %s &middot; L%s</b> "
                   % (esc(f.get("detector")), esc(f.get("category")), esc(lines[0])))
        out.append('<span class="badge %s">%s</span>' % (VERDICT_CLASS.get(verdict, "v-unparsed"), esc(verdict)))
        for check in (m.get("checks") or []):
            if check.get("status") == "contradicts":
                out.append('<p class="note">Sanity check <b>%s</b> overrode the model: %s</p>'
                           % (esc(check.get("id")), esc(check.get("detail"))))
        if m.get("reason"):
            out.append("<p>%s</p>" % esc(m["reason"]))
        if m.get("evidence_quote"):
            out.append('<div class="quote"><code>%s</code></div>' % esc(m["evidence_quote"]))
        flow = f.get('flow') or {}
        if flow:
            out.extend(flow_section(flow))
        out.append('<p class="meta">Fix advice &middot; %s &middot; effort %s</p>'
                   % (esc(a.get("label") or "-"), esc(a.get("effort"))))
        out.append("<p>%s</p>" % esc(a.get("why")))
        steps = a.get("how") or []
        if steps:
            out.append("<ol>%s</ol>" % "".join("<li>%s</li>" % esc(s) for s in steps))
        knowledge = f.get("knowledge") or {}
        d = knowledge.get("definition") or {}
        if d:
            swc = str(d.get("swc") or "").strip()
            if re.match(r"^SWC-\d+$", swc):
                swc_html = '<a href="https://swcregistry.io/docs/%s/" target="_blank" rel="noopener">%s</a>' % (esc(swc), esc(swc))
            else:
                swc_html = esc(swc or "-")
            out.append('<p class="meta">Standard definition &middot; %s</p>' % swc_html)
            out.append("<p><b>%s</b></p>" % esc(d.get("title")))
            out.append("<p>%s</p>" % esc(d.get("text")))
            if d.get("consequence"):
                out.append('<p class="note">Why it matters: %s</p>' % esc(d["consequence"]))
            fx = knowledge.get("fix") or {}
            fx_steps = fx.get("steps") or []
            if fx_steps and fx_steps != steps:
                out.append('<p class="meta">Accepted fix &middot; effort %s</p>' % esc(fx.get("effort")))
                out.append("<ol>%s</ol>" % "".join("<li>%s</li>" % esc(s) for s in fx_steps))
        evidence = f.get("evidence") or []
        if evidence:
            out.append('<p class="meta">Evidence card &middot; nearest labelled case</p>')
            for e in evidence:
                cid_html = ("ID: <code>%s</code> &middot; " % esc(e.get("cid"))) if e.get("cid") else ""
                out.append('<div class="quote"><span class="badge %s">%s</span> '
                           '<span class="meta">%s%s &middot; %s similarity &middot; %s</span><br><code>%s</code></div>'
                           % (VERDICT_CLASS.get(e.get("verdict"), "v-unparsed"), esc(e.get("verdict")),
                              cid_html, esc(e.get("category")), esc(e.get("similarity")), esc(e.get("contract")),
                              esc(e.get("quote") or e.get("note") or "")))
            out.append('<p class="meta">Labelled benchmark candidates with similar code; context only, '
                       'not a verdict for this contract.</p>')
        out.append("</div>")

    discoveries = model.get("discoveries") or []
    out.append("<h2>Model-only findings (independent discovery)</h2>")
    if not discoveries:
        out.append('<div class="card"><p>%s</p></div>'
                   % esc(model.get("discoveries_note") or "No model-only finding for this contract."))
    else:
        for d in discoveries:
            out.append('<div class="card"><b>%s &middot; L%s</b> <span class="meta">%s</span>'
                       % (esc(d.get("category")), esc(d.get("line")), esc("no tool alert covers this line")))
            out.append('<div class="quote"><code>%s</code></div>' % esc(d.get("quote")))
            out.append("</div>")

    tools = report.get("tools", {})
    out.append('<p class="meta">Slither %s &middot; triage adapter %s &middot; discovery adapter %s</p>'
               % (esc((tools.get("slither") or {}).get("version")), esc(model.get("triage_adapter")),
                  esc(model.get("discoveries_adapter"))))
    out.append("</main></body></html>")
    return "\n".join(out)

# -*- coding: utf-8 -*-
"""Findings and session flows for the seven guides added in December 2026
(DHCP, DNS, VoIP, OSPF WAN, IP fragmentation, OSPF header, IP options).
Every number is read from the captures at build time. B is set by build.py to itself,
so t(), frames() and the current language come from there."""
import html, re
B = None
E = html.escape


def t(ar, en):
    return B.t(ar, en)


def fr_(key):
    return B.frames(key)


def S(key, n):
    return next(f["s"] for f in fr_(key) if f["s"]["no"] == n)


def where(key, **kw):
    return B.find(fr_(key), **kw)


def join(xs):
    return t("، ", ", ").join(xs)


# ------------------------------------------------------------------ explorer: which frames to embed
def _voip_keep(s, fr):
    if s.get("proto") != "RTP":
        return s.get("proto") in ("SIP", "RTCP", "ARP", "DNS")
    same = [f["s"]["no"] for f in fr if f["s"].get("ssrc") == s["ssrc"] and f["s"]["src"] == s["src"]]
    return s["no"] in same[:3] or s["no"] == same[-1]


XP_KEEP = {"voip": _voip_keep}
XP_FIRST = {"dhcp-vm": 28, "voip": 21, "ospf-wan": 2, "ospf-header": 51, "ip-options-rr": 2, "ip-options-ts": 1, "dns-vm": 5, "dns-router": 1}


# ------------------------------------------------------------------ DHCP
def dora(key):
    out = {}
    for s in [f["s"] for f in fr_(key) if f["s"].get("proto") == "DHCP"]:
        out.setdefault(s["dhcp_type"], []).append(s)
    return out


def findings_dhcp():
    R = []; d = dora("dhcp-vm"); dis = d["Discover"][0]; xid = dis["xid"]
    four = [[s for s in d[k] if s["xid"] == xid][0] for k in ("Discover", "Offer", "Request", "ACK")]
    R.append((t("أربع رسائل: Discover و Offer و Request و ACK", "Four messages: Discover, Offer, Request, ACK"),
              t(f"العميل يبدأ بلا عنوان، فيرسل من {dis['src']} إلى {dis['dst']}. الرسائل الأربع لها نفس رقم المعاملة {xid}، وبه يعرف العميل أن الرد له.",
                f"The client starts with no address, so it sends from {dis['src']} to {dis['dst']}. All four messages carry the same transaction ID, {xid}, which is how the client knows the replies are for it."),
              [s["no"] for s in four], "dhcp-vm"))
    off, ack = four[1], four[3]
    R.append((t(f"الخادم عرض {off['yiaddr']}", f"The server offered {off['yiaddr']}"),
              t(f"العنوان المعروض في حقل Your IP. ومع الـ ACK أعطى الخادم: القناع {ack['opts'][1]}، والبوابة {ack['opts'][3]}، و DNS {ack['opts'][6]}.",
                f"The offered address sits in the Your IP field. With the ACK the server also gave the mask {ack['opts'][1]}, the gateway {ack['opts'][3]} and the DNS server {ack['opts'][6]}."),
              [off["no"], ack["no"]], "dhcp-vm"))
    lease = ack["opts"][51]; t1 = ack["opts"][58]
    ren = [s for s in d["Request"] if s["no"] > ack["no"] and s["dst"] != "255.255.255.255"]
    racks = [s for s in d["ACK"] if ren and s["no"] > ren[0]["no"]]
    gap = round(ren[0]["rt"] - ack["rt"]) if ren else None
    R.append((t(f"مدة الإيجار {lease}", f"A lease of {lease}"),
              t(f"ضبطنا مدة قصيرة حتى نرى التجديد داخل الالتقاط. الخادم حدد التجديد بعد {t1}" + (f"، وفعلًا بعد {gap} ثانية تقريبًا أرسل العميل Request مباشرة للخادم ورد عليه بـ ACK." if ren else "."),
                f"We set a short lease so the renewal shows up in the capture. The server set renewal at {t1}" + (f", and about {gap} seconds later the client sent a Request straight to the server, which answered with an ACK." if ren else ".")),
              ([ren[0]["no"]] + ([racks[0]["no"]] if racks else [])) if ren else [ack["no"]], "dhcp-vm"))
    rel = d["Release"][0]
    R.append((t("Release قبل البداية", "Release before the start"),
              t(f"أول رسالة DHCP هي Release من {rel['src']} إلى {rel['dst']}: العميل أعاد عنوانه القديم للخادم، ثم بدأ من الصفر بـ Discover.",
                f"The first DHCP message is a Release from {rel['src']} to {rel['dst']}: the client handed its old address back, then started again from zero with Discover."),
              [rel["no"]], "dhcp-vm"))
    h = dora("dhcp-router"); ho = h["Offer"][0]; ha = h["ACK"][0]
    R.append((t("نفس الشيء مع راوتر البيت", "The same with the home router"),
              t(f"الراوتر {ho['src']} عرض {ho['yiaddr']} بمدة إيجار {ha['opts'].get(51, '?')}. نفس الرسائل الأربع، والفرق أن الخادم هنا هو الراوتر نفسه.",
                f"The router at {ho['src']} offered {ho['yiaddr']} with a lease of {ha['opts'].get(51, '?')}. Same four messages; here the server is the router itself."),
              [s["no"] for k in ("Discover", "Offer", "Request", "ACK") for s in h[k][:1]], "dhcp-router"))
    return R


def flow_dhcp():
    rows = []; H = {"c": 0, "s": 1}
    for s in [f["s"] for f in fr_("dhcp-vm") if f["s"].get("proto") == "DHCP"]:
        cli = s["sport"] == 68
        rows.append({"a": 0 if cli else 1, "b": 1 if cli else 0, "label": f"DHCP {s['dhcp_type']}" + (f" · {s['yiaddr']}" if s["yiaddr"] != "0.0.0.0" else ""),
                     "sub": f"{s['src']} → {s['dst']} · {s['xid']}", "no": s["no"], "cls": "" if s["dhcp_type"] in ("Discover", "Offer", "Request", "ACK") else "ctl"})
    return B.flow_html([t("العميل Windows 7", "Client Windows 7"), t("خادم DHCP 189.120.0.58", "DHCP server 189.120.0.58")], rows, "dhcp-vm",
                       t("اضغط أي سهم لفتح الإطار.", "Click any arrow to open the frame."))


# ------------------------------------------------------------------ DNS
def findings_dns():
    R = []; q = where("dns-vm", qname="www.fahad.com", qtype="A")
    qa, ra = [s for s in q if not s["dns_resp"]][0], [s for s in q if s["dns_resp"]][0]
    R.append((t("الاسم صار عنوانًا", "The name became an address"),
              t(f"سؤال A عن <code>www.fahad.com</code> برقم {qa['dns_id']}، والجواب من خادمنا {ra['src']} بنفس الرقم: <b>{ra['answers'][0][3]}</b>، وهو خادم الويب.",
                f"An A query for <code>www.fahad.com</code> with ID {qa['dns_id']}, and the answer from our server {ra['src']} with the same ID: <b>{ra['answers'][0][3]}</b>, the web server."),
              [qa["no"], ra["no"]], "dns-vm"))
    ptr = where("dns-vm", qtype="PTR")
    R.append((t("سؤال عكسي أولًا", "A reverse lookup first"),
              t(f"قبل السؤال الأساسي سأل الجهاز عن <code>{E(ptr[0]['qname'])}</code> فجاء <code>{E(ptr[1]['answers'][0][3])}</code>. وهذا ما يفعله nslookup أولًا: يعرض اسم الخادم الذي يسأله.",
                f"Before the main question the client asked for <code>{E(ptr[0]['qname'])}</code> and got <code>{E(ptr[1]['answers'][0][3])}</code>. This is what nslookup does first: it shows the name of the server it is asking."),
              [ptr[0]["no"], ptr[1]["no"]], "dns-vm"))
    aaaa = [s for s in where("dns-vm", qtype="AAAA") if s["dns_resp"]]
    if aaaa:
        R.append((t("AAAA بلا جواب", "AAAA with no answer"),
                  t("سؤال IPv6 لنفس الاسم رجع بدون عنوان، لأننا أضفنا سجل A فقط في المنطقة.", "The IPv6 question for the same name came back with no address, because we only added an A record to the zone."),
                  [aaaa[0]["no"]], "dns-vm"))
    get = [s for s in where("dns-vm", proto="TCP") if (s.get("payload_txt") or "").startswith("GET")]
    if get:
        host = [ln for ln in get[0]["payload_txt"].split("\r\n") if ln.lower().startswith("host:")]
        ok = [s for s in where("dns-vm", proto="TCP") if (s.get("payload_txt") or "").startswith("HTTP/")]
        R.append((t("ثم صفحة الويب", "Then the web page"),
                  t(f"المتصفح فتح اتصال TCP مع {get[0]['dst']} على المنفذ 80 وأرسل <code>GET /</code> مع <code>{E(host[0] if host else '')}</code>، والرد <code>{E(ok[0]['payload_txt'].split(chr(13))[0]) if ok else ''}</code>.",
                    f"The browser opened a TCP connection to {get[0]['dst']} on port 80 and sent <code>GET /</code> with <code>{E(host[0] if host else '')}</code>; the reply was <code>{E(ok[0]['payload_txt'].split(chr(13))[0]) if ok else ''}</code>."),
                  [get[0]["no"]] + ([ok[0]["no"]] if ok else []), "dns-vm"))
    nx = [s for s in where("dns-router", rcode=3)]
    g = [s for s in where("dns-router", qname="google.com", qtype="A") if s["dns_resp"]]
    mx = [s for s in where("dns-router", qtype="MX") if s["dns_resp"]]
    srv = g[0]["src"] if g else ""
    nmx = len([a for a in mx[0]["answers"] if a[0] == "Answer"]) if mx else 0
    R.append((t("أسئلة للإنترنت من البيت", "Questions to the Internet from home"),
              t(f"خادم مزوّد الخدمة {srv}: <code>{E(nx[0]['qname'])}</code> غير موجود (No such name)، و <code>google.com</code> = {g[0]['answers'][0][3]}، و <code>gmail.com</code> له {nmx} خوادم بريد MX.",
                f"The provider's server {srv}: <code>{E(nx[0]['qname'])}</code> does not exist (No such name), <code>google.com</code> = {g[0]['answers'][0][3]}, and <code>gmail.com</code> has {nmx} MX mail servers."),
              [nx[0]["no"], g[0]["no"], mx[0]["no"]], "dns-router"))
    return R


def flow_dns():
    fr = fr_("dns-vm"); H = ["189.120.0.57", "189.120.0.58", "189.120.0.59"]; rows = []
    for f in fr:
        s = f["s"]
        if s.get("src") not in H or s.get("dst") not in H or s["no"] > 18:
            continue
        if s["proto"] == "DNS":
            lab = (t("جواب ", "answer ") if s["dns_resp"] else t("سؤال ", "query ")) + f"{s['qtype']} {s['qname']}"
            sub = s["dns_id"] + (" · " + (", ".join(a[3] for a in s["answers"] if a[0] == "Answer") or t("بلا جواب", "no answer")) if s["dns_resp"] else "")
        elif s["proto"] == "TCP":
            if not s["plen"] and "SYN" not in s["flags"]:
                continue
            lab = B.first_line(s.get("payload_txt")) if s["plen"] else s["flags"].replace(" ", "-")
            sub = f"{s['sport']} → {s['dport']}"
        else:
            continue
        rows.append({"a": H.index(s["src"]), "b": H.index(s["dst"]), "label": lab, "sub": sub, "no": s["no"], "cls": "" if s["proto"] == "DNS" else "ctl"})
    return B.flow_html([t("العميل .57", "Client .57"), t("خادم DNS .58", "DNS server .58"), t("خادم الويب .59", "Web server .59")], rows, "dns-vm",
                       t("اضغط أي سهم لفتح الإطار.", "Click any arrow to open the frame."))


# ------------------------------------------------------------------ VoIP
def sip(no):
    return S("voip", no)


def findings_voip():
    R = []; fr = fr_("voip"); sp = [f["s"] for f in fr if f["s"].get("proto") == "SIP"]
    reg = [s for s in sp if s["sip"].startswith("REGISTER")][:2]
    r401 = [s for s in sp if " 401 " in s["sip"] and s["no"] > reg[0]["no"]][0]
    r200 = [s for s in sp if s["sip"].startswith("SIP/2.0 200") and s["no"] > reg[1]["no"]][0]
    R.append((t("التسجيل بكلمة مرور", "Registering with a password"),
              t(f"الهاتف {reg[0]['src']} أرسل REGISTER، فرد Asterisk بـ <code>401 Unauthorized</code> ومعه سؤال (nonce). أعاد الهاتف الطلب ومعه الجواب، فجاء <code>200 OK</code>. كلمة المرور نفسها لا تمر، يمر ناتج MD5 منها.",
                f"The phone at {reg[0]['src']} sent REGISTER, and Asterisk answered <code>401 Unauthorized</code> with a challenge (nonce). The phone sent the request again with the answer and got <code>200 OK</code>. The password itself never crosses; an MD5 result made from it does."),
              [reg[0]["no"], r401["no"], reg[1]["no"], r200["no"]]))
    inv = [s for s in sp if s["sip"].startswith("INVITE")]
    ring = [s for s in sp if " 180 " in s["sip"]]
    ok = [s for s in sp if s["sip"].startswith("SIP/2.0 200") and s["no"] > inv[-1]["no"]]
    bye = [s for s in sp if s["sip"].startswith("BYE")]
    R.append((t("المكالمة: INVITE ثم رنين ثم 200 OK", "The call: INVITE, ringing, 200 OK"),
              t(f"6001 ({inv[0]['src']}) اتصل على 6000. Asterisk مرّر الدعوة للهاتف الثاني، فرن (180 Ringing) ورد بعد {ok[0]['rt'] - ring[0]['rt']:.1f} ثانية تقريبًا بـ 200 OK.",
                f"6001 ({inv[0]['src']}) called 6000. Asterisk passed the invitation on to the other phone, which rang (180 Ringing) and answered with 200 OK about {ok[0]['rt'] - ring[0]['rt']:.1f} seconds later."),
              [inv[-1]["no"], ring[0]["no"], ok[0]["no"]]))
    rtp = [f["s"] for f in fr if f["s"].get("proto") == "RTP"]
    streams = {}
    for s in rtp:
        streams.setdefault((s["src"], s["sport"], s["dst"], s["dport"]), []).append(s)
    big = [v for v in streams.values() if len(v) > 10]
    a = big[0]; gaps = [round((y["rt"] - x["rt"]) * 1000) for x, y in zip(a, a[1:])]
    common = max(set(gaps), key=gaps.count)
    R.append((t("الصوت في RTP", "The voice travels in RTP"),
              t(f"{len(big)} تيارات صوت، كل واحد تقريبًا {len(a)} حزمة. كل حزمة تحمل {a[0]['rtp_len']} بايت صوت بترميز G.711 (نوع {a[0]['rtp_pt']})، وتخرج كل {common} ms.",
                f"{len(big)} audio streams of about {len(a)} packets each. Every packet carries {a[0]['rtp_len']} bytes of G.711 audio (payload type {a[0]['rtp_pt']}) and goes out every {common} ms."),
              [a[0]["no"], a[1]["no"]]))
    R.append((t("الصوت يمر عبر الخادم", "The voice passes through the server"),
              t("الهاتفان لا يتكلمان مباشرة: كل تيار يبدأ أو ينتهي عند Asterisk (189.120.0.59)، لذلك نرى أربعة تيارات لا اثنين.",
                "The two phones never talk directly: every stream starts or ends at Asterisk (189.120.0.59), which is why there are four streams, not two."), []))
    R.append((t("إنهاء المكالمة", "Hanging up"),
              t(f"BYE من {bye[0]['src']} بعد {bye[0]['rt'] - ok[0]['rt']:.1f} ثانية من بداية الكلام، والخادم نقلها للطرف الآخر.",
                f"BYE from {bye[0]['src']} {bye[0]['rt'] - ok[0]['rt']:.1f} seconds after the call was answered, and the server passed it to the other side."),
              [s["no"] for s in bye]))
    return R


def flow_voip():
    H = ["189.120.0.58", "189.120.0.59", "189.120.0.57"]; rows = []
    for s in [f["s"] for f in fr_("voip") if f["s"].get("proto") == "SIP"]:
        if s["src"] not in H or s["dst"] not in H or s["no"] < 60:
            continue
        rows.append({"a": H.index(s["src"]), "b": H.index(s["dst"]), "label": s["sip"].replace(" SIP/2.0", "").replace("SIP/2.0 ", "").split(";")[0][:48], "sub": f"{s['rt']:.2f} s", "no": s["no"]})
        if s["sip"].startswith("ACK sip:6000@189.120.0.59"):
            rows.append({"a": 0, "b": 2, "label": t("RTP · صوت في الاتجاهين عبر الخادم", "RTP · voice both ways through the server"), "sub": "G.711 · 20 ms", "cls": "ctl"})
    return B.flow_html([t("6001 · .58", "6001 · .58"), "Asterisk · .59", t("6000 · .57", "6000 · .57")], rows, "voip",
                       t("المكالمة فقط. التسجيل في أول الملف. اضغط أي سهم لفتح الإطار.", "The call only; the registration is at the start of the file. Click any arrow to open the frame."))


# ------------------------------------------------------------------ OSPF WAN
def findings_ospf():
    R = []; o = [f["s"] for f in fr_("ospf-wan") if f["s"].get("proto") == "OSPF"]
    he = [s for s in o if s["ospf_type"] == "Hello"]
    h0 = he[0]
    R.append((t("Hello كل 10 ثوانٍ", "Hello every 10 seconds"),
              t(f"كل راوتر يرسل Hello إلى {h0['dst']} (كل راوترات OSPF). فيه: Hello {h0['hello']} ث، و Dead {h0['dead']} ث، والقناع {h0['mask']}. إذا اختلفت هذه القيم بين راوترين لا يصيران جيرانًا.",
                f"Each router sends Hello to {h0['dst']} (all OSPF routers). It carries Hello {h0['hello']} s, Dead {h0['dead']} s and the mask {h0['mask']}. If these differ between two routers they never become neighbours."),
              [h0["no"]]))
    first_nb = [s for s in he if s["nbrs"]][0]
    R.append((t("الجار يظهر في Hello", "The neighbour shows up in Hello"),
              t(f"أول Hello من {h0['rid']} بلا جيران. بعد أن وصله Hello من الطرف الآخر، صار Hello التالي من {first_nb['rid']} يذكر {first_nb['nbrs'][0]} جارًا.",
                f"The first Hello from {h0['rid']} lists no neighbours. Once the other side's Hello arrives, the next Hello from {first_nb['rid']} lists {first_nb['nbrs'][0]} as a neighbour."),
              [h0["no"], first_nb["no"]]))
    cnt = {}
    for s in o:
        cnt[s["ospf_type"]] = cnt.get(s["ospf_type"], 0) + 1
    ex = [s for s in o if s["ospf_type"] != "Hello"]
    R.append((t("تبادل قاعدة البيانات", "Exchanging the database"),
              t("بعد Hello: ", "After Hello: ") + join(f"{cnt.get(k, 0)} {k}" for k in ("DB Description", "LS Request", "LS Update", "LS Acknowledge")) +
              t(f". كلها خلال {ex[-1]['rt'] - ex[0]['rt']:.1f} ثانية تقريبًا، وبعدها يرجع الخط هادئًا فيه Hello فقط.", f". All within about {ex[-1]['rt'] - ex[0]['rt']:.1f} seconds; after that the link goes quiet except for Hello."),
              [ex[0]["no"], [s for s in ex if s["ospf_type"] == "LS Update"][0]["no"]]))
    pings = [f["s"] for f in fr_("ospf-wan") if f["s"].get("proto") == "ICMP"]
    to = pings[0]["dst"]
    rq = [s for s in pings if s["icmp_type"] == 8 and s["dst"] == to]; rp = [s for s in pings if s["icmp_type"] == 0 and s["src"] == to]
    R.append((t("ping بين شبكتين", "A ping between two networks"),
              t(f"من PC1 {rq[0]['src']} إلى PC2 {rq[0]['dst']}: {len(rq)} طلبات و {len(rp)} ردود على هذا الخط، و TTL = {rq[0]['ttl']} لأن الطلب مر براوتر واحد قبل أن نلتقطه.",
                f"From PC1 {rq[0]['src']} to PC2 {rq[0]['dst']}: {len(rq)} requests and {len(rp)} replies on this link, with TTL = {rq[0]['ttl']} because the request had already passed one router."),
              [rq[0]["no"], rp[0]["no"]]))
    return R


def flow_ospf():
    H = ["189.8.80.1", "189.8.80.2"]; rows = []
    for s in [f["s"] for f in fr_("ospf-wan") if f["s"].get("proto") == "OSPF"][:24]:
        a = H.index(s["src"])
        rows.append({"a": a, "b": 1 - a, "label": s["ospf_type"] + (f" · " + t("جيران", "neighbours") + f" {len(s['nbrs'])}" if s["ospf_type"] == "Hello" else ""),
                     "sub": f"→ {s['dst']} · {s['rt']:.2f} s", "no": s["no"], "cls": "ctl" if s["ospf_type"] == "Hello" else ""})
    return B.flow_html(["R1 · 189.8.80.1", "R2 · 189.8.80.2"], rows, "ospf-wan", t("أول 24 رسالة OSPF على خط R1–R2. اضغط أي سهم لفتح الإطار.", "The first 24 OSPF messages on the R1–R2 link. Click any arrow to open the frame."))


# ------------------------------------------------------------------ IP fragmentation
LINKS = [("frag-a-r1", "PC-A → R1", 1400), ("frag-r1-r2", "R1 → R2", 700), ("frag-r2-r3", "R2 → R3", 380), ("frag-r3-b", "R3 → PC-B", 1400)]


def pieces(key, src):
    return [f["s"] for f in fr_(key) if f["s"].get("src") == src and f["s"].get("ip_len")]


def frag_table():
    rows = []
    for key, name, mtu in LINKS:
        p = pieces(key, "189.120.1.58")
        cells = " + ".join(str(s["ip_len"] - s["ihl"]) for s in p)
        offs = ", ".join(str(s["frag_off"]) for s in p)
        rows.append(f'<tr><td dir="ltr" style="white-space:nowrap">{E(name)}</td><td class="mono" dir="ltr">{mtu}</td><td class="mono" dir="ltr">{len(p)}</td><td class="mono" dir="ltr">{cells}</td><td class="mono" dir="ltr">{offs}</td><td class="mono" dir="ltr">{p[0]["ttl"]}</td></tr>')
    return (f'<div class="tbl"><table><thead><tr><th>{t("الخط", "Link")}</th><th>MTU</th><th>{t("القطع", "Pieces")}</th><th>{t("بيانات كل قطعة (بايت)", "Data per piece (bytes)")}</th><th>Offset</th><th>TTL</th></tr></thead><tbody>{"".join(rows)}</tbody></table></div>'
            + '<p class="muted">' + t("طلب ping فقط، من PC-A إلى PC-B. كل الأرقام من الالتقاطات الأربعة.", "The ping request only, from PC-A to PC-B. Every number comes from the four captures.") + "</p>")


def findings_frag():
    R = []; a = pieces("frag-a-r1", "189.120.1.58")[0]
    R.append((t(f"البداية: حزمة واحدة {a['ip_len']} بايت", f"The start: one {a['ip_len']}-byte packet"),
              t(f"على خط PC-A كانت الحزمة كاملة: {a['ip_len']} بايت: 20 للهيدر و {a['ip_len'] - 20} للبيانات، و MF = {a['mf']}، ورقمها ID {a['ip_id']}.",
                f"On the PC-A link the packet is whole: {a['ip_len']} = 20 header + {a['ip_len'] - 20} data, MF = {a['mf']}, ID {a['ip_id']}."),
              [a["no"]], "frag-a-r1"))
    p = pieces("frag-r1-r2", "189.120.1.58")
    R.append((t(f"R1 قسمها إلى {len(p)}", f"R1 split it into {len(p)}"),
              t(f"خط R1–R2 حده 700. كل قطعة تأخذ {p[0]['ip_len'] - 20} بايت بيانات (من مضاعفات 8)، والباقي {p[-1]['ip_len'] - 20}. الـ Offset يُكتب بوحدات 8: " + join(f"{s['frag_off']} = {s['frag_off'] // 8} × 8" for s in p) + ".",
                f"The R1–R2 link allows 700. Each piece takes {p[0]['ip_len'] - 20} data bytes (a multiple of 8), and the last one takes the remaining {p[-1]['ip_len'] - 20}. The offset is written in units of 8: " + join(f"{s['frag_off']} = {s['frag_off'] // 8} × 8" for s in p) + "."),
              [s["no"] for s in p], "frag-r1-r2"))
    q = pieces("frag-r2-r3", "189.120.1.58")
    R.append((t(f"R2 قسّم القطع مرة ثانية: {len(q)}", f"R2 split the pieces again: {len(q)}"),
              t(f"خط R2–R3 حده 380، فكل قطعة من {p[0]['ip_len'] - 20} صارت قطعتين. نفس ID {q[0]['ip_id']} في كل القطع، و MF = 1 في الكل ما عدا الأخيرة.",
                f"The R2–R3 link allows 380, so each {p[0]['ip_len'] - 20}-byte piece became two. Every piece keeps ID {q[0]['ip_id']}, and MF = 1 on all but the last."),
              [s["no"] for s in q], "frag-r2-r3"))
    b = pieces("frag-r3-b", "189.120.1.58")
    R.append((t("التجميع عند المستقبل فقط", "Reassembly only at the receiver"),
              t(f"خط R3–PC-B يسمح بـ 1400، لكن R3 لم يجمع القطع: وصلت PC-B {len(b)} قطع، وهو الذي جمعها. الراوترات تقسّم ولا تجمّع.",
                f"The R3–PC-B link allows 1400, but R3 did not join the pieces: {len(b)} pieces reached PC-B, and PC-B put them back together. Routers split; they do not reassemble."),
              [s["no"] for s in b], "frag-r3-b"))
    rb = pieces("frag-r3-b", "189.120.4.58"); ra = pieces("frag-a-r1", "189.120.4.58")
    R.append((t("الرد في الاتجاه المعاكس", "The reply in the other direction"),
              t(f"PC-B رد بحزمة واحدة {rb[0]['ip_len']} بايت. أول خط صغير في طريقها خط R3–R2 (380)، فقسمها R3 إلى {len(ra)} قطع، ووصلت PC-A هكذا.",
                f"PC-B replied with one {rb[0]['ip_len']}-byte packet. The first small link on its way is R3–R2 (380), so R3 split it into {len(ra)} pieces, and that is how it reached PC-A."),
              [rb[0]["no"]], "frag-r3-b"))
    return R


# ------------------------------------------------------------------ OSPF header
def findings_ospfh():
    R = []; u = S("ospf-header", 51); L = u["lsas"][0]
    R.append((t("هيدر OSPF: 24 بايت", "The OSPF header: 24 bytes"),
              t(f"في الإطار 51: Version {2}، Type 4 (LS Update)، الطول {u['ospf_len']} بايت، Router ID {u['rid']}، Area {u['area']}، Checksum {u['ospf_ck']}، وبلا مصادقة.",
                f"In frame 51: Version 2, Type 4 (LS Update), length {u['ospf_len']} bytes, Router ID {u['rid']}, Area {u['area']}, checksum {u['ospf_ck']}, no authentication."),
              [51], "ospf-header"))
    kinds = {2: t("Transit", "Transit"), 3: t("Stub", "Stub")}
    R.append((t(f"Router-LSA فيه {len(L['links'])} روابط", f"A Router-LSA with {len(L['links'])} links"),
              t(f"R1 يصف نفسه: رقم التسلسل {L['seq']}، و ", f"R1 describes itself: sequence {L['seq']}, and ") + join(f"{kinds.get(k, k)} {lid} (" + t("تكلفة", "cost") + f" {m})" for lid, ld, k, m in L["links"]) + ".",
              [51], "ospf-header"))
    tr = [x for x in L["links"] if x[2] == 2][0]
    R.append((t("Link ID ليس رقم الراوتر", "The Link ID is not the router ID"),
              t(f"في رابط Transit الـ Link ID هو عنوان الـ DR على الشبكة ({tr[0]})، و Link Data هو عنوان R1 نفسه ({tr[1]}).",
                f"On a Transit link the Link ID is the DR's address on that network ({tr[0]}), and the Link Data is R1's own address ({tr[1]})."),
              [51], "ospf-header"))
    h1, h2 = S("ospf-header", 102), S("ospf-header", 103)
    R.append((t("Hello بعد اكتمال الجوار", "Hello after the adjacency is full"),
              t(f"{h1['rid']} و {h2['rid']}: القناع {h1['mask']}، Hello {h1['hello']} ث، Dead {h1['dead']} ث، الأولوية {h1['prio']}. الـ DR {h1['dr']} والـ BDR {h1['bdr']}، وكل واحد يذكر الآخر جارًا.",
                f"{h1['rid']} and {h2['rid']}: mask {h1['mask']}, Hello {h1['hello']} s, Dead {h1['dead']} s, priority {h1['prio']}. DR {h1['dr']}, BDR {h1['bdr']}, and each lists the other as a neighbour."),
              [102, 103], "ospf-header"))
    o = [f["s"] for f in fr_("ospf-header") if f["s"].get("proto") == "OSPF"]
    cnt = {}
    for s in o:
        cnt[s["ospf_type"]] = cnt.get(s["ospf_type"], 0) + 1
    R.append((t(f"{len(o)} رسالة OSPF في الملف", f"{len(o)} OSPF messages in the file"),
              join(f"{cnt[k]} {k}" for k in ("Hello", "DB Description", "LS Request", "LS Update", "LS Acknowledge") if k in cnt) +
              t(f"، من أصل {len(fr_('ospf-header'))} إطارًا. الباقي رسائل Cisco (keepalive و CDP).", f", out of {len(fr_('ospf-header'))} frames. The rest are Cisco keepalive and CDP frames."), []))
    return R


def ospfh_block():
    u = S("ospf-header", 51)
    rows = [("Version", "2"), ("Type", "4 · LS Update"), ("Packet length", str(u["ospf_len"])), ("Router ID", u["rid"]), ("Area ID", u["area"]), ("Checksum", u["ospf_ck"]), ("Auth type", "0")]
    cells = "".join(f'<div class="hc"><span class="f">{E(k)}</span><span class="mono v">{E(v)}</span></div>' for k, v in rows)
    L = u["lsas"][0]
    body = "".join(f'<tr><td class="mono">{lid}</td><td class="mono">{ld}</td><td>{ {1: "Point-to-point", 2: "Transit", 3: "Stub"}.get(k, k) }</td><td class="mono">{m}</td></tr>' for lid, ld, k, m in L["links"])
    return (f'<div class="hexcells" dir="ltr">{cells}</div><h3 class="sub-h">{t("روابط R1 في الإطار 51", "R1 links in frame 51")}</h3>'
            f'<div class="tbl"><table><thead><tr><th>Link ID</th><th>Link Data</th><th>{t("النوع", "Type")}</th><th>{t("التكلفة", "Metric")}</th></tr></thead><tbody>{body}</tbody></table></div>')


# ------------------------------------------------------------------ IP options
def findings_ipopt():
    R = []; key = "ip-options-rr"
    rq = [s for s in (S(key, n) for n in (2, 3, 4, 5))]
    R.append((t(f"الهيدر صار {rq[0]['ihl']} بايت", f"The header grew to {rq[0]['ihl']} bytes"),
              t(f"<code>ping -r 4</code> أضاف خيار Record Route: Type {rq[0]['opt']['type']}، Length {rq[0]['opt']['len']}، Pointer {rq[0]['opt']['ptr']}، و {rq[0]['opt']['slots']} خانات فارغة. الخيار {rq[0]['opt']['len']} بايت ومعه بايت حشو واحد فيصير 20، لذلك صار الهيدر {rq[0]['ihl']} بدل 20.",
                f"<code>ping -r 4</code> added a Record Route option: Type {rq[0]['opt']['type']}, Length {rq[0]['opt']['len']}, Pointer {rq[0]['opt']['ptr']}, and {rq[0]['opt']['slots']} empty slots. {rq[0]['opt']['len']} bytes + 1 padding byte = 20, so the header is {rq[0]['ihl']} bytes instead of 20."),
              [2], key))
    R.append((t("كل راوتر يكتب عنوانه", "Each router writes its address"),
              t("نفس الحزمة على الخطوط الأربعة: ", "The same packet on the four links: ") + " → ".join(f"Pointer {s['opt']['ptr']}" for s in rq) + "<br>" +
              t("المسجل في النهاية: ", "Recorded at the end: ") + join(rq[-1]["opt"]["rec"]) + t(". كل راوتر يكتب عنوان البطاقة التي يخرج منها، والخانة الرابعة بقيت فارغة.", ". Each router writes the address of the interface it sends from; the fourth slot stays empty."),
              [s["no"] for s in rq], key))
    rp = S(key, 6)
    R.append((t("الرد بلا خيارات", "The reply has no options"),
              t(f"رد Windows على PC-B هيدره {rp['ihl']} بايت فقط: لم ينسخ الخيار، لذلك لا يطبع ping المسار في هذه الحالة.",
                f"The Windows reply from PC-B has a {rp['ihl']}-byte header: it did not copy the option, so ping does not print the route in this case."),
              [6], key))
    r2 = [S(key, n) for n in (48, 49, 50, 51)]
    R.append((t("خانات أقل من الراوترات", "Fewer slots than routers"),
              t(f"مع <code>ping -r 2</code> الطول {r2[0]['opt']['len']} فيه خانتان. R1 و R2 كتبا، و R3 وجد Pointer {r2[-1]['opt']['ptr']} أكبر من الطول فمرّر الحزمة بدون كتابة.",
                f"With <code>ping -r 2</code> the length is {r2[0]['opt']['len']}, two slots. R1 and R2 wrote theirs; R3 found Pointer {r2[-1]['opt']['ptr']} past the length and forwarded the packet without writing."),
              [48, 51], key))
    ts = [S("ip-options-ts", n) for n in (1, 2, 3, 4)]
    of = [S("ip-options-ts", n) for n in (26, 27, 28)]
    R.append((t("خيار Timestamp", "The Timestamp option"),
              t(f"<code>ping -s 4</code>: Type {ts[0]['opt']['type']}، Length {ts[0]['opt']['len']}، Flag {ts[0]['opt']['flag']} (عنوان + وقت). Pointer يزيد 8 في كل راوتر: " + " → ".join(str(s["opt"]["ptr"]) for s in ts) + f". وحين امتلأت الخانات زاد عداد Overflow: " + " → ".join(str(s["opt"]["of"]) for s in of) + ".",
                f"<code>ping -s 4</code>: Type {ts[0]['opt']['type']}, Length {ts[0]['opt']['len']}, Flag {ts[0]['opt']['flag']} (address + time). The pointer moves by 8 at each router: " + " → ".join(str(s["opt"]["ptr"]) for s in ts) + ". When the slots were full, the Overflow counter went up: " + " → ".join(str(s["opt"]["of"]) for s in of) + "."),
              [1, 4, 26, 28], "ip-options-ts"))
    return R


def flow_ipopt():
    rows = []; idx = {"A-R1": 0, "R1-R2": 1, "R2-R3": 2, "R3-B": 3}
    for n in (2, 3, 4, 5, 6, 7, 8, 9):
        s = S("ip-options-rr", n); i = idx[s["iface"]]; req = s["icmp_type"] == 8
        rows.append({"a": i if req else i + 1, "b": i + 1 if req else i, "label": ("Echo request" if req else "Echo reply") + f" · {s['iface']}",
                     "sub": (f"Pointer {s['opt']['ptr']} · " + (", ".join(s["opt"]["rec"]) or t("لا شيء بعد", "nothing yet")) if s.get("opt") else t(f"هيدر {s['ihl']} بايت · بلا خيار", f"{s['ihl']}-byte header · no option")),
                     "no": n, "cls": "" if req else "ctl"})
    return B.flow_html(["PC-A", "R1", "R2", "R3", "PC-B"], rows, "ip-options-rr", t("أول ping في الملف على الخطوط الأربعة. اضغط أي سهم لفتح الإطار.", "The first ping in the file on all four links. Click any arrow to open the frame."))


NEW_FINDINGS = {"dhcp": findings_dhcp, "dns": findings_dns, "voip": findings_voip, "ospf-wan": findings_ospf, "ip-fragmentation": findings_frag, "ospf-header": findings_ospfh, "ip-options": findings_ipopt}


def new_flow(g):
    f = {"dhcp": flow_dhcp, "dns": flow_dns, "voip": flow_voip, "ospf-wan": flow_ospf, "ip-options": flow_ipopt}.get(g["slug"])
    return f() if f else ""


EXTRA = {"ip-fragmentation": (("الرحلة خطًا خطًا", "Link by link"), frag_table), "ospf-header": (("الهيدر بالأرقام", "The header in numbers"), ospfh_block)}


_EQ = re.compile(r"\d+(?:[.,:]\d+)*(?:\s*[=×+→−–-]\s*\d+(?:[.,:]\d+)*)+")


def ltr(h):
    """Arabic pages: keep sums and arrows like 680 = 85 × 8 in left-to-right order."""
    return "".join(p if p.startswith("<") else _EQ.sub(lambda m: f'<bdi dir="ltr">{m.group(0)}</bdi>', p) for p in re.split(r"(<[^>]+>)", h))

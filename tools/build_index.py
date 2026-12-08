# -*- coding: utf-8 -*-
"""Landing page with scroll storytelling. Lab facts come from tools/story.json (written by build.py from captures)."""
import html, json, os, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import content as CA, content_en as CE
from build import WP, PERSON_LD, LINKS
E = html.escape
st = json.load(open(os.path.join(ROOT, "tools", "story.json")))
(hs1, _), (hs2a, hs2b), (hs3a, hs3b) = st["hs"]
(v1, t1), (v2, t2) = st["iv"]

for LANG in ("en", "ar"):
    T = (lambda ar, en: en) if LANG == "en" else (lambda ar, en: ar)
    G = CE if LANG == "en" else CA
    CH = [
     ("01", T("الأجهزة", "Devices"), T("نبدأ بثلاثة أجهزة افتراضية على VMware: عميل Windows 7، وخادم Windows Server، وعميل ثانٍ لاستقبال البريد.", "We start with three virtual machines on VMware: a Windows 7 client, a Windows Server, and a second client to receive mail."), "fahad-PC · Windows Server · saif-PC"),
     ("02", T("الوصلات", "Links"), T("نضع البطاقات الثلاث على نفس الـ LAN Segment في VMware. لا يوجد راوتر بعد: كل الأجهزة في نفس نطاق البث.", "All three adapters go on the same VMware LAN Segment. No router yet: every machine shares one broadcast domain."), "VMware LAN Segment"),
     ("03", T("عناوين IP", "IP addresses"), T("لكل جهاز عنوان ثابت من النطاق المخصص للطالب في المعمل، من 189.120.0.57 إلى 189.120.0.64.", "Each machine gets a static address from the range assigned in the lab, 189.120.0.57 to 189.120.0.64."), f"A {st['macs']['A']}\nB {st['macs']['B']}"),
     ("04", T("الاختبار الأول", "First test"), T(f"قبل أي ping يسأل الجهاز عن MAC الخادم بـ ARP. بعدها أُرسلت {st['ping']['req']} طلبات ICMP ورجعت {st['ping']['rep']} ردود، كلها بـ TTL {st['ping']['ttl']}.", f"Before any ping, the machine asks for the server's MAC with ARP. Then {st['ping']['req']} ICMP requests go out and {st['ping']['rep']} replies come back, all with TTL {st['ping']['ttl']}."), st["arp"][0] + "\n" + st["arp"][1]),
     ("05", T("الخدمات", "Services"), T("خادم Windows Server 2025 يشغّل FTP عبر IIS على المنفذ 21، وخادم البريد hMailServer بـ SMTP على 587 و POP3 على 110. أما خدمة Telnet فحُذفت من Windows بعد إصدار 2012 R2، لذلك مشروع Telnet استخدم خادمًا افتراضيًا منفصلًا بنفس العنوان.", "Windows Server 2025 runs FTP through IIS on port 21, and hMailServer with SMTP on 587 and POP3 on 110. Telnet Server was removed from Windows after 2012 R2, so the Telnet project used a separate Windows Server 2012 R2 VM at the same address."), "2025      FTP 21 · SMTP 587 · POP3 110\n2012 R2   Telnet 23"),
     ("06", T("تحليل الحزم", "Packet analysis"), T("نفتح Wireshark على الخادم ونقرأ المصافحة الثلاثية لجلسة FTP، ثم نفكك كل إطار بايتًا بايتًا.", "We open Wireshark on the server, read the FTP three-way handshake, then take every frame apart byte by byte."), f"SYN      Seq={hs1}\nSYN-ACK  Seq={hs2a} Ack={hs2b}\nACK      Seq={hs3a} Ack={hs3b}"),
     ("07", T("VLAN والتوجيه", "VLANs and routing"), T(f"في المعمل الثاني نقسم الشبكة بسويتشين وراوتر في GNS3. نفس طلب ping عبر الـ Trunk مرتين: بوسم {v1} و TTL {t1}، ثم بوسم {v2} و TTL {t2}.", f"In the second lab we split the network with two switches and a router in GNS3. The same ping crosses the trunk twice: tag {v1} with TTL {t1}, then tag {v2} with TTL {t2}."), f"VID {v1} · TTL {t1}  →  R  →  VID {v2} · TTL {t2}"),
    ]

    cards = []
    for g in sorted(G.GUIDES, key=lambda g: g["order"]):
        cards.append(f'<a class="card" href="guides/{g["slug"]}/"><div class="card-t"><span class="mono">{g["course"]}</span><span class="mono">{g["order"]:02d}</span></div>'
                     f'<h3>{E(g["title"])}</h3><p>{E(g["summary"])}</p><span class="more">{T("ابدأ المشروع", "Open the project")}</span></a>')

    chaps = "".join(f'<article class="chap" data-stage="{i}"><span class="ck mono">{n}</span><h3>{E(t)}</h3><p>{E(b)}</p><pre class="term mono" dir="ltr">{E(x)}</pre></article>' for i, (n, t, b, x) in enumerate(CH))
    ticker = "".join(f'<div class="sr p-{r["p"]}"><span>{r["no"]}</span><span>{r["t"]:.3f}</span><span>{r["src"]} → {r["dst"]}</span><span>{r["p"]}</span><span>{E(r["i"])}</span></div>' for r in st["ticker"])
    story_json = json.dumps({"macs": st["macs"], "ttl": st["ping"]["ttl"], "iv": st["iv"]})

    PAGE = f"""<!doctype html>
    <html lang="{LANG}" dir="{T("rtl", "ltr")}">
    <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
    <title>Fahad Awad · Fahad Net Lab · {T("منصة مشاريع الشبكات", "Networking projects")}</title>
    <meta name="author" content="Fahad Awad">
    <meta name="description" content="{T("منصة تعليمية تبني الشبكة خطوة بخطوة وتشرح كل حزمة من ملفات التقاط حقيقية. مشاريع COS 370 و COS 372 لفهد عواد.", "A learning platform that builds a network step by step and explains every packet from real captures. COS 370 and COS 372 projects by Fahad Awad.")}">
    <meta property="og:title" content="Fahad Net Lab"><meta property="og:image" content="https://f7-7.github.io/assets/og.png"><meta property="og:image:width" content="1200"><meta property="og:image:height" content="627"><meta property="og:url" content="https://f7-7.github.io/"><meta name="twitter:card" content="summary_large_image"><meta property="og:description" content="{T("نبني الشبكة ونفهم كل حزمة فيها، من ملفات التقاط حقيقية.", "Build the network, then understand every packet in it, from real captures.")}">
    {PERSON_LD}
    <link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='8' fill='%2316233A'/%3E%3Cpath d='M9 22l7-12 7 12' stroke='%23F2B33D' stroke-width='3' fill='none' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E">
    <link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=IBM+Plex+Sans+Arabic:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;700&display=swap">
    <style>
    /* Landing (light). Cream page, navy ink, mustard actions, lavender accent; the capture and the lab drawing sit on dark "screens". */
    :root{{--ink:#F8F5EE;--panel:#FFFFFF;--panel-2:#FBF8F2;--line:#E6DFD0;--fg:#16233A;--fg-2:#3A465C;--muted:#667085;
      --accent:#5B3FE0;--accent-2:#6C4CF1;--data:#0E7C8C;--warm:#F2B33D;--ok:#0F7A52;
      --screen:#0F1730;--screen-2:#141E3B;--screen-line:#24304F;--s-fg:#E3E8F5;--s-fg2:#B6BFD6;--s-mut:#7F8AA8;--s-ac:#9C8CFF;--s-data:#45D2EC;
      --f-ui:"IBM Plex Sans Arabic","Segoe UI",Tahoma,sans-serif;--f-mono:"JetBrains Mono",ui-monospace,Consolas,monospace;
      --ez:cubic-bezier(.22,1,.36,1);--gutter:clamp(16px,4vw,48px);color-scheme:light}}
    *{{box-sizing:border-box}}
    body{{margin:0;background:var(--ink);color:var(--fg);font-family:var(--f-ui);font-size:17px;line-height:1.75;overflow-x:hidden;-webkit-font-smoothing:antialiased}}
    ::selection{{background:var(--warm);color:var(--fg)}}
    a{{color:inherit;text-decoration:none}}
    h1,h2,h3{{margin:0;line-height:1.2;text-wrap:balance}}
    p{{margin:0}}
    .mono{{font-family:var(--f-mono)}}
    :focus-visible{{outline:2px solid var(--accent);outline-offset:3px;border-radius:6px}}
    .wrap{{max-width:1240px;margin:0 auto;padding-inline:var(--gutter)}}
    .top{{position:fixed;top:0;inset-inline:0;z-index:20;padding-top:env(safe-area-inset-top,0px);transition:background .3s,border-color .3s;border-bottom:1px solid transparent}}
    .top.solid{{background:rgba(248,245,238,.86);backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);border-bottom-color:var(--line)}}
    .top-in{{display:flex;align-items:center;gap:22px;height:64px}}
    .brand{{display:flex;align-items:center;gap:10px;font-weight:700;color:var(--fg)}}
    .logo{{width:28px;height:28px;border-radius:9px;background:var(--fg);position:relative;flex:none}}
    .logo::after{{content:"";position:absolute;inset:8px 7px 7px;border:2px solid var(--warm);border-top:0;border-inline-end:0;transform:rotate(-45deg) translate(1px,-2px);border-radius:1px}}
    .nav{{display:flex;gap:4px;margin-inline-start:auto;font-size:14.5px}}
    .nav a{{color:var(--muted);padding:7px 13px;border-radius:999px}}
    .nav a.lng{{color:var(--fg);border:1px solid var(--line);font-weight:600;background:var(--panel)}}
    .nav a:hover{{color:var(--fg);background:var(--panel)}}
    .btn{{display:inline-flex;align-items:center;gap:10px;font-weight:700;font-size:15px;border-radius:999px;padding:12px 22px;background:var(--warm);color:var(--fg);transition:transform .35s var(--ez),box-shadow .3s,background .25s}}
    .btn:hover{{transform:translateY(-2px);box-shadow:0 14px 30px -14px rgba(242,179,61,.9)}}
    .btn .ar{{width:30px;height:30px;border-radius:50%;display:grid;place-items:center;background:var(--fg);color:var(--warm);margin-inline-end:-10px;font-size:14px}}
    .btn.ghost{{background:var(--panel);color:var(--fg);border:1px solid var(--line)}}
    .btn.ghost:hover{{box-shadow:0 10px 24px -16px rgba(22,35,58,.5)}}
    @media (max-width:760px){{.nav a.h{{display:none}}}}

    .byline{{margin:0;display:inline-flex;align-items:center;gap:10px;color:var(--muted);font-size:13px;letter-spacing:.06em;border:1px solid var(--line);background:var(--panel);border-radius:999px;padding:6px 14px}}
    .byline::before{{content:"";width:7px;height:7px;border-radius:50%;background:var(--ok);box-shadow:0 0 0 4px rgba(15,122,82,.14)}}
    .hero{{position:relative;padding:140px 0 70px;overflow:hidden}}
    .hero::before{{content:"";position:absolute;inset:-20% -10% auto;height:110%;background:radial-gradient(38% 45% at 75% 22%,rgba(242,179,61,.20),transparent 70%),radial-gradient(30% 40% at 20% 35%,rgba(108,76,241,.10),transparent 70%);pointer-events:none}}
    .hero-g{{position:relative;display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:28px 56px;align-items:center}}
    .hero-t{{display:grid;gap:24px;justify-items:start;min-width:0}}
    .hero .facts{{grid-column:1/-1}}
    .shark{{min-width:0;border:1px solid var(--screen-line);border-radius:16px;background:var(--screen);box-shadow:0 50px 90px -40px rgba(22,35,58,.55),0 0 0 6px rgba(255,255,255,.7);transform:perspective(1200px) rotateY(-7deg) rotateX(4deg);overflow:hidden;color:var(--s-fg2)}}
    html[dir="rtl"] .shark{{transform:perspective(1200px) rotateY(7deg) rotateX(4deg)}}
    .shark-h{{display:flex;align-items:center;gap:6px;padding:10px 12px;border-bottom:1px solid var(--screen-line);direction:ltr}}
    .shark-h i{{width:10px;height:10px;border-radius:50%;background:#33405F}}
    .shark-h i:nth-child(1){{background:#F26B5B}}.shark-h i:nth-child(2){{background:var(--warm)}}.shark-h i:nth-child(3){{background:#4FD39A}}
    .shark-h span{{margin-left:10px;font-size:12px;color:var(--s-mut)}}
    .shark-c{{font-size:11.5px;height:300px;overflow:hidden;position:relative}}
    .sr-h,.sr{{display:grid;grid-template-columns:34px 52px 200px 44px minmax(0,1fr);gap:8px;padding:5px 12px;white-space:nowrap}}
    .sr-h{{color:var(--s-mut);border-bottom:1px solid var(--screen-line);background:var(--screen-2);position:relative;z-index:2}}
    .sr span{{overflow:hidden;text-overflow:ellipsis}}
    .sr{{color:var(--s-fg2);border-bottom:1px solid rgba(36,48,79,.6)}}
    .sr.p-FTP span:nth-child(4){{color:var(--s-data)}}
    .sr.p-TCP span:nth-child(4){{color:var(--s-ac)}}
    .sr.on{{background:rgba(156,140,255,.16);color:#fff}}
    .sr-b{{animation:roll 24s linear infinite}}
    @keyframes roll{{0%,8%{{transform:translateY(0)}}100%{{transform:translateY(-50%)}}}}
    @media (max-width:900px){{.hero-g{{grid-template-columns:minmax(0,1fr)}}.shark,html[dir="rtl"] .shark{{transform:none}}}}
    .pill{{display:inline-flex;gap:8px;align-items:center;font-size:13px;color:var(--fg-2);border:1px solid var(--line);border-radius:999px;padding:5px 12px;background:var(--panel)}}
    .pill i{{width:7px;height:7px;border-radius:50%;background:var(--ok)}}
    .hero h1{{font-size:clamp(2.5rem,5.6vw,4.4rem);font-weight:700;letter-spacing:-.03em;line-height:1.06;max-width:15ch;color:var(--fg)}}
    html[dir="rtl"] .hero h1{{letter-spacing:0;line-height:1.3}}
    .hero h1 em{{font-style:normal;color:var(--accent-2)}}
    .hero p.l{{font-size:clamp(1.05rem,1.5vw,1.2rem);color:var(--fg-2);max-width:54ch}}
    .row{{display:flex;flex-wrap:wrap;gap:12px}}
    .facts{{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:0;border-top:1px solid var(--line);border-bottom:1px solid var(--line);margin-top:40px;width:100%}}
    .facts div{{padding:20px 22px;display:grid;gap:4px}}
    .facts div+div{{border-inline-start:1px solid var(--line)}}
    .facts b{{text-align:start;font-family:var(--f-mono);font-size:clamp(1.6rem,2.6vw,2.2rem);font-weight:500;color:var(--fg);letter-spacing:-.02em}}
    .facts span{{font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.12em}}
    @media (max-width:700px){{.facts{{grid-template-columns:repeat(2,minmax(0,1fr))}}.facts div:nth-child(3){{border-inline-start:0}}.facts div:nth-child(n+3){{border-top:1px solid var(--line)}}}}

    /* story */
    .story{{position:relative}}
    .story-g{{display:grid;grid-template-columns:minmax(0,.9fr) minmax(0,1.1fr);gap:48px}}
    .chaps{{padding-block:10vh 30vh}}
    .chap{{min-height:72vh;display:grid;align-content:center;gap:12px;opacity:.3;transition:opacity .5s,transform .6s var(--ez);transform:translateY(10px)}}
    .chap.on{{opacity:1;transform:none}}
    .chap .ck{{font-size:12.5px;color:var(--accent);letter-spacing:.15em}}
    .chap h3{{font-size:clamp(1.7rem,2.8vw,2.4rem);font-weight:700;letter-spacing:-.02em}}
    html[dir="rtl"] .chap h3{{letter-spacing:0}}
    .chap p{{color:var(--fg-2);max-width:46ch}}
    .term{{margin:6px 0 0;padding:12px 14px;border:1px solid var(--screen-line);border-radius:10px;background:var(--screen);font-size:12.5px;color:var(--s-data);white-space:pre-wrap;overflow-wrap:anywhere;text-align:left;max-width:100%}}
    .stage{{position:sticky;top:76px;height:calc(100vh - 92px);height:calc(100svh - 92px);background:var(--screen);border-radius:22px;border:1px solid var(--screen-line);box-shadow:0 40px 80px -46px rgba(22,35,58,.6),0 0 0 6px rgba(255,255,255,.7);overflow:hidden}}
    #net{{width:100%;height:100%;display:block;direction:ltr}}
    .prog{{position:absolute;bottom:22px;inset-inline:10%;display:flex;gap:6px}}
    .prog i{{flex:1;height:3px;border-radius:3px;background:var(--screen-line);overflow:hidden;position:relative}}
    .prog i b{{position:absolute;inset:0;background:linear-gradient(90deg,var(--warm),var(--s-ac));transform:scaleX(0);transform-origin:right;transition:transform .4s}}
    .prog i.on b{{transform:scaleX(1)}}
    @media (max-width:900px){{
      .story-g{{display:flex;flex-direction:column}}
      .stage{{order:-1;top:72px;height:44vh;height:44svh;z-index:2;border-radius:18px}}
      .chaps{{padding-top:0}}
      .chap{{min-height:70vh}}
      .prog{{display:none}}
    }}

    .sec{{padding-block:clamp(70px,10vw,120px)}}
    .sec-h{{display:flex;align-items:end;justify-content:space-between;flex-wrap:wrap;gap:16px;margin-bottom:28px}}
    .sec-h>div{{display:grid;gap:10px;max-width:640px}}
    .eyb{{font-family:var(--f-mono);font-size:12.5px;letter-spacing:.16em;color:var(--accent)}}
    .sec-h h2{{font-size:clamp(2rem,3.8vw,3rem);font-weight:700;letter-spacing:-.03em}}
    html[dir="rtl"] .sec-h h2{{letter-spacing:0}}
    .sec-h p{{color:var(--fg-2)}}
    .cards{{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:16px}}
    @media (max-width:980px){{.cards{{grid-template-columns:repeat(2,minmax(0,1fr))}}}}
    @media (max-width:600px){{.cards{{grid-template-columns:minmax(0,1fr)}}}}
    .card{{display:grid;grid-template-rows:auto auto 1fr auto;gap:10px;padding:22px;border:1px solid var(--line);border-radius:18px;background:var(--panel);box-shadow:0 1px 2px rgba(22,35,58,.04),0 10px 30px -22px rgba(22,35,58,.35);transition:border-color .25s,transform .45s var(--ez),box-shadow .3s}}
    .card:hover{{border-color:var(--accent-2);transform:translateY(-4px);box-shadow:0 22px 40px -24px rgba(91,63,224,.45)}}
    .btn:active{{transform:scale(.97);transition-duration:.16s}}
    .card:active{{transform:scale(.985);transition-duration:.16s}}
    @media (hover:none){{.btn:hover,.card:hover{{transform:none}}}}
    .card-t{{display:flex;justify-content:space-between;align-items:center;font-size:12.5px;color:var(--muted)}}
    .card-t .mono:first-child{{background:var(--panel-2);border:1px solid var(--line);border-radius:999px;padding:2px 10px}}
    .card-t .mono:last-child{{font-size:30px;font-weight:500;color:var(--accent-2);opacity:.35;line-height:1;transition:opacity .3s}}
    .card:hover .card-t .mono:last-child{{opacity:1}}
    .st{{display:inline-flex;align-items:center;gap:6px}}
    .st i{{width:7px;height:7px;border-radius:50%;background:var(--muted)}}
    .st-data i{{background:var(--ok)}}.st-theory i{{background:var(--accent)}}.st-pending i{{background:var(--warm)}}
    .card h3{{font-size:1.18rem;letter-spacing:-.01em}}
    .card p{{font-size:14.5px;color:var(--fg-2);line-height:1.7}}
    .more{{font-size:13.5px;color:var(--fg);font-weight:700;display:inline-flex;align-items:center;gap:8px}}
    .more::after{{content:"→";color:var(--warm);transition:transform .35s var(--ez)}}
    html[dir="rtl"] .more::after{{content:"←"}}
    .card:hover .more::after{{transform:translateX(4px)}}
    html[dir="rtl"] .card:hover .more::after{{transform:translateX(-4px)}}
    .method{{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:14px}}
    .method div{{border:1px solid var(--line);border-radius:16px;padding:20px;background:var(--panel);display:grid;gap:8px}}
    .method b{{font-size:1.05rem}}
    .method p{{font-size:14.5px;color:var(--fg-2)}}
    .method .k{{font-family:var(--f-mono);font-size:12px}}
    .k.ok{{color:var(--ok)}}.k.ac{{color:var(--accent)}}.k.wm{{color:var(--warm)}}
    @media (max-width:860px){{.method{{grid-template-columns:minmax(0,1fr)}}}}
    .foot{{border-top:1px solid var(--line);padding-block:30px;color:var(--muted);font-size:14px}}
    .foot .wrap{{display:flex;flex-wrap:wrap;justify-content:space-between;gap:12px}}
    .foot a{{color:var(--fg)}}
    @media (prefers-reduced-motion:no-preference){{
      .hero-t>*,.shark,.facts{{animation:up .9s var(--ez) both}}
      .hero-t>*:nth-child(2){{animation-delay:.08s}}.hero-t>*:nth-child(3){{animation-delay:.18s}}.hero-t>*:nth-child(4){{animation-delay:.28s}}
      .shark{{animation-delay:.2s}}.facts{{animation-delay:.4s}}
    }}
    @keyframes up{{from{{opacity:0;translate:0 22px}}to{{opacity:1;translate:0 0}}}}
    @media (prefers-reduced-motion:reduce){{*{{transition:none!important;animation:none!important}}.chap{{opacity:1}}}}
    </style>
    </head>
    <body>
    <header class="top" id="top"><div class="wrap top-in">
    <a class="brand" href="./"><span class="logo" aria-hidden="true"></span>Fahad Net Lab</a>
    <nav class="nav" aria-label="{T("الرئيسية", "Main")}"><a class="h" href="#story">{T("الشبكة", "The network")}</a><a class="h" href="#projects">{T("المشاريع", "Projects")}</a><a class="lng" href="{T("../", "ar/")}" lang="{T("en", "ar")}">{T("English", "العربية")}</a></nav>
    </div></header>

    <main>
    <section class="hero"><div class="wrap hero-g"><div class="hero-t">
    <p class="byline mono" dir="ltr">Fahad Awad · King Saud University</p>
    <h1>{T("نبني الشبكة، <em>ثم نقرأ كل حزمة فيها.</em>", "Build the network. <em>Then read every packet in it.</em>")}</h1>
    <p class="l">{T("ستة عشر مشروعًا في بروتوكولات الشبكات ومحاكاتها. كل مشروع يبدأ من الصفر: البرامج، والإعداد، والأوامر، ثم نفتح الحزم في Wireshark ونقرأها.", "Sixteen projects in network protocols and simulation. Each one starts from zero: the software, the setup, the commands, then we open the packets in Wireshark and read them.")}</p>
    <div class="row"><a class="btn" href="#story">{T("شاهد الشبكة تُبنى", "Watch it being built")}<span class="ar" aria-hidden="true">{T("↓", "↓")}</span></a><a class="btn ghost" href="#projects">{T("المشاريع", "Projects")}</a></div>
    </div>
    <div class="shark" aria-hidden="true"><div class="shark-h"><i></i><i></i><i></i><span class="mono">ftp.pcapng — Wireshark</span></div><div class="shark-c mono" dir="ltr"><div class="sr-h"><span>No.</span><span>Time</span><span>Source → Destination</span><span>Proto</span><span>Info</span></div><div class="sr-b">{ticker}{ticker}</div></div></div>
    <div class="facts"><div><b>{len(G.GUIDES)}</b><span>{T("مشروعًا", "projects")}</span></div><div><b>15</b><span>{T("بروتوكولًا", "protocols")}</span></div><div><b>{st['ping']['rep']}/{st['ping']['req']}</b><span>{T("ردود ping", "ping replies")}</span></div><div><b dir="ltr">{t1} → {t2}</b><span>{T("TTL عبر الراوتر", "TTL across the router")}</span></div></div>
    </div></section>

    <section class="story" id="story" aria-label="{T("بناء الشبكة خطوة بخطوة", "Building the network step by step")}"><div class="wrap story-g">
    <div class="chaps">{chaps}</div>
    <div class="stage" aria-hidden="true"><canvas id="net"></canvas><div class="prog">{''.join('<i><b></b></i>' for _ in CH)}</div></div>
    </div></section>

    <section class="sec" id="projects"><div class="wrap">
    <div class="sec-h"><div><span class="eyb">PROJECTS</span><h2>{T("المشاريع", "Projects")}</h2><p>{T("اختر مشروعًا وامشِ معه خطوة بخطوة.", "Pick a project and follow it step by step.")}</p></div></div>
    <div class="cards">{''.join(cards)}</div>
    </div></section>

    </main>
    <footer class="foot"><div class="wrap"><span>© 2026 {T("فهد عواد", "Fahad Awad")} · Fahad Net Lab · {LINKS}</span><span>{T("جامعة الملك سعود · كلية علوم الحاسب التطبيقية", "King Saud University · College of Applied Computer Science")}</span></div></footer>

    <script>
    (function(){{
    const D = {story_json};
    const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
    const top = document.getElementById('top');
    addEventListener('scroll', () => top.classList.toggle('solid', scrollY > 30), {{passive:true}});

    const cv = document.getElementById('net'), ctx = cv.getContext('2d');
    const chaps = [...document.querySelectorAll('.chap')], bars = [...document.querySelectorAll('.prog i')];
    let stage = 0, shown = 0, w = 0, h = 0;
    const C = {{fg:'#EDEEF7', mut:'#7F85A6', line:'#2A2F48', ac:'#8C8CFF', data:'#45D2EC', warm:'#F2B65A', ok:'#4FD39A', panel:'#141726'}};
    // scene 1: the VMware lab (stages 0-5). scene 2: the GNS3 lab (stage 6). Never both at once.
    const N = {{
      A: {{x:.18, y:.42, k:'pc',     t:'fahad-PC', ip:'189.120.0.57', mac:D.macs.A}},
      B: {{x:.50, y:.42, k:'server', t:'Server',   ip:'189.120.0.58', mac:D.macs.B}},
      C: {{x:.82, y:.42, k:'pc',     t:'saif-PC',  ip:'189.120.0.59', mac:''}},
      R: {{x:.50, y:.10, k:'router', t:'R1',   ip:'.0.1 · .1.1', g:2}},
      S1:{{x:.27, y:.47, k:'switch', t:'ESW1', ip:'', g:2}},
      S2:{{x:.73, y:.47, k:'switch', t:'ESW2', ip:'', g:2}},
      V1:{{x:.14, y:.84, k:'pc', t:'PC A · VLAN 10', ip:'189.120.0.61', g:2}},
      V2:{{x:.86, y:.84, k:'pc', t:'PC B · VLAN 20', ip:'189.120.1.61', g:2}}
    }};
    const LINKS1 = [['A','B'],['B','C']], LINKS2 = [['R','S1',1],['S1','S2',1],['S1','V1'],['S2','V2']];
    function size(){{ const d = Math.min(2, devicePixelRatio||1); w = cv.clientWidth; h = cv.clientHeight; cv.width = w*d; cv.height = h*d; ctx.setTransform(d,0,0,d,0,0); }}
    const P = id => {{ const m = Math.min(40, w*.08), top = 36, bot = w < 700 ? 40 : 70; return {{x: m + N[id].x*(w-2*m), y: top + N[id].y*(h-top-bot)}}; }};
    const clamp = (v,a,b) => Math.max(a, Math.min(b, v)), win = (v,a,b) => clamp((v-a)/(b-a),0,1);
    const T_TEL = 'Telnet 23 · separate Server 2012 R2 VM';
const only = (v,k) => clamp(1 - Math.abs(v-k)*2.4, 0, 1);   // visible only around stage k
    function rr(x,y,W,H,r){{ ctx.beginPath(); ctx.roundRect ? ctx.roundRect(x,y,W,H,r) : ctx.rect(x,y,W,H); }}
    function glyph(k,x,y,s,a,lit){{
      ctx.save(); ctx.globalAlpha=a; ctx.translate(x,y); ctx.lineWidth=1.6; ctx.strokeStyle = lit ? C.ac : '#3B4166'; ctx.fillStyle=C.panel;
      if(k==='pc'){{ rr(-s*.8,-s*.6,s*1.6,s*1.0,4); ctx.fill(); ctx.stroke(); ctx.beginPath(); ctx.moveTo(-s*.95,s*.6); ctx.lineTo(s*.95,s*.6); ctx.stroke(); }}
      else if(k==='server'){{ rr(-s*.55,-s*.85,s*1.1,s*1.7,4); ctx.fill(); ctx.stroke(); for(let i=0;i<3;i++){{ ctx.beginPath(); ctx.moveTo(-s*.3,-s*.4+i*s*.4); ctx.lineTo(s*.15,-s*.4+i*s*.4); ctx.stroke(); ctx.fillStyle= lit?C.data:'#3B4166'; ctx.beginPath(); ctx.arc(s*.32,-s*.4+i*s*.4,2.2,0,7); ctx.fill(); ctx.fillStyle=C.panel; }} }}
      else if(k==='switch'){{ rr(-s*1.1,-s*.35,s*2.2,s*.7,5); ctx.fill(); ctx.stroke(); for(let i=0;i<5;i++){{ ctx.fillStyle = lit && i%2===0 ? C.data : '#2A2F48'; ctx.fillRect(-s*.8+i*s*.36,-s*.09,s*.2,s*.18); }} }}
      else {{ ctx.beginPath(); ctx.ellipse(0,s*.2,s*.9,s*.3,0,0,7); ctx.fill(); ctx.stroke(); ctx.fillRect(-s*.9,-s*.2,s*1.8,s*.4); ctx.beginPath(); ctx.ellipse(0,-s*.2,s*.9,s*.3,0,0,7); ctx.fill(); ctx.stroke(); }}
      ctx.restore();
    }}
    function text(t,x,y,col,font,a){{ if(a<=0) return; ctx.save(); ctx.globalAlpha=a; ctx.fillStyle=col; ctx.font=font; ctx.textAlign='center'; ctx.fillText(t,x,y); ctx.restore(); }}
    function pill(t,x,y,col,a){{ if(a<=0) return; ctx.save(); ctx.globalAlpha=a; ctx.font='600 11px "JetBrains Mono",monospace'; const tw=ctx.measureText(t).width+16; x = clamp(x, tw/2+4, w-tw/2-4); ctx.fillStyle='rgba(8,9,15,.92)'; ctx.strokeStyle=col; rr(x-tw/2,y-11,tw,22,11); ctx.fill(); ctx.stroke(); ctx.fillStyle=col; ctx.textAlign='center'; ctx.fillText(t,x,y+4); ctx.restore(); }}
    function along(a,b,k){{ const p=P(a), q=P(b); return {{x:p.x+(q.x-p.x)*k, y:p.y+(q.y-p.y)*k}}; }}
    function dot(q,col,a){{ ctx.save(); ctx.globalAlpha=a; ctx.fillStyle=col; ctx.shadowColor=col; ctx.shadowBlur=14; ctx.beginPath(); ctx.arc(q.x,q.y,5,0,7); ctx.fill(); ctx.restore(); }}

    function draw(time){{
      const s = shown, sz = clamp(Math.min(w,h)*.05, 14, 26), small = w < 520;
      const L1 = 1 - win(s,5.3,5.8), L2 = win(s,5.6,6);
      ctx.clearRect(0,0,w,h);
      ctx.fillStyle='rgba(127,133,166,.12)';
      for(let x=20;x<w;x+=24) for(let y=24;y<h-30;y+=24) ctx.fillRect(x,y,1.2,1.2);
      const mono = px => px+'px "JetBrains Mono",monospace';

      if(L1>0){{
        const a = P('A'), b = P('B'), above = a.y - sz*2.4;
        // links grow at stage 1
        const lk = win(s,.6,1.3);
        LINKS1.forEach(([x,y]) => {{ if(lk<=0) return; const p=P(x), q=along(x,y,lk); ctx.save(); ctx.globalAlpha=.8*L1; ctx.strokeStyle=C.ac; ctx.lineWidth=2; ctx.shadowColor=C.ac; ctx.shadowBlur=8; ctx.beginPath(); ctx.moveTo(p.x,p.y); ctx.lineTo(q.x,q.y); ctx.stroke(); ctx.restore(); }});
        // one overlay at a time, each in the band above the line
        text('VMware LAN Segment', b.x, above, C.mut, mono(11), only(s,1)*L1);
        const te = only(s,3)*L1;
        if(te>0){{
          const ph = reduce ? .6 : (time/2400)%1;
          if(ph<.3){{ ctx.save(); ctx.globalAlpha=te*(1-ph/.3); ctx.strokeStyle=C.warm; ctx.beginPath(); ctx.arc(a.x,a.y,sz+ph*sz*6,0,7); ctx.stroke(); ctx.restore(); pill('ARP · who has .58?', (a.x+b.x)/2, above, C.warm, te); }}
          else {{ const k=(ph-.3)/.7, go=k<.5; dot(go ? along('A','B',k*2) : along('B','A',(k-.5)*2), C.data, te); pill(go ? 'ICMP echo request' : 'echo reply · TTL '+D.ttl, (a.x+b.x)/2, above, C.data, te); }}
        }}
        const sv = only(s,4)*L1;
        if(sv>0){{ const t=['FTP 21','SMTP 587','POP3 110'], gap = Math.min(92, w*.25), py = above - (small ? 6 : 0);
          t.forEach((x,i)=>{{ const px = b.x + (i-1)*gap; ctx.save(); ctx.globalAlpha=sv*.6; ctx.strokeStyle=C.ok; ctx.setLineDash([3,4]); ctx.beginPath(); ctx.moveTo(b.x, b.y-sz*.9); ctx.lineTo(px, py+11); ctx.stroke(); ctx.restore(); pill(x, px, py, C.ok, sv); }});
          text(T_TEL, b.x, b.y + sz*1.5 + 46, C.warm, mono(small?10:11), sv); }}
        const pa = only(s,5)*L1;
        if(pa>0){{ const y0 = a.y + sz*1.5 + 46; ['SYN  →','←  SYN-ACK','ACK  →'].forEach((t,i)=>{{ const y=y0+i*28, k = reduce ? 1 : clamp(((time/900)%4) - i, 0, 1); ctx.save(); ctx.globalAlpha=pa; ctx.strokeStyle= i===1?C.data:C.ac; ctx.setLineDash([4,4]); ctx.beginPath(); const fx = i===1 ? b.x : a.x, tx = i===1 ? a.x : b.x; ctx.moveTo(fx,y); ctx.lineTo(fx+(tx-fx)*k,y); ctx.stroke(); ctx.restore(); text(t,(a.x+b.x)/2,y-7,C.fg,'600 '+mono(11),pa*(k>0?1:.3)); }}); }}
        // nodes
        ['A','B','C'].forEach(id => {{
          const n=N[id], p=P(id), na = (id==='A'? win(s,-.2,.3) : id==='B'? win(s,0,.5) : win(s,.2,.7)) * L1;
          if(na<=0) return;
          glyph(n.k,p.x,p.y-(1-na)*18,sz,na, s>=1.5);
          text(n.t,p.x,p.y+sz*1.5,C.fg,'600 12px "IBM Plex Sans Arabic",sans-serif',na);
          text(n.ip,p.x,p.y+sz*1.5+16,C.data,mono(small?10:11),na*win(s,1.6,2.2));
          if(n.mac && !small) text(n.mac,p.x,p.y+sz*1.5+31,C.mut,mono(10),na*only(s,2));
        }});
      }}

      if(L2>0){{
        const zone = (a,b,col) => {{ const p=P(a), q=P(b), cx=(p.x+q.x)/2, cy=(p.y+q.y)/2, r=Math.hypot(p.x-q.x,p.y-q.y)/2+sz*2; const g=ctx.createRadialGradient(cx,cy,r*.2,cx,cy,r); g.addColorStop(0,col+(.16*L2)+')'); g.addColorStop(1,col+'0)'); ctx.fillStyle=g; ctx.beginPath(); ctx.arc(cx,cy,r,0,7); ctx.fill(); }};
        zone('S1','V1','rgba(140,140,255,'); zone('S2','V2','rgba(242,182,90,');
        LINKS2.forEach(([a,b,tr]) => {{ const p=P(a), q=along(a,b,L2); ctx.save(); ctx.globalAlpha=L2; ctx.strokeStyle= tr? C.data : 'rgba(69,210,236,.5)'; ctx.lineWidth= tr?2.6:1.6; ctx.beginPath(); ctx.moveTo(p.x,p.y); ctx.lineTo(q.x,q.y); ctx.stroke(); ctx.restore(); }});
        ['R','S1','S2','V1','V2'].forEach(id => {{
          const n=N[id], p=P(id);
          glyph(n.k,p.x,p.y,sz,L2,true);
          const below = n.k==='switch' ? sz*1.3 : sz*1.5, side = id==='R', tx = side ? p.x + sz*1.4 + 44 : p.x, ty = side ? p.y - 4 : p.y+below;
          text(n.t,tx,ty,C.fg,'600 12px "IBM Plex Sans Arabic",sans-serif',L2);
          if(n.ip) text(n.ip,tx,ty+16,C.data,mono(small?10:11),L2);
        }});
        if(L2>=1){{ const ph = reduce ? .3 : (time/3200)%1; const path=[['V1','S1'],['S1','R'],['R','S1'],['S1','S2'],['S2','V2']]; const seg=Math.min(4,Math.floor(ph*5)), k=ph*5-seg; const q=along(path[seg][0],path[seg][1],k); const v = seg<2 ? 0 : 1, col = v ? C.warm : C.ac;
          dot(q,col,1); const r=P('R'); pill('VID '+D.iv[v][0]+' · TTL '+D.iv[v][1], r.x, (r.y+P('S1').y)/2 + 6, col, 1); }}
      }}
    }}
    function loop(t){{ shown += (stage - shown) * (reduce ? 1 : .06); draw(t); requestAnimationFrame(loop); }}
    size(); addEventListener('resize', size);
    if('IntersectionObserver' in window){{
      const io = new IntersectionObserver(es => es.forEach(e => {{ if(e.isIntersecting){{ stage = +e.target.dataset.stage; chaps.forEach(c => c.classList.toggle('on', c===e.target)); bars.forEach((b,i)=>b.classList.toggle('on', i<=stage)); }} }}), {{rootMargin: matchMedia('(max-width:900px)').matches ? '-62% 0px -28% 0px' : '-45% 0px -45% 0px'}});
      chaps.forEach(c => io.observe(c));
      chaps[0].classList.add('on'); bars[0].classList.add('on');
    }} else {{ chaps.forEach(c=>c.classList.add('on')); bars.forEach(b=>b.classList.add('on')); }}
    requestAnimationFrame(loop);
    }})();
    </script>
    </body></html>"""
    out = ROOT if LANG == "en" else os.path.join(ROOT, "ar")
    os.makedirs(out, exist_ok=True)
    open(os.path.join(out, "index.html"), "w").write(PAGE.replace('href="guides/', 'href="guides/'))
print("index.html written")

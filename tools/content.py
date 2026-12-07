# -*- coding: utf-8 -*-
"""Guide content. Rules: every numeric fact about the lab comes from a capture (computed in build.py)
or is quoted from the student's report and labelled as such. Commands are reproduction steps, marked
as examples where the files do not say exactly what was typed."""

L = {  # official links, checked October 2026
    "wireshark": ("Wireshark", "https://www.wireshark.org/download.html"),
    "vmware": ("VMware Workstation Pro", "https://www.vmware.com/products/desktop-hypervisor/workstation-and-fusion"),
    "broadcom": ("بوابة دعم Broadcom (التحميل)", "https://support.broadcom.com/"),
    "ws2025": ("Windows Server 2025 (نسخة تقييم)", "https://www.microsoft.com/en-us/evalcenter/evaluate-windows-server-2025"),
    "win11": ("Windows 11 Enterprise (نسخة تقييم)", "https://www.microsoft.com/en-us/evalcenter/evaluate-windows-11-enterprise"),
    "hmail": ("hMailServer", "https://www.hmailserver.com/download"),
    "hmail_gh": ("hMailServer على GitHub", "https://github.com/hmailserver/hmailserver"),
    "tbird": ("Mozilla Thunderbird", "https://www.thunderbird.net/"),
    "gns3": ("GNS3", "https://www.gns3.com/software/download"),
    "gns3doc": ("دليل تثبيت GNS3 على Windows", "https://docs.gns3.com/docs/getting-started/installation/windows"),
    "cml": ("Cisco Modeling Labs", "https://www.cisco.com/c/en/us/products/cloud-systems-management/modeling-labs/index.html"),
    "ms_telnet": ("أمر telnet في Windows", "https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/telnet"),
    "ms_ftp": ("خادم FTP في IIS", "https://learn.microsoft.com/en-us/iis/configuration/system.applicationhost/sites/site/ftpserver/"),
    "ms_tnap": ("MS-TNAP: مصادقة NTLM داخل Telnet", "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tnap/"),
    "ws_filters": ("فلاتر العرض في Wireshark", "https://www.wireshark.org/docs/wsug_html_chunked/ChWorkBuildDisplayFilterSection.html"),
}
RFC = lambda n, t: (f"RFC {n} · {t}", f"https://www.rfc-editor.org/rfc/rfc{n}")

COMMON_ERRORS = [
    ("ping بين الجهازين يفشل", "الجهازان على شبكتين مختلفتين في VMware، أو جدار الحماية في Windows يمنع ICMP.",
     "تأكد أن بطاقة الشبكة في الجهازين على نفس الشبكة (VMnet نفسها)، وفعّل قاعدة <code>File and Printer Sharing (Echo Request - ICMPv4-In)</code>."),
    ("Wireshark لا يعرض أي حزم", "اخترت بطاقة شبكة غير التي يمر عليها الاتصال.",
     "من شاشة البداية اختر البطاقة التي يتحرك مؤشر نشاطها أثناء الاتصال، ثم ابدأ الالتقاط قبل تنفيذ التجربة."),
]

GUIDES = [
# ---------------------------------------------------------------- FTP
{
 "slug": "ftp", "course": "COS 370", "order": 1, "cap": "ftp", "status": "capture",
 "title": "التقاط جلسة FTP وتحليلها",
 "en": "Capturing an FTP session",
 "summary": "نبني عميلًا وخادم FTP على أجهزة افتراضية، ونلتقط الجلسة كاملة، ونقرأ قناة التحكم وقناتي البيانات حزمةً حزمة.",
 "learn": ["أوامر FTP وردوده الرقمية", "كيف يحدد الوضع السلبي (PASV) منفذ البيانات", "لماذا يحتاج FTP اتصالين منفصلين", "لماذا FTP غير آمن على الشبكة"],
 "tools": [("wireshark", "التقاط الحزم وتحليلها"), ("vmware", "تشغيل الجهازين الافتراضيين"), ("ws2025", "نظام الخادم وخدمة FTP في IIS"),
           ("win11", "نظام العميل")],
 "tool_note": "Windows 7 لم يعد متاحًا للتحميل، ونسخة التقييم من Windows 11 تؤدي نفس الدور. وإذا استخدمت Windows 7 بنسخة 32-bit فثبّت Wireshark 3.6، آخر إصدار يدعمه، من <a href=\"https://www.wireshark.org/download/win32/all-versions/\">صفحة الإصدارات السابقة</a>.",
 "install": [
   ("ثبّت VMware Workstation Pro", "أصبح مجانيًا للاستخدام الشخصي. التحميل يتم من بوابة دعم Broadcom بعد إنشاء حساب.", None),
   ("أنشئ جهازين افتراضيين", "جهاز للخادم بنسخة تقييم Windows Server 2025، وجهاز للعميل. من إعدادات بطاقة الشبكة في VMware اختر LAN Segment وضع الجهازين على نفس المقطع، فتصير شبكة معزولة لهما فقط.", None),
   ("فعّل خدمة FTP على الخادم", "من PowerShell بصلاحيات المسؤول:", ("powershell", "Install-WindowsFeature Web-Ftp-Server -IncludeManagementTools")),
   ("ثبّت Wireshark على الخادم", "اترك خيار Npcap مفعّلًا أثناء التثبيت، فهو الذي يلتقط الحزم.", None),
 ],
 "topo": {"nodes": [("A", "العميل", "Windows 7", "189.120.0.57", 0.18, 0.5, "pc"), ("B", "الخادم", "Windows Server 2025", "189.120.0.58", 0.82, 0.5, "server")],
          "links": [("A", "B", "TCP 49158 ⇄ 21 (تحكم)")]},
 "ip_note": "",
 "steps": [
   ("اضبط عنوان IP ثابتًا لكل جهاز", "الخادم 189.120.0.58 والعميل 189.120.0.57. اسم البطاقة يختلف من جهاز لآخر، اعرفه أولًا بالأمر الأول:",
    ("cmd", "netsh interface ipv4 show interfaces\nnetsh interface ipv4 set address name=\"Ethernet0\" static 189.120.0.58 255.255.255.0"),
    [("show interfaces", "يعرض أسماء البطاقات"), ("set address … static", "يثبت العنوان والقناع على البطاقة المحددة")]),
   ("أنشئ موقع FTP في IIS", "على الخادم افتح IIS Manager، ثم زر يمين على Sites واختر Add FTP Site:",
    ("text", "Site name:      FTP\nPhysical path:  C:\\inetpub\\ftproot\nBinding:        189.120.0.58   Port 21\nSSL:            No SSL\nAuthentication: Anonymous\nAuthorization:  Anonymous users  ·  Read"),
    [("ftproot", "المجلد الذي يراه العميل عند الاتصال"), ("No SSL", "الجلسة بلا تشفير، فتظهر كل الأوامر في الالتقاط"), ("Anonymous", "يدخل العميل بدون حساب")]),
   ("ضع ملفًا في ftproot", "افتح Notepad واكتب فيه أي نص، واحفظه داخل <code>C:\\inetpub\\ftproot</code>. في هذا الالتقاط كان في المجلد ملفان: <code>fahad.txt</code> (7 بايت) و <code>Test.txt</code> (فارغ).", None, []),
   ("ابدأ الالتقاط على الخادم", "شغّل Wireshark على Windows Server واختر بطاقة الشبكة الداخلية، وابدأ قبل الاتصال حتى تلتقط المصافحة الثلاثية. ثم اكتب الفلتر:",
    ("wireshark", "ftp || ftp-data || tcp.port == 21"), [("ftp", "أوامر وردود قناة التحكم"), ("ftp-data", "محتوى قناة البيانات"), ("tcp.port == 21", "يظهر مقاطع ACK الفارغة أيضًا")]),
   ("من العميل اكتب العنوان في مستكشف الملفات", "على Windows 7 افتح Computer، واكتب في شريط العنوان ثم Enter. تظهر ملفات ftproot مثل أي مجلد:",
    ("text", "ftp://189.120.0.58"),
    [("ftp://", "يفتح قناة التحكم على المنفذ 21"), ("USER anonymous · PASS User@", "يرسلها مستكشف الملفات تلقائيًا للدخول المجهول"), ("opts utf8 on · syst · site help", "أوامر يضيفها مستكشف الملفات من نفسه، وستراها في الالتقاط")]),
   ("افتح الملف", "اضغط على الملف مرتين. المستكشف يرسل <code>TYPE I</code> ثم <code>PASV</code> ثم <code>SIZE</code> و <code>RETR</code>، ويفتح اتصال بيانات جديدًا لنقل الملف.", None, []),
   ("أوقف الالتقاط واحفظ الملف", "احفظ بصيغة pcapng حتى تحتفظ بالتوقيتات.", None, []),
 ],
 "filters": [("ftp.request.command == \"PASV\"", "طلبات الوضع السلبي فقط"), ("ftp.response.code == 227", "الرد الذي يحمل عنوان ومنفذ البيانات"), ("tcp.flags.syn == 1", "بدايات كل الاتصالات"), ("ftp-data", "محتوى ما نُقل")],
 "verify": ["ظهر الرد 220 من الخادم في أول حزمة بيانات", "ظهر الرد 230 بعد PASS", "رقم المنفذ المحسوب من رد 227 يطابق منفذ اتصال البيانات الجديد", "انتهت قناة البيانات بـ FIN بينما بقيت قناة التحكم مفتوحة", "التحقق الآلي من Seq و Ack لا يظهر فجوات"],
 "errors": [("الرد 530 بعد PASS", "الدخول المجهول غير مفعّل في IIS.", "فعّل Anonymous Authentication وأضف قاعدة Authorization تسمح بالقراءة."),
            ("LIST يتوقف بلا رد", "جدار الحماية على الخادم يمنع منافذ البيانات العالية.", "حدد نطاق منافذ PASV في إعدادات FTP Firewall Support وافتحه في جدار الحماية."),
            ("الرد 425 Can't open data connection", "العميل لا يستطيع الوصول لمنفذ البيانات.", "تأكد من الوضع السلبي ومن فتح النطاق في الجدار."),
            ("مستكشف الملفات يطلب اسم مستخدم وكلمة مرور", "الدخول المجهول غير مفعّل، أو القاعدة لا تشمل Anonymous users.", "فعّل Anonymous Authentication في موقع FTP وأضف قاعدة Allow لـ Anonymous users بصلاحية Read.")] + COMMON_ERRORS,
 "refs": [RFC(959, "File Transfer Protocol"), RFC(9293, "Transmission Control Protocol"), L["ms_ftp"], L["ws_filters"]],
 "li_ar": "بنيت مختبرًا افتراضيًا لعميل وخادم FTP على Windows، والتقطت الجلسة كاملة بـ Wireshark. حللت أوامر FTP وردوده، وحسبت منفذ البيانات من رد الوضع السلبي (194×256+8 = 49672)، وتحققت آليًا من تسلسل أرقام Seq و Ack في كل المقاطع. أهم درس: كلمة المرور تمر على الشبكة نصًا واضحًا، ولهذا نستخدم SFTP أو FTPS.",
 "li_en": "Built a virtual Windows lab with an FTP client and server and captured a full session in Wireshark. I traced every FTP command and reply, derived the passive-mode data port from the 227 reply (194×256+8 = 49672), and verified TCP sequence and acknowledgment numbers across the session. Key takeaway: FTP sends credentials in clear text, which is why SFTP or FTPS should be used instead.",
},
# ---------------------------------------------------------------- FTP bulk
{
 "slug": "ftp-bulk", "course": "COS 370", "order": 2, "cap": "ftp-bulk", "status": "capture",
 "title": "نقل ملف 10KB عبر FTP",
 "en": "FTP bulk transfer (10 KB)",
 "summary": "نحمّل ملفًا حجمه 10240 بايت بأمر RETR، ونتابع اتصال البيانات من فتحه حتى إغلاقه، ونكتشف لماذا ظهر الملف كله في إطار واحد.",
 "learn": ["أمر SIZE ثم RETR", "دورة حياة اتصال البيانات", "TCP Segmentation Offload وأثره على ما يلتقطه Wireshark"],
 "tools": [("wireshark", "الالتقاط"), ("vmware", "الأجهزة الافتراضية"), ("ws2025", "خادم FTP")],
 "tool_note": "",
 "install": [("استخدم بيئة مشروع FTP", "لا يحتاج هذا المشروع برامج إضافية.", None),
             ("ضع ملف 10KB في ftproot", "الملف في الالتقاط 10240 بايت كلها الحرف A. هذا الأمر في PowerShell ينشئ مثله تمامًا:", ("powershell", "Set-Content -Path \"C:\\inetpub\\ftproot\\ftp 10kb.txt\" -Value (\"A\" * 10240) -NoNewline"))],
 "topo": {"nodes": [("A", "العميل", "Windows 7", "189.120.0.57", 0.18, 0.5, "pc"), ("B", "الخادم", "Windows Server 2025", "189.120.0.58", 0.82, 0.5, "server")],
          "links": [("A", "B", "تحكم 49162 ⇄ 21 · بيانات 49163 ⇄ 49672")]},
 "ip_note": "",
 "steps": [
   ("ابدأ الالتقاط على الخادم ثم انسخ الملف", "الالتقاط على الخادم يُظهر الملف قبل أن تقسمه بطاقة الشبكة، وهذا ما سنراه في النتائج. من العميل افتح العنوان في مستكشف الملفات، وانسخ الملف إلى سطح المكتب:", ("text", "ftp://189.120.0.58"),
    [("TYPE I", "المستكشف ينقل البايتات كما هي"), ("SIZE", "يسأل الخادم عن الحجم قبل التحميل"), ("PASV ثم RETR", "يفتح اتصال بيانات ويطلب الملف")]),
   ("تتبع اتصال البيانات", "استخدم Follow TCP Stream على اتصال المنفذ 49672 لترى الملف كاملًا.", ("wireshark", "tcp.port == 49672"), []),
   ("افحص حقل Total Length في إطار الملف", "افتح إطار البيانات الكبير وانظر إلى طبقة IPv4. ستجد قيمة غير متوقعة، والتفسير في قسم النتائج.", None, []),
 ],
 "filters": [("tcp.len > 1000", "المقاطع الكبيرة فقط"), ("ftp.response.code == 213", "رد SIZE"), ("tcp.flags.fin == 1 || tcp.flags.reset == 1", "طريقة إغلاق الاتصالات")],
 "verify": ["رد 213 يذكر الحجم 10240", "إطار البيانات يحمل 10240 بايت", "Ack العميل بعد الملف = Seq البداية + 10240", "ظهر 226 Transfer complete على قناة التحكم"],
 "errors": [("Wireshark يعرض مقاطع أكبر من 1460 بايت", "هذا متوقع عند الالتقاط على نفس الجهاز مع ميزة Offload.", "للتحقق من التقطيع الحقيقي التقط من جهاز ثالث أو عطّل Large Send Offload من إعدادات البطاقة.")] + COMMON_ERRORS,
 "refs": [RFC(959, "FTP"), RFC(3659, "SIZE command"), RFC(9293, "TCP"), L["ws_filters"]],
 "li_ar": "حلّلت نقل ملف بحجم 10240 بايت عبر FTP في مختبر افتراضي. تتبعت أمري SIZE و RETR واتصال البيانات من SYN حتى RST، ولاحظت أن Wireshark عرض الملف في إطار واحد وحقل IP Total Length فيه صفر، وهو أثر ميزة TCP Segmentation Offload في بطاقة الشبكة. درس مهم: ما يلتقطه الجهاز نفسه ليس بالضرورة ما يمشي على السلك.",
 "li_en": "Analysed a 10,240-byte FTP transfer in a virtual lab: SIZE and RETR on the control channel, and the data connection from SYN to RST. Wireshark showed the whole file in a single frame with an IP Total Length of 0, a sign of TCP Segmentation Offload on the NIC. Lesson: a capture taken on the sending host is not always what crosses the wire.",
},
# ---------------------------------------------------------------- SMTP/POP3
{
 "slug": "smtp-pop3", "course": "COS 370", "order": 3, "cap": "smtp", "status": "capture",
 "title": "خادم بريد: إرسال بـ SMTP واستلام بـ POP3",
 "en": "Mail server: SMTP submission and POP3 retrieval",
 "summary": "نبني خادم بريد بـ hMailServer، ونرسل رسالة من جهاز ونستلمها من جهاز آخر، ونقرأ الحوارين كاملين.",
 "learn": ["أوامر SMTP و AUTH LOGIN", "أوامر POP3", "لماذا Base64 ليس تشفيرًا", "رصد إعادة الإرسال في TCP من الالتقاط"],
 "tools": [("wireshark", "الالتقاط"), ("vmware", "ثلاثة أجهزة افتراضية"), ("ws2025", "نظام خادم البريد"), ("hmail", "خادم SMTP و POP3"), ("tbird", "عميل البريد")],
 "tool_note": "موقع hMailServer الرسمي يتوقف أحيانًا. الشيفرة المصدرية والإصدارات متاحة أيضًا على GitHub: <a href=\"https://github.com/hmailserver/hmailserver\">github.com/hmailserver/hmailserver</a>.",
 "install": [
   ("ثبّت hMailServer على الخادم", "اختر قاعدة البيانات المدمجة أثناء التثبيت واحفظ كلمة مرور الإدارة.", None),
   ("أضف النطاق والحسابات", "من hMailServer Administrator أضف النطاق <code>mymail.com</code> ثم الحسابين <code>fahad</code> و <code>saif</code>.", None),
   ("فعّل المنافذ", "من Settings → Advanced → TCP/IP ports تأكد من SMTP على 587 و POP3 على 110.", None),
   ("ثبّت Thunderbird على جهازي العميلين", "أضف حساب fahad على جهاز المرسل وحساب saif على جهاز المستقبل، والخادم الصادر والوارد هو عنوان الخادم.", None),
 ],
 "topo": {"nodes": [("A", "المرسل", "fahad-PC · Windows 7", "189.120.0.57", 0.14, 0.5, "pc"), ("S", "خادم البريد", "hMailServer", "189.120.0.58", 0.5, 0.5, "server"), ("C", "المستقبل", "saif-PC · Windows 7", "189.120.0.59", 0.86, 0.5, "pc")],
          "links": [("A", "S", "SMTP → 587"), ("S", "C", "POP3 ← 110")]},
 "ip_note": "",
 "steps": [
   ("ابدأ الالتقاط على الخادم", "الالتقاط على الخادم يرى الاتصالين معًا.", ("wireshark", "smtp || pop"), [("smtp", "حوار الإرسال"), ("pop", "حوار الاستلام")]),
   ("أرسل رسالة من fahad إلى saif", "من Thunderbird على جهاز المرسل.", None, []),
   ("فك نصوص Base64 في AUTH LOGIN", "الخادم يطلب اسم المستخدم وكلمة المرور بنصوص Base64. فكها بأي أداة، مثلًا في PowerShell:",
    ("powershell", "[Text.Encoding]::ASCII.GetString([Convert]::FromBase64String(\"VXNlcm5hbWU6\"))"), [("FromBase64String", "يحول النص إلى بايتات"), ("GetString", "يعرض البايتات كنص")]),
   ("استلم الرسالة على جهاز saif", "اضغط استلام في Thunderbird وراقب حوار POP3.", None, []),
   ("قارن حجم الرسالة المرسلة والمستلمة", "ابحث عن SIZE في MAIL FROM وعن عدد octets في رد RETR.", None, []),
 ],
 "filters": [("smtp.req.command == \"AUTH\"", "بداية المصادقة"), ("pop.request.command == \"RETR\"", "طلب الرسالة"), ("tcp.analysis.retransmission", "إعادات الإرسال")],
 "verify": ["ظهر 235 authenticated بعد AUTH LOGIN", "ظهر 250 Queued بعد نقطة النهاية", "رد RETR 2 يذكر 529 octets", "المقارنة بين SIZE=403 و 529 تفسرها ترويسات Received و Return-Path"],
 "errors": [("530 أو 535 عند الإرسال", "اسم المستخدم يجب أن يكون العنوان كاملًا.", "استخدم fahad@mymail.com كاسم مستخدم."),
            ("Thunderbird يرفض الاتصال", "يحاول STARTTLS والخادم لا يدعمه في المختبر.", "اختر Connection security: None في إعدادات المختبر فقط.")] + COMMON_ERRORS,
 "refs": [RFC(5321, "SMTP"), RFC(6409, "Message Submission (587)"), RFC(4954, "SMTP AUTH"), RFC(1939, "POP3"), RFC(4648, "Base64"), L["hmail"]],
 "li_ar": "بنيت خادم بريد بـ hMailServer مع عميلين Thunderbird، والتقطت حواري SMTP على المنفذ 587 و POP3 على 110. أوضحت أن AUTH LOGIN يرسل بيانات الدخول بـ Base64 القابل للفك فورًا، ورصدت ثلاث إعادات إرسال TCP حقيقية في الالتقاط، وفسرت فرق الحجم بين 403 و 529 بايت بالترويسات التي يضيفها الخادم.",
 "li_en": "Built a mail lab with hMailServer and two Thunderbird clients, then captured SMTP submission on port 587 and POP3 retrieval on port 110. I showed that AUTH LOGIN only Base64-encodes credentials, identified three real TCP retransmissions in the capture, and explained the 403 vs 529-byte size difference by the headers the server adds.",
},
# ---------------------------------------------------------------- Telnet
{
 "slug": "telnet", "course": "COS 370", "order": 4, "cap": "telnet", "status": "capture",
 "title": "تفكيك جلسة Telnet",
 "en": "Dissecting a Telnet session",
 "summary": "نتصل بخادم Telnet ونقرأ تفاوض الخيارات، ومحاولة مصادقة NTLM، وتسجيل الدخول حرفًا حرفًا.",
 "learn": ["أوامر IAC: WILL و DO و SB و SE", "خيار Echo", "مصادقة NTLM داخل Telnet", "لماذا استُبدل Telnet بـ SSH"],
 "tools": [("wireshark", "الالتقاط"), ("vmware", "الأجهزة الافتراضية"), ("ms_telnet", "عميل Telnet المدمج في Windows")],
 "tool_note": "خدمة Telnet Server موجودة حتى Windows Server 2012 R2 وأُزيلت من الإصدارات بعده، لذلك الخادم هنا 2012 R2. وعلى Windows 7 بنسخة 32-bit استخدم Wireshark 3.6.",
 "install": [
   ("فعّل عميل Telnet على Windows", "من موجه أوامر بصلاحيات المسؤول:", ("cmd", "dism /online /Enable-Feature /FeatureName:TelnetClient")),
   ("فعّل خادم Telnet على Windows Server 2012 R2", "من PowerShell:", ("powershell", "Install-WindowsFeature Telnet-Server\nSet-Service TlntSvr -StartupType Manual\nStart-Service TlntSvr")),
 ],
 "topo": {"nodes": [("A", "العميل", "Windows 7 SP1", "189.120.0.57", 0.18, 0.5, "pc"), ("B", "الخادم", "Windows Server 2012 R2", "189.120.0.58", 0.82, 0.5, "server")],
          "links": [("A", "B", "TCP 49158 ⇄ 23")]},
 "ip_note": "",
 "steps": [
   ("ابدأ الالتقاط على العميل ثم اتصل", "شغّل Wireshark على Windows 7 واختر بطاقة الشبكة، ثم:", ("cmd", "telnet 189.120.0.58"), [("telnet <IP>", "يتصل على المنفذ 23 افتراضيًا")]),
   ("اقرأ أول رسالة من الخادم", "21 بايت فيها سبعة طلبات، كل طلب ثلاثة بايتات يبدأ بـ <code>FF</code> (IAC):",
    ("text", "ff fd 25   DO   Authentication Option\nff fb 01   WILL Echo\nff fb 03   WILL Suppress Go Ahead\nff fd 27   DO   New Environment Option\nff fd 1f   DO   Negotiate About Window Size\nff fd 00   DO   Binary Transmission\nff fb 00   WILL Binary Transmission"),
    [("FF", "IAC: البايت التالي أمر"), ("FB / FD", "WILL / DO"), ("FA … F0", "بداية ونهاية خيار فرعي (SB … SE)")]),
   ("لاحظ حجم النافذة", "داخل رد العميل: <code>ff fa 1f 00 50 00 14 ff f0</code>. القيمتان 0x0050 و 0x0014 تعنيان 80 عمودًا و 20 سطرًا.", None, []),
   ("تابع محاولة NTLM", "يتبادل الطرفان رسائل NTLMSSP الثلاث داخل خيار Authentication، ثم يرد الخادم بأنه لم يستطع تسجيل الدخول بـ NTLM ويطلب اسم المستخدم.", None, []),
   ("سجّل الدخول وراقب الحروف", "كل حرف تكتبه يُرسل في مقطع مستقل. حروف اسم المستخدم يعيدها الخادم (Echo)، أما حروف كلمة المرور فيرد عليها بـ ACK فقط. ومع ذلك كل حرف منها يمر على الشبكة بنص واضح.", None, []),
   ("اكتب exit وأوقف الالتقاط", "بعد الدخول يتفاوض الطرفان على نوع الطرفية، ثم يرسل الخادم الشاشة. <code>exit</code> ينهي الجلسة والخادم يبدأ الإغلاق بـ FIN.", ("cmd", "exit"), []),
 ],
 "filters": [("telnet", "كل حزم Telnet"), ("telnet.cmd == 0xfb", "طلبات WILL"), ("tcp.len == 1", "ضغطات المفاتيح المفردة")],
 "verify": ["ظهرت أوامر IAC قبل أي نص", "ظهر نص NTLMSSP داخل خيار Authentication", "كل حرف من اسم المستخدم له مقطع ورد Echo", "حروف كلمة المرور لها مقاطع بلا Echo"],
 "errors": [("'telnet' is not recognized", "عميل Telnet غير مفعّل.", "فعّل الميزة TelnetClient بالأمر في قسم التثبيت."),
            ("Connection refused على المنفذ 23", "خدمة TlntSvr متوقفة.", "شغّلها بالأمر Start-Service TlntSvr.")] + COMMON_ERRORS,
 "refs": [RFC(854, "Telnet Protocol"), RFC(855, "Telnet Option Specifications"), RFC(857, "Echo Option"), RFC(858, "Suppress Go Ahead"), RFC(1073, "Window Size (NAWS)"), RFC(1572, "New Environment Option"), L["ms_tnap"], L["ms_telnet"]],
 "li_ar": "حلّلت جلسة Telnet بين Windows 7 و Windows Server 2012 R2: تفاوض الخيارات بأوامر IAC، ومحاولة مصادقة NTLM رفضها الخادم، ثم تسجيل الدخول حرفًا حرفًا. أهم ما خرجت به أن كلمة المرور ظهرت كاملة في الالتقاط رغم أنها لا تظهر على الشاشة، وهذا سبب انتقال الإدارة عن بعد إلى SSH.",
 "li_en": "Analysed a Telnet session between Windows 7 and Windows Server 2012 R2: IAC option negotiation, an NTLM authentication attempt rejected by the server, and a character-by-character login. The password was hidden on screen but fully readable in the capture, which is exactly why remote administration moved to SSH.",
},
# ---------------------------------------------------------------- Piggybacking (theory)
{
 "slug": "tcp-piggybacking", "course": "COS 370", "order": 5, "cap": None, "status": "theory",
 "title": "سيناريو TCP Piggybacking",
 "en": "TCP piggybacking scenario",
 "summary": "سيناريو نظري لثلاث رسائل في كل اتجاه، نحسب فيه Seq و Ack لكل مقطع، ونرى كيف يركب التأكيد مع البيانات.",
 "learn": ["قاعدة ISN + 1", "حساب Ack من Seq والطول", "حقول هيدر TCP وتحويلها إلى Hex"],
 "tools": [],
 "tool_note": "",
 "install": [],
 "topo": {"nodes": [("A", "الطرف A", "منفذ 110", "ISN 3535721075", 0.18, 0.5, "server"), ("B", "الطرف B", "منفذ 1070", "ISN 2046860010", 0.82, 0.5, "pc")],
          "links": [("A", "B", "A: 81 · 5 · 33 بايت  —  B: 25 · 12 · 6 بايت")]},
 "ip_note": "",
 "steps": [
   ("ابدأ من ISN + 1", "SYN يستهلك رقم تسلسل واحدًا، فأول بايت بيانات من كل طرف رقمه ISN + 1.", ("text", "A: 3535721075 + 1 = 3535721076\nB: 2046860010 + 1 = 2046860011"), []),
   ("كل Seq تالية = السابقة + طولها", "", None, []),
   ("كل Ack = آخر Seq من الطرف الآخر + طولها", "وبما أن كل مقطع يحمل بيانات وتأكيدًا معًا، لا يحتاج أي طرف إلى مقطع ACK منفصل.", None, []),
 ],
 "filters": [],
 "verify": ["كل Ack في الجدول تساوي Seq المقطع التالي من الطرف الآخر", "مجموع ما أرسله A = 119 بايت، وما أرسله B = 43 بايت"],
 "errors": [("نسيان +1 بعد SYN", "يجعل كل الأرقام التالية خاطئة بواحد.", "ابدأ دائمًا من ISN + 1."),
            ("حساب Ack من المقطع الخطأ", "Ack يؤكد بيانات الطرف الآخر، لا بيانات المرسل.", "اجمع Seq وطول آخر مقطع وصل من الطرف المقابل.")],
 "refs": [RFC(9293, "TCP"), RFC(1122, "Requirements for Internet Hosts")],
 "li_ar": "حللت سيناريو TCP Piggybacking لثلاث رسائل في كل اتجاه: حسبت أرقام Seq و Ack لكل مقطع من ISN، وبنيت هيدر TCP حقلًا حقلًا وحولته إلى Hex، وأوضحت كيف يقلل ركوب التأكيد مع البيانات عدد المقاطع على الشبكة.",
 "li_en": "Worked through a TCP piggybacking scenario with three messages in each direction: computed every sequence and acknowledgment number from the ISNs, built the TCP header field by field and encoded it in hex, and showed how carrying ACKs on data segments removes standalone ACKs.",
},
# ---------------------------------------------------------------- Retransmission (theory)
{
 "slug": "tcp-retransmission", "course": "COS 370", "order": 6, "cap": None, "status": "theory",
 "title": "ضياع مقطعين وإعادة إرسالهما",
 "en": "Lost segments and retransmission",
 "summary": "نفس سيناريو Piggybacking، لكن يضيع المقطعان S4 و S6. نرى كيف يكتشف المرسل الضياع بانتهاء RTO، ويعيد الإرسال بنفس الهيدر.",
 "learn": ["مؤقت RTO", "لماذا الهيدر المعاد مطابق للأصل", "كيف يؤخر مقطع ضائع كل ما بعده"],
 "tools": [],
 "tool_note": "",
 "install": [],
 "topo": {"nodes": [("C", "العميل", "منفذ 1070", "ISN 2046860010", 0.18, 0.5, "pc"), ("S", "الخادم", "منفذ 110", "ISN 3535721075", 0.82, 0.5, "server")],
          "links": [("C", "S", "S4 (12B) و S6 (6B) يضيعان")]},
 "ip_note": "",
 "steps": [
   ("يضيع S4", "العميل يرسل 12 بايت تبدأ عند 2046860036، ولا تصل. الخادم ليس لديه ما يؤكده.", None, []),
   ("ينتهي RTO ويُعاد الإرسال", "يُعاد المقطع بنفس Seq و Ack و Checksum (0xAAB3).", None, []),
   ("يضيع S6 ويتكرر الأمر", "6 بايت تبدأ عند 2046860048، ويُعاد بنفس Checksum (0x4033).", None, []),
 ],
 "filters": [("tcp.analysis.retransmission", "لو التقطت سيناريو حقيقيًا، هذا الفلتر يُظهر إعادات الإرسال")],
 "verify": ["Seq المقطع المعاد = Seq الأصلي", "Ack الخادم بعد وصول S4 = 2046860036 + 12"],
 "errors": [("الظن أن Seq يزيد مع كل محاولة", "Seq يمثل موقع البايتات في التيار، لا رقم المحاولة.", "المقطع المعاد يحمل نفس Seq دائمًا.")],
 "refs": [RFC(6298, "Computing TCP's Retransmission Timer"), RFC(9293, "TCP")],
 "li_ar": "حللت سيناريو ضياع مقطعين في جلسة TCP: كيف يكتشف المرسل الضياع بانتهاء مؤقت RTO، ولماذا يُعاد المقطع بنفس الهيدر تمامًا، وكيف يؤخر مقطع واحد كل ما بعده. وربطته بثلاث إعادات إرسال حقيقية رصدتها في التقاط SMTP و POP3.",
 "li_en": "Analysed a TCP scenario with two lost segments: how the sender detects loss when the RTO expires, why the retransmitted segment carries an identical header, and how one loss delays everything after it. I tied it to three real retransmissions found in my SMTP/POP3 capture.",
},
# ---------------------------------------------------------------- ARP/ICMP
{
 "slug": "arp-icmp", "course": "COS 372", "order": 10, "cap": "icmp-arp", "status": "capture",
 "title": "ماذا يحدث عند تنفيذ ping؟ ARP و ICMP",
 "en": "What happens on ping: ARP and ICMP",
 "summary": "نلتقط أمر ping بين جهازين، ونفكك طلب ARP ورده، ثم رسائل ICMP Echo، بايتًا بايتًا.",
 "learn": ["رسالة ARP (28 بايت) وحقولها", "ICMP Echo Request و Reply", "متى يظهر Padding في Ethernet"],
 "tools": [("wireshark", "الالتقاط"), ("vmware", "الجهازان")],
 "tool_note": "",
 "install": [("استخدم جهازين على نفس الشبكة الافتراضية", "مثل مشروع FTP.", None)],
 "topo": {"nodes": [("A", "Windows 7", "00:0c:29:fb:3d:b1", "189.120.0.57", 0.18, 0.5, "pc"), ("B", "Windows Server", "00:0c:29:38:c4:76", "189.120.0.58", 0.82, 0.5, "server")],
          "links": [("A", "B", "ARP ثم ICMP")]},
 "ip_note": "",
 "steps": [
   ("امسح ذاكرة ARP", "حتى يضطر الجهاز للسؤال عن MAC من جديد. يحتاج صلاحيات المسؤول:", ("cmd", "arp -d *"), [("arp -d *", "يحذف كل الإدخالات")]),
   ("ابدأ الالتقاط على الخادم", "", ("wireshark", "arp || icmp"), []),
   ("نفّذ ping", "الأمر الافتراضي في Windows يرسل أربعة طلبات، وهذا ما ظهر في الالتقاط:", ("cmd", "ping 189.120.0.58"), [("ping", "4 طلبات Echo افتراضيًا")]),
   ("تأكد من الذاكرة بعد التجربة", "", ("cmd", "arp -a"), [("arp -a", "يعرض الجدول، ويجب أن يظهر عنوان الخادم")]),
 ],
 "filters": [("arp.opcode == 1", "طلبات ARP"), ("icmp.type == 8", "Echo request"), ("eth.padding", "الإطارات التي فيها Padding")],
 "verify": ["طلب ARP موجه إلى ff:ff:ff:ff:ff:ff", "الرد موجه مباشرة إلى MAC السائل", "عدد الطلبات = عدد الردود", "Identifier و Sequence متطابقان بين كل طلب ورده"],
 "errors": [("arp -d يرجع Access denied", "الأمر يحتاج صلاحيات المسؤول.", "افتح موجه الأوامر بـ Run as administrator.")] + COMMON_ERRORS,
 "refs": [RFC(826, "ARP"), RFC(792, "ICMP"), RFC(791, "IPv4"), L["ws_filters"]],
 "li_ar": "التقطت أمر ping بين جهازين وفككت كل إطار: طلب ARP بالبث ورده المباشر، ثم أربع رسائل ICMP Echo وردودها. وثّقت حقول كل رسالة من البايتات نفسها، ولاحظت أن طلب ARP ظهر بطول 60 بايت مع Padding بينما ظهر الرد بطول 42 بايت.",
 "li_en": "Captured a ping between two hosts and decoded every frame: the broadcast ARP request and its unicast reply, then four ICMP echo requests and replies. I documented each field from the raw bytes and noted that the ARP request appeared at 60 bytes with padding while the reply appeared at 42.",
},
# ---------------------------------------------------------------- VLAN
{
 "slug": "vlan-intervlan", "course": "COS 372", "order": 11, "cap": "vlan", "cap2": "intervlan", "status": "capture",
 "title": "VLAN و InterVLAN على GNS3",
 "en": "VLANs and inter-VLAN routing in GNS3",
 "summary": "نقسم الشبكة إلى VLAN 10 (staff) و VLAN 20 (student)، ونرى وسم 802.1Q على الـ Trunk، ثم نوصل الشبكتين بـ Router on a Stick ونراقب TTL والوسم يتغيران.",
 "learn": ["منافذ Access و Trunk", "حقول وسم 802.1Q", "Router on a Stick", "إطارات التحكم من السويتشات (STP و PVST+ و CDP)"],
 "tools": [("gns3", "الراوتر والسويتشات"), ("vmware", "الجهازان على VMnet2 و VMnet3"), ("wireshark", "الالتقاط من روابط GNS3")],
 "tool_note": "R1 و ESW1 و ESW2 كلها بصورة Cisco c3725 (IOS 12.4)، والسويتشان بوحدة NM-16ESW. صور Cisco تحتاج ترخيصًا: استخدم الصورة المتاحة في معمل الجامعة أو Cisco Modeling Labs.",
 "install": [
   ("ثبّت GNS3", "حمّل المثبت من الموقع الرسمي (يتطلب حسابًا مجانيًا) واتبع دليل التثبيت على Windows.", None),
   ("أضف صورة c3725", "من Edit → Preferences → Dynamips → IOS routers أضف الصورة. أنشئ منها R1، ثم ESW1 و ESW2 مع وحدة NM-16ESW في Slot 1 حتى تظهر المنافذ f1/0 إلى f1/15.", None),
   ("جهّز Cloud1 و Cloud2", "في Cloud1 اترك بطاقة VMnet2 فقط، وفي Cloud2 بطاقة VMnet3 فقط. واضبط كل جهاز في VMware على نفس البطاقة.", None),
 ],
 "topo": {"nodes": [("R", "R1", "c3725 · f0/0", "f0/0.10 189.120.0.1 · f0/0.20 189.120.1.1", 0.5, 0.15, "router"),
                    ("S1", "ESW1", "f1/0 و f1/1 Trunk · f1/2 VLAN 10", "", 0.27, 0.5, "switch"), ("S2", "ESW2", "f1/1 Trunk · f1/2 VLAN 20", "", 0.73, 0.5, "switch"),
                    ("A", "PC A", "Cloud1 · VMnet2", "189.120.0.61", 0.15, 0.86, "pc"), ("B", "PC B", "Cloud2 · VMnet3", "189.120.1.61", 0.85, 0.86, "pc")],
          "links": [("R", "S1", "f0/0 ⇄ f1/0"), ("S1", "S2", "f1/1 ⇄ f1/1"), ("S1", "A", "f1/2 · VLAN 10"), ("S2", "B", "f1/2 · VLAN 20")]},
 "ip_note": "",
 "steps": [
   ("وصّل الكوابل", "",
    ("text", "R1   f0/0  ⇄  ESW1 f1/0     Trunk\nESW1 f1/1  ⇄  ESW2 f1/1     Trunk\nESW1 f1/2  ⇄  Cloud1       VLAN 10 · VMnet2\nESW2 f1/2  ⇄  Cloud2       VLAN 20 · VMnet3"), []),
   ("اضبط ESW1", "ننشئ الـ VLAN، ونجعل f1/2 منفذ Access لـ VLAN 10، والمنفذين f1/0 و f1/1 Trunk:",
    ("cisco", "ESW1# configure terminal\nESW1(config)# vlan 10\nESW1(config-vlan)# name staff\nESW1(config-vlan)# vlan 20\nESW1(config-vlan)# name student\nESW1(config-vlan)# exit\nESW1(config)# interface f1/2\nESW1(config-if)# switchport mode access\nESW1(config-if)# switchport access vlan 10\nESW1(config-if)# interface f1/0\nESW1(config-if)# switchport mode trunk\nESW1(config-if)# switchport trunk allowed vlan 1,10,20,1002-1005\nESW1(config-if)# interface f1/1\nESW1(config-if)# switchport mode trunk\nESW1(config-if)# switchport trunk allowed vlan 1,10,20,1002-1005\nESW1(config-if)# end\nESW1# write\nESW1# show vlan-switch"),
    [("vlan 10 · name staff", "ينشئ VLAN 10 ويسميها"), ("switchport mode access", "المنفذ في VLAN واحدة ويرسل الإطار بلا وسم"), ("switchport mode trunk", "المنفذ يحمل عدة VLAN ويضيف وسم 802.1Q"),
     ("allowed vlan 1,10,20,1002-1005", "الـ VLAN المسموح لها بالمرور: 1 الافتراضية و 10 و 20 و 1002–1005 المحجوزة"), ("write", "يحفظ الإعدادات"), ("show vlan-switch", "يعرض الـ VLAN ومنافذها على وحدة NM-16ESW")]),
   ("اضبط ESW2", "نفس الـ VLAN، لكن f1/2 في VLAN 20، والـ Trunk هو f1/1 فقط:",
    ("cisco", "ESW2# configure terminal\nESW2(config)# vlan 10\nESW2(config-vlan)# name staff\nESW2(config-vlan)# vlan 20\nESW2(config-vlan)# name student\nESW2(config-vlan)# exit\nESW2(config)# interface f1/2\nESW2(config-if)# switchport mode access\nESW2(config-if)# switchport access vlan 20\nESW2(config-if)# interface f1/1\nESW2(config-if)# switchport mode trunk\nESW2(config-if)# switchport trunk allowed vlan 1,10,20,1002-1005\nESW2(config-if)# end\nESW2# write\nESW2# show vlan-switch"), []),
   ("اضبط R1 كـ Router on a Stick", "واجهة فرعية لكل VLAN على نفس المنفذ f0/0. المحث يبقى <code>(config-subif)</code> بعد الواجهة الأولى، فاكتب <code>interface f0/0.20</code> قبل أسطر VLAN 20 وإلا تُطبَّق على الواجهة 10:",
    ("cisco", "R1> enable\nR1# configure terminal\nR1(config)# interface f0/0\nR1(config-if)# no shutdown\nR1(config-if)# interface f0/0.10\nR1(config-subif)# encapsulation dot1Q 10\nR1(config-subif)# ip address 189.120.0.1 255.255.255.0\nR1(config-subif)# interface f0/0.20\nR1(config-subif)# encapsulation dot1Q 20\nR1(config-subif)# ip address 189.120.1.1 255.255.255.0\nR1(config-subif)# end\nR1# write\nR1# show ip interface brief"),
    [("no shutdown", "يشغّل المنفذ الأساسي، والواجهات الفرعية تتبعه"), ("encapsulation dot1Q 10", "الواجهة تستقبل وترسل إطارات بوسم VID 10"), ("ip address", "يصبح هذا العنوان بوابة شبكة الـ VLAN")]),
   ("اضبط عناوين الجهازين", "", ("text", "PC A   VMnet2   IP 189.120.0.61   Mask 255.255.255.0   Gateway 189.120.0.1\nPC B   VMnet3   IP 189.120.1.61   Mask 255.255.255.0   Gateway 189.120.1.1"),
    [("Gateway", "عنوان الواجهة الفرعية لنفس الـ VLAN على R1")]),
   ("الالتقاط الأول: VLAN 10 بين سويتشين", "في هذه التجربة كان الجهازان 189.120.0.60 و 189.120.0.61 في VLAN 10، كل واحد على سويتش. التقط من GNS3 على رابط ESW1 f1/1 ⇄ ESW2 f1/1 (زر يمين على الرابط ثم Start capture)، ثم نفّذ ping:",
    ("cmd", "ping 189.120.0.61"), []),
   ("الالتقاط الثاني: من VLAN 10 إلى VLAN 20", "التقط على رابط R1 f0/0 ⇄ ESW1 f1/0، فهو الرابط الوحيد الذي يمر عليه الطلب مرتين: إلى الراوتر بوسم 10، ومنه بوسم 20. من PC A:",
    ("cmd", "ping 189.120.1.61"), []),
 ],
 "filters": [("vlan.id == 10", "إطارات VLAN 10"), ("vlan.id == 20", "إطارات VLAN 20"), ("stp", "إطارات Spanning Tree"), ("cdp", "Cisco Discovery Protocol")],
 "verify": ["show vlan-switch يُظهر f1/2 في staff على ESW1 وفي student على ESW2", "show ip interface brief يُظهر f0/0.10 و f0/0.20 بحالة up", "كل إطار بيانات على الـ Trunk يحمل TPID = 0x8100", "طلب ping بين الشبكتين يظهر مرتين: VID 10 ثم VID 20 و TTL أقل بواحد"],
 "errors": [("Destination host unreachable", "الـ Cloud مربوط ببطاقة غير VMnet، مثل Ethernet 2.", "احذف Ethernet 2 من إعدادات الـ Cloud واترك بطاقة VMnet فقط، ثم احذف الكيبل وارسمه من جديد."),
            ("ping بين الشبكتين يفشل والـ VLAN نفسها تعمل", "البوابة غير مضبوطة على الجهاز، أو f0/0 ما زال shutdown.", "تأكد من Default gateway، ومن no shutdown على f0/0."),
            ("VLAN 20 لا تعمل على الراوتر", "أسطر VLAN 20 كُتبت داخل الواجهة f0/0.10.", "اكتب interface f0/0.20 أولًا، وتحقق بـ show ip interface brief."),
            ("لا يظهر وسم في الالتقاط", "الالتقاط على رابط Access لا Trunk.", "التقط على رابط بين سويتشين أو بين السويتش والراوتر.")],
 "refs": [("IEEE 802.1Q · Bridges and Bridged Networks", "https://standards.ieee.org/ieee/802.1Q/10323/"), L["gns3doc"], L["cml"], L["ws_filters"]],
 "li_ar": "بنيت شبكة على GNS3 بسويتشين وراوتر Cisco c3725 وربطتها بأجهزة VMware. التقطت حركة الـ Trunk وفككت وسم 802.1Q، ثم وصلت VLAN 10 و VLAN 20 بأسلوب Router on a Stick، وأثبتُّ من الالتقاط أن نفس طلب ping يمر مرتين على الـ Trunk: بوسم 10 و TTL 128، ثم بوسم 20 و TTL 127 بعد الراوتر.",
 "li_en": "Built a GNS3 topology with two switches and a Cisco c3725 router, connected to VMware hosts. I captured trunk traffic, decoded the 802.1Q tag, then routed between VLAN 10 and VLAN 20 with router-on-a-stick. The capture shows the same ping crossing the trunk twice: VID 10 with TTL 128, then VID 20 with TTL 127 after the router.",
},
# ---------------------------------------------------------------- Ethernet
{
 "slug": "ethernet-history", "course": "COS 372", "order": 12, "cap": None, "status": "report",
 "title": "تطور تقنيات Ethernet",
 "en": "Ethernet technology timeline",
 "summary": "كيف تطورت Ethernet من كيبل محوري بسرعة 10 Mbps في 1983 إلى 800 Gigabit اليوم.",
 "learn": ["تسمية المعايير (10BASE-T وغيرها)", "حد 100 متر لكابل النحاس المجدول", "لماذا انتقلت السرعات العالية إلى الألياف"],
 "tools": [],
 "tool_note": "",
 "install": [], "topo": None, "ip_note": "",
 "steps": [], "filters": [],
 "verify": [],
 "errors": [],
 "refs": [("IEEE 802.3 Ethernet Working Group", "https://www.ieee802.org/3/"), ("IEEE P802.3df (800 Gb/s)", "https://www.ieee802.org/3/df/"), ("IEEE 802.3bs (200/400 Gb/s)", "https://www.ieee802.org/3/bs/"), ("IEEE 802.3ba (40/100 Gb/s)", "https://www.ieee802.org/3/ba/")],
 "li_ar": "أعددت جدولًا مرجعيًا لتطور Ethernet من 10BASE5 عام 1983 إلى 800 Gigabit Ethernet، يربط كل تقنية بمعيار IEEE وسرعتها وأقصى طول للكابل، ويوضح لماذا استقر النحاس المجدول عند 100 متر وانتقلت السرعات العالية إلى الألياف.",
 "li_en": "Compiled a reference timeline of Ethernet from 10BASE5 in 1983 to 800 Gigabit Ethernet, mapping each technology to its IEEE standard, top speed and maximum cable length, and explaining why twisted-pair copper settled at 100 m while higher speeds moved to fibre.",
},
]

ETH_TABLE = [  # from report R3 (COS 372), verbatim values
 ("1983", "10BASE5 (Thick Ethernet, IEEE 802.3)", "10 Mbps", "10 Mbps", "500 m"),
 ("1985", "10BASE2 (Thin Ethernet)", "10 Mbps", "10 Mbps", "185 m"),
 ("1990", "10BASE-T (IEEE 802.3i)", "10 Mbps", "10 Mbps", "100 m"),
 ("1995", "Fast Ethernet 100BASE-TX (IEEE 802.3u)", "100 Mbps", "10 Mbps", "100 m"),
 ("1999", "Gigabit Ethernet 1000BASE-T (IEEE 802.3ab)", "1000 Mbps", "10 Mbps", "100 m"),
 ("2002", "10 Gigabit Ethernet (IEEE 802.3ae)", "10 Gbps", "100 Mbps", "100 m نحاس / عدة كيلومترات ألياف"),
 ("2010", "40/100 Gigabit Ethernet (IEEE 802.3ba)", "100 Gbps", "40 Gbps", "100 m ألياف"),
 ("2017", "200/400 Gigabit Ethernet (IEEE 802.3bs)", "400 Gbps", "200 Gbps", "100 m ألياف"),
 ("2024–2026", "800 Gigabit Ethernet (IEEE 802.3df)", "800 Gbps", "400 Gbps", "100 m ألياف"),
]

PIGGY = {"isn_a": 3535721075, "isn_b": 2046860010, "a": [81, 5, 33], "b": [25, 12, 6],
         "report_chk": {"A1": "0x16E3", "A2": "0x615E", "A3": "0x25DB", "B1": "0x75D7", "B2": "0xAAB3", "B3": "0x4033"},
         "report_win": {"A1": 64240, "A2": 64215, "A3": 64203, "B1": 64159, "B2": 64154, "B3": 64121},
         "report_hex_A1": "00 6E 04 2E D2 BE D2 74 7A 00 9A EB 50 18 FA F0 16 E3 00 00"}

# ================================================================ أُضيفت في ديسمبر 2026
# مكتوبة ببساطة: ماذا جهزنا، الخطوات، ماذا ظهر في Wireshark. الأرقام في الصفحات تُقرأ من الالتقاطات
# (tools/build_new.py)، وقيم الإعدادات من تقارير المعمل.
L.update({
    "ms_dhcp": ("تثبيت خادم DHCP وإعداده (Microsoft Learn)", "https://learn.microsoft.com/en-us/windows-server/networking/technologies/dhcp/quick-start-install-configure-dhcp-server"),
    "ms_dns": ("تثبيت خادم DNS وإعداده (Microsoft Learn)", "https://learn.microsoft.com/en-us/windows-server/networking/dns/quickstart-install-configure-dns-server"),
    "asterisk": ("Asterisk", "https://www.asterisk.org/downloads/"),
    "microsip": ("MicroSIP (هاتف SIP مجاني)", "https://www.microsip.org/"),
    "ws_voip": ("Wireshark: مكالمات VoIP و RTP", "https://www.wireshark.org/docs/wsug_html_chunked/ChTelVoipCalls.html"),
})
CREDIT = ("خطوات التجهيز مأخوذة من دليل الطلاب <i dir=\"ltr\">Protocol tutorials for Windows 7 and Windows Server 2012</i> "
          "لإعداد رياض الحمد وراضي أبوعبدالله وعاشق القحطاني. النص والصور هنا من عملنا.")
_LINE5 = lambda names, links: {"nodes": [(n, n, sub, ip, x, 0.5, k) for (n, sub, ip, k), x in zip(names, (0.07, 0.29, 0.5, 0.71, 0.93))], "links": links}
_FRAG_TOPO = _LINE5([("PC-A", "Windows 7", "189.120.1.58", "pc"), ("R1", "c3725", ".1.57 · .2.57", "router"), ("R2", "c3725", ".2.58 · .3.57", "router"),
                     ("R3", "c3725", ".3.58 · .4.57", "router"), ("PC-B", "Windows 7", "189.120.4.58", "pc")],
                    [("PC-A", "R1", "MTU 1400"), ("R1", "R2", "MTU 700"), ("R2", "R3", "MTU 380"), ("R3", "PC-B", "MTU 1400")])
_OPT_TOPO = {"nodes": _FRAG_TOPO["nodes"], "links": [(a, b, "MTU 1400") for a, b, _ in _FRAG_TOPO["links"]]}
_OSPF_TOPO = {"nodes": [("R2", "R2", "2.2.2.2", "شبكة PC2 189.8.64.0/20", 0.5, 0.12, "router"), ("R1", "R1", "1.1.1.1", "شبكة PC1 189.8.32.0/20", 0.5, 0.52, "router"),
                        ("R3", "R3", "3.3.3.3", "189.8.16.0/20", 0.12, 0.84, "router"), ("R4", "R4", "4.4.4.4", "189.8.48.0/20", 0.88, 0.84, "router")],
              "links": [("R1", "R2", "cost 1"), ("R1", "R3", "cost 2"), ("R1", "R4", "cost 2"), ("R2", "R3", "cost 5"), ("R2", "R4", "cost 7"), ("R3", "R4", "cost 3")]}
# أوامر وجداول، نفسها في اللغتين (content_en يستوردها من هنا)
_R1_OSPF = """R1(config)# interface f0/0
R1(config-if)# ip address 189.8.32.1 255.255.240.0
R1(config-if)# ip ospf cost 1
R1(config-if)# no shutdown
R1(config-if)# interface f0/1
R1(config-if)# ip address 189.8.80.1 255.255.240.0
R1(config-if)# ip ospf cost 1
R1(config-if)# no shutdown
R1(config-if)# interface f1/0
R1(config-if)# ip address 189.8.96.1 255.255.240.0
R1(config-if)# ip ospf cost 2
R1(config-if)# no shutdown
R1(config-if)# interface f2/0
R1(config-if)# ip address 189.8.112.1 255.255.240.0
R1(config-if)# ip ospf cost 2
R1(config-if)# no shutdown
R1(config-if)# router ospf 1
R1(config-router)# router-id 1.1.1.1
R1(config-router)# network 189.8.32.0 0.0.15.255 area 0
R1(config-router)# network 189.8.80.0 0.0.15.255 area 0
R1(config-router)# network 189.8.96.0 0.0.15.255 area 0
R1(config-router)# network 189.8.112.0 0.0.15.255 area 0
R1(config-router)# end
R1# write memory"""
_OSPF_PLAN = """Network / link      Subnet            Cost
PC1 network (R1)    189.8.32.0/20     1
PC2 network (R2)    189.8.64.0/20     1
PC3 network (R3)    189.8.16.0/20     1
PC4 network (R4)    189.8.48.0/20     1
R1 - R2             189.8.80.0/20     1
R1 - R3             189.8.96.0/20     2
R1 - R4             189.8.112.0/20    2
R2 - R3             189.8.128.0/20    5
R2 - R4             189.8.144.0/20    7
R3 - R4             189.8.160.0/20    3"""
_R1_FRAG = """R1(config)# interface f0/0
R1(config-if)# ip address 189.120.1.57 255.255.255.0
R1(config-if)# ip mtu 1400
R1(config-if)# no shutdown
R1(config-if)# interface f0/1
R1(config-if)# ip address 189.120.2.57 255.255.255.0
R1(config-if)# ip mtu 700
R1(config-if)# no shutdown
R1(config-if)# exit
R1(config)# ip route 189.120.3.0 255.255.255.0 189.120.2.58
R1(config)# ip route 189.120.4.0 255.255.255.0 189.120.2.58
R1(config)# end
R1# write memory"""
_FRAG_PLAN = """Router  Interface  Address           ip mtu
R1      f0/0       189.120.1.57/24   1400
R1      f0/1       189.120.2.57/24   700
R2      f0/0       189.120.2.58/24   700
R2      f0/1       189.120.3.57/24   380
R3      f0/0       189.120.3.58/24   380
R3      f0/1       189.120.4.57/24   1400"""

GUIDES += [
# ---------------------------------------------------------------- DHCP
{
 "slug": "dhcp", "course": "COS 370", "order": 7, "cap": "dhcp-vm", "status": "capture",
 "caps": [("dhcp-vm", "المعمل: Windows Server"), ("dhcp-router", "راوتر البيت")],
 "title": "DHCP: كيف يحصل الجهاز على عنوانه",
 "en": "DHCP",
 "summary": "نحوّل Windows Server إلى خادم DHCP، ونترك جهاز Windows 7 يطلب عنوانًا، ونشاهد رسائل DHCP الأربع في Wireshark. ثم نكرر التجربة مع راوتر البيت.",
 "learn": ["الرسائل الأربع: Discover و Offer و Request و ACK", "لماذا تُرسل أول رسالتين إلى 255.255.255.255", "ماذا تعني مدة الإيجار (Lease)", "أهم خيارات DHCP: القناع والبوابة و DNS"],
 "tools": [("wireshark", "الالتقاط"), ("vmware", "الجهازان الافتراضيان"), ("ws2025", "نظام الخادم (المعمل استخدم Windows Server 2012 R2)"), ("ms_dhcp", "دليل مايكروسوفت لإعداد DHCP")],
 "tool_note": "", "credit": CREDIT,
 "install": [
   ("ضع الجهازين على نفس شبكة VMware", "استخدم LAN Segment، حتى لا ترد خدمة DHCP الخاصة بـ VMware بدل خادمنا.", None),
   ("أعط الخادم عنوانًا ثابتًا", "خادمنا كان 189.120.0.58.", None),
   ("أضف دور DHCP Server", "من Server Manager ← Add roles and features ← DHCP Server، ثم أعد التشغيل إذا طلب. ونفس الشيء من PowerShell:", ("powershell", "Install-WindowsFeature DHCP -IncludeManagementTools")),
 ],
 "topo": {"nodes": [("A", "العميل", "Windows 7", "يأخذ 189.120.0.60", 0.18, 0.5, "pc"), ("B", "خادم DHCP", "Windows Server 2012 R2", "189.120.0.58", 0.82, 0.5, "server")],
          "links": [("A", "B", "UDP 68 ⇄ 67")]},
 "ip_note": "",
 "steps": [
   ("أنشئ Scope", "افتح Tools ← DHCP، ثم زر يمين على IPv4 ← New Scope. اكتب اسمًا ونطاق عناوين. اجعل مدة الإيجار قصيرة جدًا (استخدمنا دقيقتين) حتى يظهر التجديد في الالتقاط. وفي الخيارات أضف البوابة وخادم DNS.",
    ("text", "Range:        inside 189.120.0.0, the client got 189.120.0.60\nMask:         255.255.0.0\nLease:        2 minutes (120 s)\nRouter:       189.120.0.58\nDNS server:   189.120.0.58"), []),
   ("اجعل العميل تلقائيًا", "على Windows 7 افتح خصائص IPv4 للبطاقة واختر Obtain an IP address automatically، ونفس الشيء لـ DNS.", None, []),
   ("شغّل Wireshark على العميل", "اختر بطاقة الشبكة واكتب الفلتر:", ("wireshark", "dhcp"), [("dhcp", "يعرض DHCP فقط (في إصدارات Wireshark القديمة اسمه bootp)")]),
   ("اطلب عنوانًا جديدًا", "أطفئ البطاقة وشغلها مرة ثانية، أو نفّذ الأمرين:", ("cmd", "ipconfig /release\nipconfig /renew"), [("/release", "يعيد العنوان للخادم (DHCP Release)"), ("/renew", "يبدأ من جديد: Discover ثم Offer ثم Request ثم ACK")]),
   ("تأكد من النتيجة", "", ("cmd", "ipconfig /all"), [("DHCP Server", "يجب أن يظهر 189.120.0.58"), ("Lease Obtained / Expires", "الفرق بينهما دقيقتان")]),
   ("انتظر قليلًا ثم أوقف", "اترك الالتقاط يعمل دقيقة تقريبًا بعد الـ ACK: سترى العميل يجدد الإيجار من نفسه.", None, []),
   ("كرر في البيت", "على لابتوب متصل براوتر البيت نفّذ نفس الأمرين و Wireshark يلتقط. هذه المرة الراوتر هو خادم DHCP.", None, []),
 ],
 "filters": [("dhcp.option.dhcp == 1", "Discover فقط"), ("dhcp.option.dhcp == 5", "ACK فقط"), ("udp.port == 67", "كل ما يذهب للخادم أو يأتي منه")],
 "verify": ["Discover و Request يخرجان من 0.0.0.0", "Offer و ACK يحملان العنوان في Your IP", "الرسائل الأربع لها نفس رقم المعاملة"],
 "errors": [("العميل أخذ 169.254.x.x", "لم يرد أي خادم DHCP.", "تأكد أن الجهازين على نفس الـ LAN Segment وأن الـ Scope مفعّل."),
            ("العميل أخذ عنوانًا من نطاق آخر", "خدمة DHCP المدمجة في VMware ردت أولًا.", "استخدم LAN Segment، أو أوقف DHCP لتلك الـ VMnet من Virtual Network Editor.")] + COMMON_ERRORS,
 "refs": [RFC(2131, "DHCP"), RFC(2132, "DHCP options"), L["ms_dhcp"], L["ws_filters"]],
},
# ---------------------------------------------------------------- DNS
{
 "slug": "dns", "course": "COS 370", "order": 8, "cap": "dns-vm", "status": "capture",
 "caps": [("dns-vm", "المعمل: خادم DNS الخاص بنا"), ("dns-router", "البيت: DNS مزوّد الخدمة")],
 "title": "DNS: تحويل الاسم إلى عنوان",
 "en": "DNS",
 "summary": "نبني خادم DNS خاصًا بنا فيه منطقة اسمها fahad.com، ونسأله عن www.fahad.com من جهاز العميل، ثم نفتح صفحة الويب. وفي البيت نسأل DNS مزوّد الإنترنت بعض الأسئلة أيضًا.",
 "learn": ["سؤال DNS وجوابه", "أنواع السجلات: A و AAAA و PTR و MX", "ما هي المنطقة (Zone)", "لماذا يستخدم DNS المنفذ 53 على UDP"],
 "tools": [("wireshark", "الالتقاط"), ("vmware", "ثلاثة أجهزة افتراضية"), ("ws2025", "خادما DNS والويب (المعمل استخدم Windows Server 2012 R2)"), ("ms_dns", "دليل مايكروسوفت لإعداد DNS")],
 "tool_note": "", "credit": CREDIT,
 "install": [
   ("ثلاثة أجهزة على LAN Segment واحد", "العميل 189.120.0.57 (Windows 7)، وخادم DNS 189.120.0.58، وخادم الويب 189.120.0.59.", None),
   ("أضف دور DNS Server على .58", "من Server Manager ← Add roles and features ← DNS Server. أو:", ("powershell", "Install-WindowsFeature DNS -IncludeManagementTools")),
   ("أضف خادم ويب على .59", "ثبّت IIS وضع صفحة HTML صغيرة في مجلده:", ("powershell", "Install-WindowsFeature Web-Server -IncludeManagementTools")),
 ],
 "topo": {"nodes": [("A", "العميل", "Windows 7", "189.120.0.57", 0.14, 0.5, "pc"), ("D", "خادم DNS", "Windows Server", "189.120.0.58", 0.5, 0.5, "server"), ("W", "خادم الويب", "IIS", "189.120.0.59", 0.86, 0.5, "server")],
          "links": [("A", "D", "UDP 53"), ("D", "W", "")]},
 "ip_note": "العميل يكلم خادم الويب مباشرة على TCP 80، والخط في الرسم فقط يوضح أن الثلاثة على شبكة واحدة.",
 "steps": [
   ("أنشئ المنطقة", "في DNS Manager زر يمين على Forward Lookup Zones ← New Zone، وسمّها <code>fahad.com</code>. افتح المنطقة، زر يمين ← New Host، الاسم <code>www</code> والعنوان عنوان خادم الويب:",
    ("text", "Zone:   fahad.com\nHost:   www   →   189.120.0.59"), [("Forward zone", "اسم ← عنوان"), ("New Host (A)", "اسم واحد وعنوان IPv4 واحد")]),
   ("وجّه العميل لخادمنا", "في خصائص IPv4 عند العميل اجعل DNS المفضل 189.120.0.58. ونفس الشيء على خادم الويب.", None, []),
   ("التقط على العميل واسأل", "شغّل Wireshark بالفلتر بالأسفل، ثم:", ("cmd", "nslookup www.fahad.com"), [("nslookup", "يرسل السؤال ويطبع الجواب")]),
   ("افتح الصفحة", "في Internet Explorer اكتب الاسم بدل العنوان. يجب أن تفتح صفحة خادم الويب.", ("text", "http://www.fahad.com"), []),
   ("في البيت", "على لابتوب في شبكة البيت جرّب اسمًا موجودًا، واسمًا غير موجود، وسجل بريد:", ("cmd", "nslookup google.com\nnslookup hack2me.com\nnslookup -type=mx gmail.com"), [("-type=mx", "يسأل عن خوادم البريد للنطاق")]),
 ],
 "filters": [("dns", "DNS فقط"), ("dns.flags.response == 1", "الأجوبة فقط"), ("dns.flags.rcode == 3", "الأسماء غير الموجودة"), ("http", "طلب صفحة الويب")],
 "verify": ["الجواب له نفس رقم السؤال", "www.fahad.com ← 189.120.0.59", "الصفحة تفتح بالاسم"],
 "errors": [("nslookup يكتب Default Server: Unknown", "لا يوجد سجل عكسي (PTR) لعنوان خادم DNS نفسه.", "أضف Reverse Lookup Zone وسجل PTR، أو تجاهلها: البحث يعمل رغم ذلك."),
            ("Non-existent domain", "الاسم أو المنطقة مكتوبان بشكل مختلف.", "راجع اسم المنطقة وسجل الـ Host في DNS Manager.")] + COMMON_ERRORS,
 "refs": [RFC(1034, "DNS concepts"), RFC(1035, "DNS implementation"), RFC(3596, "AAAA records"), L["ms_dns"]],
},
# ---------------------------------------------------------------- VoIP
{
 "slug": "voip", "course": "COS 370", "order": 9, "cap": "voip", "status": "capture",
 "caps": [("voip", "مكالمة VoIP")],
 "title": "VoIP: مكالمة هاتفية بـ SIP و RTP",
 "en": "VoIP",
 "summary": "نجهز خادم هاتف Asterisk وهاتفين برمجيين، ونجري مكالمة قصيرة، ونرى كيف يجهز SIP المكالمة بينما ينقل RTP الصوت.",
 "learn": ["رسائل SIP: REGISTER و INVITE و 180 Ringing و 200 OK و BYE", "لماذا يرد الخادم على أول REGISTER بـ 401", "RTP وحزم الصوت كل 20 ms", "SDP: كيف يتفق الطرفان على المنافذ والترميز"],
 "tools": [("wireshark", "الالتقاط ونافذة VoIP Calls"), ("vmware", "ثلاثة أجهزة افتراضية"), ("asterisk", "خادم الهاتف (المعمل استخدم AsteriskNOW المبني على CentOS 7)"), ("microsip", "هاتف SIP برمجي متاح اليوم")],
 "tool_note": "المعمل استخدم X-Lite 3.0 على Windows 7. برنامج X-Lite لم يعد متاحًا، وأي هاتف SIP برمجي يؤدي نفس الدور.", "credit": CREDIT,
 "install": [
   ("أنشئ جهاز Asterisk", "جهاز افتراضي جديد بنوع Linux / CentOS 7 64-bit. أثناء التثبيت أوقف DHCP وأعطه عنوانًا ثابتًا: استخدمنا 189.120.0.59.", None),
   ("أضف رقمين", "افتح عنوان الخادم في المتصفح وادخل صفحة الإدارة. أضف المستخدمين 6000 و 6001.", None),
   ("ثبّت الهاتف البرمجي على جهازي Windows 7", "الحساب 6000 على 189.120.0.57 و 6001 على 189.120.0.58. النطاق <code>localhost.localdomain</code> والـ Proxy عنوان الخادم.", None),
 ],
 "topo": {"nodes": [("A", "الهاتف 6001", "Windows 7", "189.120.0.58", 0.14, 0.5, "pc"), ("S", "Asterisk", "SIP 5060", "189.120.0.59", 0.5, 0.5, "server"), ("C", "الهاتف 6000", "Windows 7", "189.120.0.57", 0.86, 0.5, "pc")],
          "links": [("A", "S", "SIP + RTP"), ("S", "C", "SIP + RTP")]},
 "ip_note": "",
 "steps": [
   ("ابدأ الالتقاط على أحد الهاتفين", "التقطنا على جهاز 6000 (189.120.0.57). ابدأ قبل فتح الهاتف البرمجي حتى يكون التسجيل في الملف أيضًا.", ("wireshark", "sip || rtp || rtcp"), [("sip", "تجهيز المكالمة"), ("rtp", "الصوت"), ("rtcp", "تقارير عن تيار الصوت")]),
   ("اتصل على 6000 من 6001", "اكتب 6000 واضغط اتصال. رد من الجهاز الآخر، وتكلم ثواني، ثم أغلق.", None, []),
   ("افتح المكالمة في Wireshark", "Telephony ← VoIP Calls، اختر المكالمة ثم Flow Sequence. ومن Telephony ← RTP ← RTP Streams تظهر تيارات الصوت.", None, []),
 ],
 "filters": [("sip.Method == \"INVITE\"", "طلب المكالمة"), ("sip.Status-Code == 401", "طلبات كلمة المرور"), ("rtp.ssrc == 0xe1fa95ab", "تيار صوت واحد")],
 "verify": ["REGISTER ينتهي بـ 200 OK", "INVITE ← 180 Ringing ← 200 OK ← ACK", "حزم RTP كل 20 ms", "BYE ينهي المكالمة"],
 "errors": [("404 Not Found عند تسجيل الهاتف", "الخادم لم يجهز بعد، أو المستخدم غير موجود.", "أعد تشغيل جهاز Asterisk وتأكد من رقم المستخدم."),
            ("المكالمة تتصل لكن بلا صوت", "جدار الحماية يمنع منافذ RTP.", "اسمح للهاتف البرمجي في جدار حماية Windows على الجهازين.")] + COMMON_ERRORS,
 "refs": [RFC(3261, "SIP"), RFC(3550, "RTP and RTCP"), RFC(4566, "SDP"), RFC(3551, "RTP audio profile (G.711)"), L["ws_voip"]],
},
# ---------------------------------------------------------------- OSPF WAN
{
 "slug": "ospf-wan", "course": "COS 372", "order": 13, "cap": "ospf-wan", "status": "capture",
 "caps": [("ospf-wan", "خط R1–R2")],
 "title": "شبكة WAN بـ OSPF في GNS3",
 "en": "WAN using OSPF",
 "summary": "أربعة راوترات وأربع شبكات وتكلفة مختلفة لكل خط. نترك OSPF يبني المسارات بنفسه، ونشاهد الراوترات تتعرف على بعض على خط واحد.",
 "learn": ["تقسيم العناوين بـ /20", "تكلفة OSPF وأقصر مسار", "Hello و DB Description و LS Request و LS Update و LS Acknowledge", "فحص المسارات بأوامر show"],
 "tools": [("gns3", "الراوترات والسويتشات وأجهزة VPCS"), ("wireshark", "الالتقاط من خط في GNS3")],
 "tool_note": "الراوترات Cisco c3725 (IOS 12.4). صور Cisco تحتاج ترخيصًا: استخدم الصورة من معمل الجامعة أو Cisco Modeling Labs.",
 "install": [("ابنِ الشبكة", "أربعة راوترات R1–R4 متصلة ببعض، وعلى كل راوتر سويتش وجهاز VPCS لشبكته.", None)],
 "topo": _OSPF_TOPO,
 "ip_note": "التكلفة مضبوطة بـ ip ospf cost على طرفي كل خط.",
 "steps": [
   ("خطط العناوين", "كل شبكة وكل خط له /20 خاص (القناع 255.255.240.0):", ("text", _OSPF_PLAN), []),
   ("اضبط R1", "بقية الراوترات بنفس الطريقة بعناوينها وتكلفتها و Router ID الخاص (2.2.2.2 و 3.3.3.3 و 4.4.4.4):", ("cisco", _R1_OSPF),
    [("ip ospf cost", "تكلفة الخروج من هذا المنفذ، و OSPF يجمعها على طول المسار"), ("router-id", "اسم الراوتر داخل OSPF"), ("network … 0.0.15.255 area 0", "شغّل OSPF على المنافذ التي في هذا الـ /20")]),
   ("أعط كل جهاز عنوانًا", "على VPCS:", ("text", "PC1> ip 189.8.32.2/20 189.8.32.1\nPC1> save"), [("ip", "العنوان/البادئة ثم البوابة")]),
   ("التقط على R1–R2 ثم شغّل الراوترات", "زر يمين على خط R1 f0/1 – R2 f0/1 ← Start capture، ثم شغّل الراوترات حتى تلتقط أول رسائل Hello.", ("wireshark", "ospf"), []),
   ("افحص وجرّب", "", ("cisco", "R1# show ip ospf neighbor\nR1# show ip route ospf\nPC1> ping 189.8.64.2"), [("show ip ospf neighbor", "كل جار يجب أن يكون FULL"), ("show ip route ospf", "مسارات عليها O، تعلمها الراوتر من OSPF")]),
 ],
 "filters": [("ospf.msg == 1", "Hello فقط"), ("ospf.msg == 4", "LS Update فقط"), ("icmp", "تجربة ping")],
 "verify": ["الجيران FULL", "كل راوتر عنده مسار O لكل شبكة", "PC1 يصل إلى PC2 بـ ping"],
 "errors": [("الجيران لا يظهرون أبدًا", "قيمة Hello أو Dead أو القناع أو الـ Area مختلفة بين الطرفين.", "قارن show ip ospf interface على الراوترين."),
            ("شبكة ناقصة من جدول التوجيه", "أمر network لا يغطي ذلك المنفذ.", "راجع العنوان والـ wildcard ‏0.0.15.255 في router ospf.")],
 "refs": [RFC(2328, "OSPF version 2"), L["gns3doc"], L["cml"], L["ws_filters"]],
},
# ---------------------------------------------------------------- IP fragmentation
{
 "slug": "ip-fragmentation", "course": "COS 372", "order": 14, "cap": "frag-a-r1", "status": "capture",
 "caps": [("frag-a-r1", "خط PC-A – R1 · MTU 1400"), ("frag-r1-r2", "خط R1 – R2 · MTU 700"), ("frag-r2-r3", "خط R2 – R3 · MTU 380"), ("frag-r3-b", "خط R3 – PC-B · MTU 1400")],
 "title": "تجزئة IP عبر ثلاثة راوترات",
 "en": "IP fragmentation",
 "summary": "نرسل ping واحدًا حجمه 1400 بايت عبر خطوط الـ MTU فيها يصغر خطوة بخطوة، ونلتقط كل خط، ونرى كيف تقطّع الراوترات الحزمة.",
 "learn": ["ماذا يحدد الـ MTU", "حقول ID و MF و Fragment Offset", "لماذا يُحسب الـ Offset بوحدات 8 بايت", "من يجمع القطع مرة ثانية"],
 "tools": [("gns3", "ثلاثة راوترات"), ("vmware", "جهازا Windows 7"), ("wireshark", "التقاط لكل خط")],
 "tool_note": "الراوترات Cisco c3725 (IOS 12.4).",
 "install": [("ابنِ خطًا من ثلاثة راوترات", "PC-A – R1 – R2 – R3 – PC-B. الجهازان أجهزة Windows 7 افتراضية في VMware، مضافة إلى شبكة GNS3.", None)],
 "topo": _FRAG_TOPO,
 "ip_note": "",
 "steps": [
   ("خطط الـ MTU", "", ("text", _FRAG_PLAN), []),
   ("اضبط R1", "R2 و R3 بنفس الطريقة بقيم الجدول، مع مسارات ثابتة للشبكات التي لا يتصلان بها:", ("cisco", _R1_FRAG),
    [("ip mtu 700", "أكبر حزمة IP يسمح بها هذا المنفذ"), ("ip route", "مسار ثابت لشبكة خلف الراوتر التالي")]),
   ("جهّز الجهازين", "عنوان ثابت وبوابة و MTU 1400 على كل جهاز (PC-B عنوانه 189.120.4.58 وبوابته 189.120.4.57):",
    ("cmd", "netsh interface ip set address \"Local Area Connection\" static 189.120.1.58 255.255.255.0 189.120.1.57\nnetsh interface ipv4 set subinterface \"Local Area Connection\" mtu=1400 store=persistent"), []),
   ("التقط الخطوط الأربعة وأرسل ping كبيرًا", "شغّل الالتقاط على كل خط في GNS3، ثم على PC-A:", ("cmd", "ping -l 1372 -n 1 189.120.4.58"),
    [("-l 1372", "1372 بايت بيانات + 8 ICMP + 20 IP = 1400"), ("-n 1", "طلب واحد فقط")]),
   ("اقرأ القطع", "في كل التقاط افتح طبقة IPv4 وانظر إلى Identification و More fragments و Fragment offset.", ("wireshark", "ip.flags.mf == 1 || ip.frag_offset > 0"), []),
 ],
 "filters": [("ip.id == 0x0087", "كل قطع الطلب"), ("ip.flags.mf == 1", "القطع غير الأخيرة")],
 "verify": ["نفس الـ ID في كل القطع", "القطعة الأخيرة فقط فيها MF = 0", "الـ Offset × 8 = مكان بداية القطعة"],
 "errors": [("Packet needs to be fragmented but DF set", "تم تشغيل ping مع ‎-f.", "شغّله بدون ‎-f حتى تسمح للراوترات بتقسيم الحزمة."),
            ("لا توجد قطع على أحد الخطوط", "الحزمة أصغر من MTU ذلك الخط.", "راجع ip mtu على منافذ الراوتر بأمر show ip interface.")],
 "refs": [RFC(791, "Internet Protocol"), L["gns3doc"], L["ws_filters"]],
},
# ---------------------------------------------------------------- OSPF header
{
 "slug": "ospf-header", "course": "COS 372", "order": 15, "cap": "ospf-header", "status": "capture",
 "caps": [("ospf-header", "خط R1–R2")],
 "title": "داخل هيدر OSPF",
 "en": "OSPF header",
 "summary": "على نفس الشبكة ذات الراوترات الأربعة، نلتقط لحظة تشغيل الراوترات ونقرأ رسالتين حقلًا حقلًا: LS Update من R1، ورسائل Hello بعد أن صار الراوتران جيرانًا.",
 "learn": ["هيدر OSPF وطوله 24 بايت", "ماذا يقول Router-LSA عن كل رابط", "Link ID و Link Data في رابط Transit", "الـ DR والـ BDR في Hello"],
 "tools": [("gns3", "مشروع OSPF"), ("wireshark", "الالتقاط")],
 "tool_note": "",
 "install": [("انسخ مشروع OSPF WAN", "نفس الراوترات الأربعة والعناوين و Router ID والتكلفة.", None)],
 "topo": _OSPF_TOPO,
 "ip_note": "",
 "steps": [
   ("التقط على R1–R2 ثم شغّل كل الراوترات", "ابدأ الالتقاط على خط R1 f0/1 – R2 f0/1 أولًا، ثم شغّل الراوترات واتركه دقيقتين ونصف تقريبًا.", ("wireshark", "ospf"), []),
   ("ابحث عن LS Update من R1", "الإطار 51 يحمل Router-LSA الخاص بـ R1. افتحه واقرأ الهيدر ثم الـ LSA:", ("wireshark", "frame.number == 51"), []),
   ("ابحث عن رسائل Hello", "الإطاران 102 و 103 هما Hello من R1 و R2 بعد أن صارا جيرانًا FULL.", ("wireshark", "ospf.msg == 1"), []),
   ("قارن مع الراوترات", "", ("cisco", "R1# show ip ospf database router 1.1.1.1\nR2# show ip ospf interface fa0/1\nR1# show ip ospf neighbor"),
    [("database router", "يجب أن يظهر نفس رقم التسلسل والـ Checksum والروابط التي في الإطار 51"), ("ip ospf interface", "يوضح من هو الـ DR والـ BDR على هذا الخط")]),
 ],
 "filters": [("ospf.msg == 4", "LS Update"), ("ospf.lsa == 1", "Router-LSA"), ("ip.dst == 224.0.0.6", "الرسائل الموجهة للـ DR والـ BDR")],
 "verify": ["الهيدر في الإطار 51 طوله 24 بايت", "الـ LSA في الإطار 51 يطابق show ip ospf database", "Hello يذكر نفس الـ DR والـ BDR في show ip ospf interface"],
 "errors": [("الروابط Transit وليست point-to-point", "FastEthernet شبكة Broadcast، فينتخب OSPF راوترًا DR.", "هذا متوقع هنا. على خط Serial ستظهر point-to-point.")],
 "refs": [RFC(2328, "OSPF version 2 (section A.3)"), L["gns3doc"]],
},
# ---------------------------------------------------------------- IP options
{
 "slug": "ip-options", "course": "COS 372", "order": 16, "cap": "ip-options-rr", "status": "capture",
 "caps": [("ip-options-rr", "Record Route · أربعة خطوط"), ("ip-options-ts", "Timestamp · أربعة خطوط")],
 "title": "خيارات IP: Record Route و Timestamp",
 "en": "IP options",
 "summary": "بأمري ping -r و ping -s نطلب من كل راوتر أن يكتب عنوانه، أو عنوانه والوقت، داخل هيدر IP، ونشاهد الهيدر يكبر ويمتلئ خطًا بعد خط.",
 "learn": ["متى يكون هيدر IP أطول من 20 بايت", "خيار Record Route: النوع والطول والمؤشر", "ماذا يحدث حين تنتهي الخانات", "خيار Timestamp وعداد Overflow"],
 "tools": [("gns3", "الراوترات الثلاثة من مشروع التجزئة"), ("vmware", "جهازا Windows 7"), ("wireshark", "الالتقاط على الخطوط الأربعة")],
 "tool_note": "",
 "install": [("انسخ مشروع التجزئة", "اضبط ip mtu 1400 على كل منافذ الراوترات حتى لا تُجزّأ أي حزمة هذه المرة.", ("cisco", "R2(config)# interface f0/1\nR2(config-if)# ip mtu 1400"))],
 "topo": _OPT_TOPO,
 "ip_note": "",
 "steps": [
   ("التقط الخطوط الأربعة", "شغّل الالتقاط على كل خط. الملف في هذه الصفحة يجمع الأربعة، وكل إطار يحتفظ باسم خطه.", None, []),
   ("Record Route", "من PC-A:", ("cmd", "ping -r 4 189.120.4.58"), [("-r 4", "احجز 4 خانات للعناوين في الهيدر")]),
   ("تجربتان إضافيتان", "", ("cmd", "ping -r 9 -n 1 189.120.4.57\nping -r 2 -n 1 189.120.4.58"), [("-r 9 إلى راوتر", "الراوتر ينسخ الخيار في رده، فيُسجَّل طريق العودة أيضًا"), ("-r 2", "خانات أقل من عدد الراوترات")]),
   ("Timestamp", "", ("cmd", "ping -s 4 -n 2 189.120.4.58\nping -s 4 -n 1 189.120.4.57"), [("-s 4", "احجز 4 أزواج عنوان + وقت")]),
   ("اقرأ الخيار", "افتح طبقة IPv4 لنفس الحزمة على كل خط وقارن الـ Pointer.", ("wireshark", "ip.opt.type == 7"), []),
 ],
 "filters": [("ip.opt.type == 7", "Record Route"), ("ip.opt.type == 68", "Timestamp"), ("ip.hdr_len > 20", "أي حزمة فيها خيارات")],
 "verify": ["طول الهيدر 40 مع ping -r 4", "الـ Pointer يزيد 4 عند كل راوتر", "مؤشر Timestamp يزيد 8"],
 "errors": [("ping لا يطبع Route:", "Windows لم ينسخ الخيار في رده.", "اعمل ping لعنوان راوتر كما في تجربة ‎-r 9، أو اقرأ المسار من الطلب في Wireshark.")],
 "refs": [RFC(791, "Internet Protocol (section 3.1, options)"), L["gns3doc"]],
},
]

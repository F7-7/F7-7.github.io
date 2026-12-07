"""Field-level dissection of captured frames, with byte offsets.

Everything shown on the site about a frame comes from here, read straight from
the capture bytes. Nothing is typed in by hand.
"""
import ipaddress, struct
from scapy.all import rdpcap

ETYPES = {0x0800: "IPv4", 0x0806: "ARP", 0x8100: "802.1Q", 0x86DD: "IPv6", 0x9000: "Loopback"}
IPPROTO = {1: "ICMP", 6: "TCP", 17: "UDP", 89: "OSPF"}


def F(name, off, ln, value, note=""):
    return {"name": name, "off": off, "len": ln, "value": value, "note": note}


def mac(b):
    return ":".join(f"{x:02x}" for x in b)


def ip4(b):
    return ".".join(str(x) for x in b)


def tcp_flags(v):
    names = [(0x01, "FIN"), (0x02, "SYN"), (0x04, "RST"), (0x08, "PSH"), (0x10, "ACK"), (0x20, "URG")]
    return " ".join(n for bit, n in names if v & bit) or "-"


def dissect(raw):
    """Return (layers, summary). Each layer: {name, off, len, fields[]}."""
    layers, s = [], {}
    b = raw
    if len(b) < 14:
        return layers, s
    et = struct.unpack("!H", b[12:14])[0]
    eth = {"name": "Ethernet II" if et >= 0x600 else "IEEE 802.3", "off": 0, "len": 14, "fields": [
        F("Destination MAC", 0, 6, mac(b[0:6])),
        F("Source MAC", 6, 6, mac(b[6:12])),
    ]}
    s.update(dst_mac=mac(b[0:6]), src_mac=mac(b[6:12]))
    off = 12
    if et == 0x8100:
        tci = struct.unpack("!H", b[14:16])[0]
        eth["fields"].append(F("TPID", 12, 2, "0x8100", "802.1Q tag"))
        layers.append(eth)
        vid, pcp, dei = tci & 0x0FFF, tci >> 13, (tci >> 12) & 1
        layers.append({"name": "802.1Q VLAN tag", "off": 12, "len": 4, "fields": [
            F("TPID", 12, 2, "0x8100"),
            F("PCP · DEI · VID", 14, 2, f"PCP={pcp} · DEI={dei} · VID={vid}", f"TCI=0x{tci:04x}"),
        ]})
        s["vlan"] = vid
        off = 16
        et = struct.unpack("!H", b[16:18])[0]
        layers[-2]["len"] = 18
    else:
        layers.append(eth)
    if et < 0x600:  # 802.3 length field -> LLC
        layers[0]["fields"].append(F("Length", off, 2, str(et)))
        d = b[0:6]
        kind = {"01:80:c2:00:00:00": "STP BPDU (IEEE)", "01:00:0c:cc:cc:cd": "PVST+ BPDU (Cisco)",
                "01:00:0c:cc:cc:cc": "CDP / VTP / DTP (Cisco)"}.get(mac(d), "LLC")
        layers.append({"name": kind, "off": off + 2, "len": len(b) - off - 2, "fields": [
            F("DSAP · SSAP · Control", off + 2, 3, f"0x{b[off+2]:02x} · 0x{b[off+3]:02x} · 0x{b[off+4]:02x}")]})
        s.update(proto=kind.split(" ")[0], info=kind)
        return layers, s
    layers[-1]["fields"].append(F("EtherType", off, 2, f"0x{et:04x}", ETYPES.get(et, "")))
    p = off + 2
    s["ethertype"] = ETYPES.get(et, hex(et))
    if et == 0x0806:
        op = struct.unpack("!H", b[p+6:p+8])[0]
        f = [F("Hardware type", p, 2, f"0x{struct.unpack('!H', b[p:p+2])[0]:04x}", "Ethernet"),
             F("Protocol type", p+2, 2, f"0x{struct.unpack('!H', b[p+2:p+4])[0]:04x}", "IPv4"),
             F("HW size · Proto size", p+4, 2, f"{b[p+4]} · {b[p+5]}"),
             F("Opcode", p+6, 2, str(op), "Request" if op == 1 else "Reply"),
             F("Sender MAC", p+8, 6, mac(b[p+8:p+14])),
             F("Sender IP", p+14, 4, ip4(b[p+14:p+18])),
             F("Target MAC", p+18, 6, mac(b[p+18:p+24])),
             F("Target IP", p+24, 4, ip4(b[p+24:p+28]))]
        layers.append({"name": "ARP", "off": p, "len": 28, "fields": f})
        if len(b) > p + 28:
            layers.append({"name": "Padding", "off": p+28, "len": len(b)-p-28, "fields": [F("Padding", p+28, len(b)-p-28, f"{len(b)-p-28} bytes")]})
        s.update(proto="ARP", src=ip4(b[p+14:p+18]), dst=ip4(b[p+24:p+28]),
                 info=(f"Who has {ip4(b[p+24:p+28])}? Tell {ip4(b[p+14:p+18])}" if op == 1 else f"{ip4(b[p+14:p+18])} is at {mac(b[p+8:p+14])}"))
        return layers, s
    if et != 0x0800:
        s.update(proto=ETYPES.get(et, hex(et)), info="Cisco keepalive" if et == 0x9000 else "")
        return layers, s
    if et == 0x0800:
        return ipv4(b, p, layers, s)
    return layers, s


def ipv4(b, p, layers, s):
    ihl = (b[p] & 0x0F) * 4
    tot = struct.unpack("!H", b[p+2:p+4])[0]
    tot_note = ""
    if tot == 0 or tot > len(b) - p:
        tot_note = "0 في الالتقاط: كرت الشبكة يعبّيها بعدين (TCP Segmentation Offload)" if tot == 0 else "أكبر من الإطار"
        s["tso"] = tot == 0
        tot = len(b) - p
    proto = b[p+9]
    f = [F("Version · IHL", p, 1, f"4 · {ihl} bytes"),
         F("DSCP · ECN", p+1, 1, f"0x{b[p+1]:02x}"),
         F("Total length", p+2, 2, str(struct.unpack("!H", b[p+2:p+4])[0]), tot_note),
         F("Identification", p+4, 2, f"0x{struct.unpack('!H', b[p+4:p+6])[0]:04x}"),
         F("Flags · Fragment offset", p+6, 2, f"0x{struct.unpack('!H', b[p+6:p+8])[0]:04x}"),
         F("TTL", p+8, 1, str(b[p+8])),
         F("Protocol", p+9, 1, f"{proto}", IPPROTO.get(proto, "")),
         F("Header checksum", p+10, 2, f"0x{struct.unpack('!H', b[p+10:p+12])[0]:04x}"),
         F("Source IP", p+12, 4, ip4(b[p+12:p+16])),
         F("Destination IP", p+16, 4, ip4(b[p+16:p+20]))]
    fw = struct.unpack("!H", b[p+6:p+8])[0]
    df, mf, foff = (fw >> 14) & 1, (fw >> 13) & 1, (fw & 0x1FFF) * 8
    f[4]["note"] = f"DF={df} · MF={mf} · offset {fw & 0x1FFF} × 8 = {foff}"
    layers.append({"name": "IPv4", "off": p, "len": ihl, "fields": f})
    s.update(src=ip4(b[p+12:p+16]), dst=ip4(b[p+16:p+20]), ttl=b[p+8], ihl=ihl, ip_len=tot, ip_id=f"0x{struct.unpack('!H', b[p+4:p+6])[0]:04x}",
             df=df, mf=mf, frag_off=foff, ip_ck=f"0x{struct.unpack('!H', b[p+10:p+12])[0]:04x}")
    if ihl > 20:
        ip_options(b, p + 20, p + ihl, f, s)
    q = p + ihl
    end = p + tot  # ignore Ethernet padding
    if foff > 0:
        n = end - q
        layers.append({"name": "Fragment data", "off": q, "len": n, "fields": [F("Data", q, n, f"{n} bytes", f"bytes {foff}–{foff + n - 1} of the original payload")]})
        s.update(proto="IPv4", frag_data=n, info=f"Fragment ID={s['ip_id']} offset={foff} MF={mf} · {n} data bytes")
        if end < len(b):
            layers.append({"name": "Ethernet padding", "off": end, "len": len(b)-end, "fields": [F("Padding", end, len(b)-end, f"{len(b)-end} bytes")]})
        return layers, s
    if mf:
        s["frag_data"] = end - q
    if proto == 89:
        ospf(b, q, end, layers, s)
    elif proto == 6:
        sp, dp, seq, ack = struct.unpack("!HHII", b[q:q+12])
        hl = (b[q+12] >> 4) * 4
        fl = b[q+13]
        win = struct.unpack("!H", b[q+14:q+16])[0]
        ck = struct.unpack("!H", b[q+16:q+18])[0]
        plen = end - q - hl
        f = [F("Source port", q, 2, str(sp)), F("Destination port", q+2, 2, str(dp)),
             F("Sequence number", q+4, 4, str(seq)), F("Acknowledgment number", q+8, 4, str(ack)),
             F("Header length · Flags", q+12, 2, f"{hl} bytes · {tcp_flags(fl)}"),
             F("Window", q+14, 2, str(win)), F("Checksum", q+16, 2, f"0x{ck:04x}"),
             F("Urgent pointer", q+18, 2, str(struct.unpack('!H', b[q+18:q+20])[0]))]
        if hl > 20:
            f.append(F("Options", q+20, hl-20, f"{hl-20} bytes"))
        layers.append({"name": "TCP", "off": q, "len": hl, "fields": f})
        pl = b[q+hl:end]
        if plen > 0:
            txt = pl.decode("latin-1")
            layers.append({"name": "Payload", "off": q+hl, "len": plen, "fields": [F("Data", q+hl, plen, f"{plen} bytes")]})
            s["payload_txt"] = txt
        s.update(proto="TCP", sport=sp, dport=dp, seq=seq, ack=ack, flags=tcp_flags(fl), win=win, plen=plen)
        first = (s.get("payload_txt") or "").split("\r\n")[0][:70]
        s["info"] = f"{sp} → {dp} [{tcp_flags(fl)}] Seq={seq} Ack={ack} Len={plen}" + (f"  ·  {first}" if first else "")
    elif proto == 1:
        t, c = b[q], b[q+1]
        ck, iid, isq = struct.unpack("!HHH", b[q+2:q+8])
        dlen = end - q - 8
        f = [F("Type", q, 1, str(t), {8: "Echo request", 0: "Echo reply"}.get(t, "")), F("Code", q+1, 1, str(c)),
             F("Checksum", q+2, 2, f"0x{ck:04x}"), F("Identifier", q+4, 2, str(iid)), F("Sequence", q+6, 2, str(isq))]
        layers.append({"name": "ICMP", "off": q, "len": 8, "fields": f})
        if dlen > 0:
            layers.append({"name": "ICMP data", "off": q+8, "len": dlen, "fields": [F("Data", q+8, dlen, b[q+8:end].decode('latin-1'))]})
        name = {8: "Echo request", 0: "Echo reply", 3: "Destination unreachable", 11: "Time exceeded"}.get(t, "type " + str(t))
        s.update(proto="ICMP", icmp_type=t, icmp_id=iid, icmp_seq=isq, icmp_ck=f"0x{ck:04x}", icmp_dlen=dlen,
                 info=(f"{name} id={iid} seq={isq} ttl={b[p+8]}" if t in (0, 8) else f"{name} (code {c}) ttl={b[p+8]}") + (f"  ·  first fragment, MF=1" if mf else ""))
    elif proto == 17:
        sp, dp, ul, uck = struct.unpack("!HHHH", b[q:q+8])
        layers.append({"name": "UDP", "off": q, "len": 8, "fields": [F("Source port", q, 2, str(sp)), F("Destination port", q+2, 2, str(dp)), F("Length", q+4, 2, str(ul)), F("Checksum", q+6, 2, f"0x{uck:04x}")]})
        s.update(proto="UDP", sport=sp, dport=dp, ulen=ul, info=f"UDP {sp} → {dp} Len={ul - 8}")
        u, ue = q + 8, end
        ports = (sp, dp)
        if 67 in ports and 68 in ports:
            dhcp(b, u, ue, layers, s)
        elif 53 in ports:
            dns(b, u, ue, layers, s)
        elif 5060 in ports:
            txt = b[u:ue].decode("latin-1")
            layers.append({"name": "SIP", "off": u, "len": ue - u, "fields": [F("Start line", u, len(txt.split("\r\n")[0]), txt.split("\r\n")[0])]})
            s.update(proto="SIP", payload_txt=txt, sip=txt.split("\r\n")[0], info=txt.split("\r\n")[0][:90])
        elif ue - u >= 8 and b[u] >> 6 == 2 and min(ports) > 1024:
            rtp(b, u, ue, layers, s)
    if end < len(b):
        layers.append({"name": "Ethernet padding", "off": end, "len": len(b)-end, "fields": [F("Padding", end, len(b)-end, f"{len(b)-end} bytes")]})
    return layers, s


def ip_options(b, o, end, f, s):
    """Record Route (7) and Timestamp (68). Adds fields to the IPv4 layer and s['opt']."""
    while o < end:
        typ = b[o]
        if typ == 0:
            f.append(F("Option: End of list", o, end - o, f"{end - o} byte(s) of 00"))
            break
        if typ == 1:
            f.append(F("Option: No operation", o, 1, "1")); o += 1; continue
        ln, ptr = b[o+1], b[o+2]
        if typ == 7:
            addrs = [ip4(b[o+3+4*i:o+7+4*i]) for i in range((ln - 3) // 4)]
            rec = [a for a in addrs[:(ptr - 4) // 4]]
            f.append(F("Option: Record Route", o, ln, f"Type 7 · Length {ln} · Pointer {ptr}", f"{len(addrs)} slots, {len(rec)} filled"))
            for i, a in enumerate(addrs):
                f.append(F(f"  Slot {i + 1}", o+3+4*i, 4, a, "" if i < len(rec) else "empty"))
            s["opt"] = {"type": 7, "len": ln, "ptr": ptr, "slots": len(addrs), "rec": rec}
        elif typ == 68:
            of, fl = b[o+3] >> 4, b[o+3] & 15
            f.append(F("Option: Timestamp", o, ln, f"Type 68 · Length {ln} · Pointer {ptr}", f"Overflow {of} · Flag {fl}"))
            pairs = []
            step = 8 if fl in (1, 3) else 4
            for i in range((ln - 4) // step):
                a = o + 4 + i * step
                if step == 8:
                    pairs.append((ip4(b[a:a+4]), struct.unpack("!I", b[a+4:a+8])[0]))
                    f.append(F(f"  Entry {i + 1}", a, 8, f"{pairs[-1][0]} · {pairs[-1][1]} ms"))
                else:
                    pairs.append((None, struct.unpack("!I", b[a:a+4])[0]))
                    f.append(F(f"  Entry {i + 1}", a, 4, f"{pairs[-1][1]} ms"))
            s["opt"] = {"type": 68, "len": ln, "ptr": ptr, "of": of, "flag": fl, "pairs": pairs}
        else:
            f.append(F(f"Option type {typ}", o, max(ln, 1), f"Length {ln}"))
        o += max(ln, 1)


DHCP_T = {1: "Discover", 2: "Offer", 3: "Request", 4: "Decline", 5: "ACK", 6: "NAK", 7: "Release", 8: "Inform"}
DHCP_O = {1: "Subnet mask", 3: "Router", 6: "DNS server", 12: "Host name", 15: "Domain name", 50: "Requested IP", 51: "Lease time",
          53: "Message type", 54: "Server identifier", 55: "Parameter request list", 58: "Renewal (T1)", 59: "Rebinding (T2)",
          60: "Vendor class", 61: "Client identifier", 81: "Client FQDN", 255: "End"}


def dhcp(b, u, ue, layers, s):
    xid = struct.unpack("!I", b[u+4:u+8])[0]
    f = [F("Op", u, 1, str(b[u]), "Boot Request" if b[u] == 1 else "Boot Reply"),
         F("Hardware type · length · hops", u+1, 3, f"{b[u+1]} · {b[u+2]} · {b[u+3]}"),
         F("Transaction ID", u+4, 4, f"0x{xid:08x}"),
         F("Seconds · Flags", u+8, 4, f"{struct.unpack('!H', b[u+8:u+10])[0]} · 0x{struct.unpack('!H', b[u+10:u+12])[0]:04x}", "broadcast" if b[u+10] & 0x80 else "unicast"),
         F("Client IP (ciaddr)", u+12, 4, ip4(b[u+12:u+16])), F("Your IP (yiaddr)", u+16, 4, ip4(b[u+16:u+20])),
         F("Server IP (siaddr)", u+20, 4, ip4(b[u+20:u+24])), F("Relay IP (giaddr)", u+24, 4, ip4(b[u+24:u+28])),
         F("Client MAC (chaddr)", u+28, 16, mac(b[u+28:u+34]), "6 bytes + 10 bytes padding"),
         F("Server name · Boot file", u+44, 192, "empty" if not any(b[u+44:u+236]) else "set"),
         F("Magic cookie", u+236, 4, b[u+236:u+240].hex(" "))]
    layers.append({"name": "DHCP", "off": u, "len": 240, "fields": f})
    o, opts, of = u + 240, {}, []
    while o < ue:
        c = b[o]
        if c == 0:
            o += 1; continue
        if c == 255:
            of.append(F("Option 255 · End", o, 1, "ff")); o += 1; break
        ln = b[o+1]; v = b[o+2:o+2+ln]
        if c == 53: val = f"{v[0]} = {DHCP_T.get(v[0], '?')}"
        elif c in (1, 3, 6, 50, 54) and ln % 4 == 0: val = ", ".join(ip4(v[i:i+4]) for i in range(0, ln, 4))
        elif c in (51, 58, 59): n = struct.unpack("!I", v)[0]; val = f"{n} s"
        elif c in (12, 15, 60): val = v.decode("latin-1")
        elif c == 55: val = " ".join(str(x) for x in v)
        elif c == 61 and ln == 7: val = f"type {v[0]} · {mac(v[1:])}"
        else: val = v.hex(" ")
        opts[c] = val
        of.append(F(f"Option {c} · {DHCP_O.get(c, 'option')}", o, ln + 2, val))
        o += ln + 2
    if of:
        layers.append({"name": "DHCP options", "off": u + 240, "len": o - u - 240, "fields": of})
    t = int(opts.get(53, "0").split()[0])
    s.update(proto="DHCP", dhcp_type=DHCP_T.get(t, "?"), xid=f"0x{xid:08x}", yiaddr=ip4(b[u+16:u+20]), ciaddr=ip4(b[u+12:u+16]),
             chaddr=mac(b[u+28:u+34]), opts=opts, info=f"DHCP {DHCP_T.get(t, '?')} · Transaction ID 0x{xid:08x}")


DNS_T = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 28: "AAAA", 33: "SRV", 255: "ANY"}


def dns_name(b, o, base):
    out, jumped, end = [], False, None
    for _ in range(60):
        n = b[o]
        if n == 0:
            o += 1; break
        if n & 0xC0 == 0xC0:
            if not jumped: end = o + 2
            o = base + (((n & 0x3F) << 8) | b[o+1]); jumped = True; continue
        out.append(b[o+1:o+1+n].decode("latin-1")); o += 1 + n
    return ".".join(out), (end if jumped else o)


def dns(b, u, ue, layers, s):
    qid, fl, qd, an, ns, ar = struct.unpack("!HHHHHH", b[u:u+12])
    resp, rcode = fl >> 15, fl & 15
    f = [F("Transaction ID", u, 2, f"0x{qid:04x}"), F("Flags", u+2, 2, f"0x{fl:04x}", ("response" if resp else "query") + (f" · rcode {rcode}" + (" (No such name)" if rcode == 3 else "") if resp else "")),
         F("Questions · Answers · Authority · Additional", u+4, 8, f"{qd} · {an} · {ns} · {ar}")]
    o, qs, ans = u + 12, [], []
    for i in range(qd):
        st = o; name, o = dns_name(b, o, u); qt = struct.unpack("!H", b[o:o+2])[0]; o += 4
        qs.append((name, DNS_T.get(qt, str(qt)))); f.append(F(f"Question {i + 1}", st, o - st, f"{name} · {DNS_T.get(qt, qt)}"))
    for i in range(an + ns + ar):
        if o >= ue: break
        st = o; name, o = dns_name(b, o, u)
        rt, _, ttl, rl = struct.unpack("!HHIH", b[o:o+10]); o += 10; rd = o
        if rt == 1: val = ip4(b[rd:rd+4])
        elif rt == 28: val = str(ipaddress.IPv6Address(b[rd:rd+16]))
        elif rt in (12, 5, 2): val = dns_name(b, rd, u)[0]
        elif rt == 15: val = f"{struct.unpack('!H', b[rd:rd+2])[0]} {dns_name(b, rd+2, u)[0]}"
        elif rt == 6: val = dns_name(b, rd, u)[0]
        else: val = f"{rl} bytes"
        o = rd + rl
        sec = "Answer" if i < an else ("Authority" if i < an + ns else "Additional")
        ans.append((sec, name, DNS_T.get(rt, str(rt)), val, ttl))
        f.append(F(f"{sec}", st, o - st, f"{name} · {DNS_T.get(rt, rt)} · {val}", f"TTL {ttl} s"))
    layers.append({"name": "DNS", "off": u, "len": ue - u, "fields": f})
    q = qs[0] if qs else ("", "")
    info = f"{'Response' if resp else 'Query'} 0x{qid:04x} {q[1]} {q[0]}"
    if resp:
        got = [a[3] for a in ans if a[0] == "Answer"]
        info += " · No such name" if rcode == 3 else (" · " + ", ".join(got)[:80] if got else " · no answer, " + ", ".join(f"{a[2]} {a[3]}" for a in ans)[:60])
    s.update(proto="DNS", dns_id=f"0x{qid:04x}", dns_resp=resp, rcode=rcode, qname=q[0], qtype=q[1], answers=ans, info=info)


def rtp(b, u, ue, layers, s):
    pt = b[u+1]
    if 200 <= pt <= 204:
        names = {200: "Sender Report", 201: "Receiver Report", 202: "Source Description", 203: "Goodbye"}
        layers.append({"name": "RTCP", "off": u, "len": ue - u, "fields": [F("Version · count", u, 1, f"V=2 · count {b[u] & 31}"), F("Packet type", u+1, 1, str(pt), names.get(pt, "")),
                       F("SSRC", u+4, 4, f"0x{struct.unpack('!I', b[u+4:u+8])[0]:08x}")]})
        s.update(proto="RTCP", info=f"RTCP {names.get(pt, pt)}")
        return
    m, pt = pt >> 7, pt & 0x7F
    seq, ts, ssrc = struct.unpack("!HII", b[u+2:u+12])
    n = ue - u - 12
    layers.append({"name": "RTP", "off": u, "len": 12, "fields": [F("Version · P · X · CC", u, 1, f"2 · {(b[u] >> 5) & 1} · {(b[u] >> 4) & 1} · {b[u] & 15}"),
                   F("Marker · Payload type", u+1, 1, f"{m} · {pt}", {0: "PCMU (G.711 µ-law)", 8: "PCMA (G.711 A-law)", 3: "GSM", 101: "telephone-event"}.get(pt, "")),
                   F("Sequence number", u+2, 2, str(seq)), F("Timestamp", u+4, 4, str(ts)), F("SSRC", u+8, 4, f"0x{ssrc:08x}")]})
    layers.append({"name": "Voice samples", "off": u+12, "len": n, "fields": [F("Payload", u+12, n, f"{n} bytes")]})
    s.update(proto="RTP", rtp_pt=pt, rtp_seq=seq, rtp_ts=ts, ssrc=f"0x{ssrc:08x}", rtp_len=n, info=f"RTP PT={pt} SSRC=0x{ssrc:08x} Seq={seq} Time={ts}" + (" Mark" if m else ""))


OSPF_T = {1: "Hello", 2: "DB Description", 3: "LS Request", 4: "LS Update", 5: "LS Acknowledge"}


def ospf(b, q, end, layers, s):
    ver, typ, ln = b[q], b[q+1], struct.unpack("!H", b[q+2:q+4])[0]
    rid, area = ip4(b[q+4:q+8]), ip4(b[q+8:q+12])
    ck, au = struct.unpack("!HH", b[q+12:q+16])
    layers.append({"name": "OSPF header", "off": q, "len": 24, "fields": [F("Version", q, 1, str(ver)), F("Type", q+1, 1, str(typ), OSPF_T.get(typ, "")),
                   F("Packet length", q+2, 2, str(ln)), F("Router ID", q+4, 4, rid), F("Area ID", q+8, 4, area), F("Checksum", q+12, 2, f"0x{ck:04x}"),
                   F("Auth type", q+14, 2, str(au), "none" if au == 0 else ""), F("Authentication", q+16, 8, b[q+16:q+24].hex(" "))]})
    s.update(proto="OSPF", ospf_type=OSPF_T.get(typ, str(typ)), ospf_len=ln, rid=rid, area=area, ospf_ck=f"0x{ck:04x}")
    o = q + 24
    if typ == 1:
        hi, opt, pri = struct.unpack("!HBB", b[o+4:o+8]); dead = struct.unpack("!I", b[o+8:o+12])[0]
        dr, bdr = ip4(b[o+12:o+16]), ip4(b[o+16:o+20])
        nb = [ip4(b[i:i+4]) for i in range(o + 20, q + ln, 4)]
        layers.append({"name": "OSPF Hello", "off": o, "len": q + ln - o, "fields": [F("Network mask", o, 4, ip4(b[o:o+4])), F("Hello interval", o+4, 2, f"{hi} s"),
                       F("Options", o+6, 1, f"0x{opt:02x}"), F("Router priority", o+7, 1, str(pri)), F("Dead interval", o+8, 4, f"{dead} s"),
                       F("Designated router", o+12, 4, dr), F("Backup DR", o+16, 4, bdr)] + [F("Neighbor", o+20+4*i, 4, n) for i, n in enumerate(nb)]})
        s.update(mask=ip4(b[o:o+4]), hello=hi, dead=dead, prio=pri, dr=dr, bdr=bdr, nbrs=nb, info=f"OSPF Hello · Router {rid} · DR {dr} · BDR {bdr} · {len(nb)} neighbor(s)")
    elif typ == 4:
        n = struct.unpack("!I", b[o:o+4])[0]; o += 4
        fl = [F("Number of LSAs", o - 4, 4, str(n))]; lsas = []
        for _ in range(n):
            age, opt, lt = struct.unpack("!HBB", b[o:o+4]); lsid, adv = ip4(b[o+4:o+8]), ip4(b[o+8:o+12])
            seqn, lck, ll = struct.unpack("!IHH", b[o+12:o+20])
            lsa = {"age": age, "type": lt, "id": lsid, "adv": adv, "seq": f"0x{seqn:08x}", "ck": f"0x{lck:04x}", "len": ll, "links": []}
            fl.append(F(f"LSA type {lt} · {'Router' if lt == 1 else 'Network' if lt == 2 else 'External' if lt == 5 else 'LSA'}", o, ll, f"ID {lsid} · Adv {adv} · Seq 0x{seqn:08x}", f"age {age} s · length {ll}"))
            if lt == 1:
                nl = struct.unpack("!H", b[o+22:o+24])[0]; k = o + 24
                for _ in range(nl):
                    lid, ld = ip4(b[k:k+4]), ip4(b[k+4:k+8]); ty, ntos, met = b[k+8], b[k+9], struct.unpack("!H", b[k+10:k+12])[0]
                    lsa["links"].append((lid, ld, ty, met))
                    fl.append(F(f"  Link · type {ty} ({ {1: 'Point-to-point', 2: 'Transit', 3: 'Stub', 4: 'Virtual'}.get(ty, '?') })", k, 12, f"ID {lid} · Data {ld} · Metric {met}"))
                    k += 12 + 4 * ntos
            lsas.append(lsa); o += ll
        layers.append({"name": "OSPF LS Update", "off": q + 24, "len": q + ln - q - 24, "fields": fl})
        s.update(lsas=lsas, info=f"OSPF LS Update · Router {rid} · {n} LSA(s): " + ", ".join(f"type {x['type']} {x['id']}" for x in lsas)[:70])
    else:
        layers.append({"name": f"OSPF {OSPF_T.get(typ, typ)}", "off": o, "len": q + ln - o, "fields": [F("Body", o, q + ln - o, f"{q + ln - o} bytes")]})
        s["info"] = f"OSPF {OSPF_T.get(typ, typ)} · Router {rid}"


def load(path):
    out = []
    for i, p in enumerate(rdpcap(path)):
        raw = bytes(p)
        layers, s = dissect(raw)
        s.update(no=i+1, t=float(p.time), length=len(raw))
        if getattr(p, "sniffed_on", None) and "\\" not in p.sniffed_on:
            s["iface"] = p.sniffed_on
        out.append({"s": s, "layers": layers, "hex": raw.hex()})
    t0 = out[0]["s"]["t"] if out else 0
    for o in out:
        o["s"]["rt"] = round(o["s"]["t"] - t0, 6)
        del o["s"]["t"]
    return out


def tcp_checks(frames):
    """Walk every TCP stream and test: next Seq from a side == previous Seq + Len (+1 for SYN/FIN),
    and every Ack equals the next byte the other side is expected to send. Returns rows for the site."""
    rows, nxt = [], {}
    for fr in frames:
        s = fr["s"]
        if s.get("proto") != "TCP":
            continue
        key = (s["src"], s["sport"], s["dst"], s["dport"])
        rev = (s["dst"], s["dport"], s["src"], s["sport"])
        fl = s["flags"].split()
        expect = nxt.get(key)
        status, note = "ok", ""
        if expect is not None and s["seq"] != expect:
            if s["seq"] < expect and s["plen"] > 0:
                status, note = "retx", "إعادة إرسال: نفس البايتات انرسلت مرة ثانية"
            elif s["seq"] < expect:
                status, note = "keep", "ACK بدون بيانات جديدة"
            else:
                status, note = "gap", f"المتوقع {expect}"
        adv = s["plen"] + (1 if "SYN" in fl else 0) + (1 if "FIN" in fl else 0)
        if expect is None or s["seq"] + adv > expect:
            nxt[key] = s["seq"] + adv
        ack_ok = None
        if "ACK" in fl and rev in nxt:
            ack_ok = "exact" if s["ack"] == nxt[rev] else ("partial" if s["ack"] < nxt[rev] else "beyond")
        rows.append({"no": s["no"], "dir": f"{s['src']}:{s['sport']} → {s['dst']}:{s['dport']}", "flags": s["flags"],
                     "seq": s["seq"], "ack": s["ack"], "len": s["plen"], "next": s["seq"] + adv,
                     "seq_status": status, "ack_ok": ack_ok, "note": note})
    return rows

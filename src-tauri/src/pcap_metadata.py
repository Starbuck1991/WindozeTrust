"""Read PCAPdroid classic PCAP metadata locally; do not retain payloads.
Trailer layout: upstream v2.0.5 tools/pcapdroid.lua and core/pcap_dump.c.
"""
import hashlib
import ipaddress
import json
import pathlib
import struct
import sys
import urllib.request

URL="https://github.com/emanuele-f/PCAPdroid/releases/download/v2.0.5/PCAPdroid_v2.0.5.apk"
SHA256="3568ed4b172269e23f0e22930ef49f15bb98816c1411cceddfae5765a1b383b7"
LIMIT=16*1024*1024+65536
LOCAL={"10.215.173.1","fd00:2:fd00:1:fd00:1:fd00:1"}

def download(out):
    target=pathlib.Path(out)
    digest=hashlib.sha256()
    size=0
    try:
        request=urllib.request.Request(URL,headers={"User-Agent":"WindozeTrust/0.1"})
        with urllib.request.urlopen(request,timeout=60) as source, target.open("xb") as file:
            while chunk:=source.read(65536):
                size+=len(chunk)
                if size>64*1024*1024:
                    raise ValueError("APK exceeds limit")
                digest.update(chunk)
                file.write(chunk)
        if digest.hexdigest()!=SHA256:
            raise ValueError("APK SHA-256 mismatch")
    except Exception:
        target.unlink(missing_ok=True)
        raise

def u16(b,i):
    return int.from_bytes(b[i:i+2],"big")

def valid_name(s):
    return 0<len(s)<=253 and "." in s and all(
        0<len(x)<=63 and all(c.isascii() and (c.isalnum() or c=="-") for c in x)
        for x in s.split("."))

def dns(p):
    if len(p)<12 or p[2]&0x80 or u16(p,4)==0:
        return None
    pos=12
    labels=[]
    for _ in range(128):
        if pos>=len(p):
            return None
        n=p[pos];pos+=1
        if n==0:
            name=".".join(labels).lower()
            return ("DNS",name) if pos+4<=len(p) and valid_name(name) else None
        if n>63 or pos+n>len(p):
            return None
        try:
            labels.append(p[pos:pos+n].decode("ascii"))
        except UnicodeDecodeError:
            return None
        pos+=n

def tls(p):
    # Complete unencrypted ClientHello in one TCP segment only.
    if len(p)<9 or p[0]!=22 or p[5]!=1:
        return None
    record_end=5+u16(p,3)
    end=9+int.from_bytes(p[6:9],"big")
    if record_end>len(p) or end>record_end or end<44:
        return None
    pos=43
    pos+=1+p[pos]
    if pos+2>end:
        return None
    pos+=2+u16(p,pos)
    if pos>=end:
        return None
    pos+=1+p[pos]
    if pos+2>end:
        return None
    ext_end=pos+2+u16(p,pos);pos+=2
    if ext_end>end:
        return None
    while pos+4<=ext_end:
        typ=u16(p,pos);n=u16(p,pos+2);pos+=4
        if pos+n>ext_end:
            return None
        if typ==0 and n>=5:
            stop=pos+2+u16(p,pos);i=pos+2
            if stop>pos+n:
                return None
            while i+3<=stop:
                kind=p[i];length=u16(p,i+1);i+=3
                if i+length>stop:
                    return None
                if kind==0:
                    try:
                        name=p[i:i+length].decode("ascii").lower()
                    except UnicodeDecodeError:
                        return None
                    return ("TLS SNI",name) if valid_name(name) else None
                i+=length
        pos+=n

def packet(frame):
    if len(frame)<66 or frame[:12]!=b"\0"*12 or frame[-32:-28]!=b"\x01\x07\x20\x21":
        return None
    uid=int.from_bytes(frame[-28:-24],"big",signed=True)
    typ=u16(frame,12);ip=frame[14:-32]
    if typ==0x0800 and ip[0]>>4==4:
        ihl=(ip[0]&15)*4;length=u16(ip,2)
        if ihl<20 or length<ihl or length>len(ip) or u16(ip,6)&0x3fff:
            return None
        src=str(ipaddress.IPv4Address(ip[12:16]));dst=str(ipaddress.IPv4Address(ip[16:20]))
        proto=ip[9];payload=ip[ihl:length]
    elif typ==0x86dd and len(ip)>=40 and ip[0]>>4==6:
        length=40+u16(ip,4)
        if length>len(ip) or length==40:
            return None
        src=str(ipaddress.IPv6Address(ip[8:24]));dst=str(ipaddress.IPv6Address(ip[24:40]))
        proto=ip[6];pos=40
        for _ in range(8):
            if proto not in (0,43,60):
                break
            if pos+2>length:
                return None
            next_proto=ip[pos];pos+=(ip[pos+1]+1)*8;proto=next_proto
            if pos>length:
                return None
        if proto in (0,43,44,50,51,60):
            return None
        payload=ip[pos:length]
    else:
        return None
    outgoing=src in LOCAL and dst not in LOCAL
    incoming=dst in LOCAL and src not in LOCAL
    if not outgoing and not incoming:
        return None
    sport=dport=0;host=None
    if proto in (6,17):
        minimum=20 if proto==6 else 8
        if len(payload)<minimum:
            return None
        sport=u16(payload,0);dport=u16(payload,2)
        if proto==6:
            hlen=(payload[12]>>4)*4
            if hlen<20 or hlen>len(payload):
                return None
            if outgoing:
                data=payload[hlen:]
                host=dns(data[2:]) if dport==53 and len(data)>=2 and u16(data,0)==len(data)-2 else tls(data)
        else:
            n=u16(payload,4)
            if n<8 or n>len(payload):
                return None
            if outgoing and dport==53:
                host=dns(payload[8:n])
    elif proto not in (1,58):
        return None
    return uid,src if outgoing else dst,dst if outgoing else src,sport if outgoing else dport,dport if outgoing else sport,proto,outgoing,length,host

def parse(path,mapping):
    if pathlib.Path(path).stat().st_size>LIMIT:
        raise ValueError("PCAP exceeds capture limit")
    flows={};packets=skipped=0
    with open(path,"rb") as file:
        header=file.read(24)
        if len(header)!=24:
            raise ValueError("Incomplete PCAP header")
        endian={b"\xd4\xc3\xb2\xa1":"<",b"\xa1\xb2\xc3\xd4":">",b"\x4d\x3c\xb2\xa1":"<",b"\xa1\xb2\x3c\x4d":">"}.get(header[:4])
        if not endian or struct.unpack(endian+"I",header[20:24])[0]&0xffff!=1:
            raise ValueError("Expected PCAPdroid Ethernet metadata")
        while rec:=file.read(16):
            if len(rec)!=16:
                raise ValueError("Truncated record")
            _,_,captured,original=struct.unpack(endian+"IIII",rec)
            if not 0<captured<=65535 or original<captured:
                raise ValueError("Invalid record length")
            frame=file.read(captured)
            if len(frame)!=captured:
                raise ValueError("Truncated packet")
            packets+=1
            if packets>500000:
                raise ValueError("Packet count limit")
            p=packet(frame)
            if p is None:
                skipped+=1
                continue
            uid,local,remote,lport,rport,proto,outgoing,length,host=p
            key=(uid,local,remote,lport,rport,proto)
            if key not in flows:
                if len(flows)>=20000:
                    raise ValueError("Flow limit")
                flows[key]={"uid":uid,"package":mapping.get(str(uid),""),
                    "ip":remote,"port":rport,"protocol":{6:"TCP",17:"UDP",1:"ICMP",58:"ICMPv6"}[proto],
                    "sent":0,"received":0,"hosts":set()}
            row=flows[key]
            row["sent" if outgoing else "received"]+=length
            if host and len(row["hosts"])<128:
                row["hosts"].add(host)
    for row in flows.values():
        row["hosts"]=[{"kind":k,"name":n} for k,n in sorted(row["hosts"])]
    return {"packets":packets,"skipped":skipped,"flows":list(flows.values())}

def self_test():
    import tempfile
    q=b"\x12\x34\x01\x00\x00\x01"+b"\x00"*6+b"\x07example\x03org\x00\x00\x01\x00\x01"
    udp=struct.pack("!HHHH",12345,53,8+len(q),0)+q
    ip=bytes([0x45,0])+struct.pack("!H",20+len(udp))+b"\0"*5+b"\x11"+b"\0"*2+ipaddress.IPv4Address("10.215.173.1").packed+ipaddress.IPv4Address("1.2.3.4").packed+udp
    frame=b"\0"*12+b"\x08\x00"+ip+b"\x01\x07\x20\x21"+struct.pack("!i",10001)+b"\0"*24
    with tempfile.TemporaryDirectory() as t:
        p=pathlib.Path(t)/"test.pcap"
        p.write_bytes(struct.pack("<IHHIIII",0xa1b2c3d4,2,4,0,0,65535,1)+struct.pack("<IIII",0,0,len(frame),len(frame))+frame)
        result=parse(p,{"10001":"com.test"})
        assert result["packets"]==1 and result["skipped"]==0
        assert result["flows"][0]["package"]=="com.test"
        assert result["flows"][0]["hosts"]==[{"kind":"DNS","name":"example.org"}]
        assert result["flows"][0]["sent"]==len(ip)
        assert parse(p,{})["flows"][0]["package"]==""
        p.write_bytes(p.read_bytes()[:-1])
        try:
            parse(p,{})
        except ValueError:
            pass
        else:
            raise AssertionError("Truncated packet accepted")
    print("PCAP metadata fixtures passed")

if __name__=="__main__":
    if sys.argv[1]=="--self-test":
        self_test()
    elif sys.argv[1]=="--download":
        download(sys.argv[2])
    elif sys.argv[1]=="--parse":
        mapping=json.loads(pathlib.Path(sys.argv[3]).read_text(encoding="utf-8"))
        result=parse(sys.argv[2],mapping)
        pathlib.Path(sys.argv[4]).write_text(json.dumps(result,separators=(",",":")),encoding="utf-8")
    else:
        raise ValueError("Unknown operation")

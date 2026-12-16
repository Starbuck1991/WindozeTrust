"""Download public Android OSV advisory data and CISA KEV, build compact offline snapshot.
No device information is read or transmitted. Android data: CC BY 4.0, Google/OSV.
"""
import datetime as dt
import hashlib
import json
import pathlib
import sys
import tempfile
import urllib.request
import urllib.error
import gzip
import time
import re
import zipfile

OSV = "https://osv-vulnerabilities.storage.googleapis.com/Android/all.zip"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
def fetch(url, target, limit):
    h = hashlib.sha256()
    req = urllib.request.Request(url, headers={"User-Agent": "WindozeTrust/0.1"})
    with urllib.request.urlopen(req, timeout=120) as response, open(target, "wb") as file:
        total = 0
        while chunk := response.read(65536):
            total += len(chunk)
            if total > limit:
                raise ValueError("Feed exceeds size limit")
            h.update(chunk)
            file.write(chunk)
    return h.hexdigest()
def date(value):
    try:
        return dt.date.fromisoformat(value).isoformat()
    except (ValueError, TypeError):
        return None
def published_date(value):
    # OSV advisory publication timestamp; distinct from the patch level.
    try:
        stamp=dt.datetime.fromisoformat(value.replace("Z","+00:00"))
        if stamp.tzinfo is None:
            return None
        return stamp.astimezone(dt.timezone.utc).date().isoformat()
    except (ValueError,TypeError,AttributeError):
        return None
def records(v, kev):
    if v.get("withdrawn") or not v.get("id","").startswith("ASB-"):
        return []
    aliases = sorted({x for x in v.get("aliases",[]) if x.startswith("CVE-")})
    result = []
    for affected in v.get("affected",[]):
        package = affected.get("package",{})
        if package.get("ecosystem") != "Android":
            continue
        extra = affected.get("ecosystem_specific",{})
        versions = set(affected.get("versions",[]))
        # Android OSV uses branch:security-patch-date range events.
        # Only exact branch and a documented 0->fixed pair are accepted.
        for rng in affected.get("ranges",[]):
            if rng.get("type") != "ECOSYSTEM":
                continue
            events = rng.get("events",[])
            if len(events) != 2 or set(events[0]) != {"introduced"} or set(events[1]) != {"fixed"}:
                continue
            introduced = events[0]["introduced"]
            fixed = events[1]["fixed"]
            branch, sep, fix = fixed.partition(":")
            if not sep or not branch or introduced != branch + ":0" or branch not in versions:
                continue
            if not date(fix) or extra.get("spl") != fix:
                continue
            result.append({"id":v["id"],"cves":aliases,"branch":branch,"fixed":fix,
                           "severity":extra.get("severity","Unknown"),"component":package.get("name",""),
                           "published":published_date(v.get("published")),
                           "kev":any(c in kev for c in aliases),"kev_cves":[c for c in aliases if c in kev]})
    return result
NVD="https://nvd.nist.gov/feeds/json/cve/2.0/"
def nvd_metric(cve):
    for key in ("cvssMetricV40","cvssMetricV31","cvssMetricV30","cvssMetricV2"):
        metrics=cve.get("metrics",{}).get(key,[])
        # Prefer NVD/NIST assessment; otherwise retain explicit source.
        metrics=sorted(metrics,key=lambda m:(m.get("source")!="nvd@nist.gov",m.get("type")!="Primary"))
        for metric in metrics:
            data=metric.get("cvssData",{})
            score=data.get("baseScore")
            if isinstance(score,(int,float)) and not isinstance(score,bool) and 0<=score<=10:
                return {"score":score,"severity":data.get("baseSeverity",metric.get("baseSeverity","")),
                        "version":data.get("version",""),"source":metric.get("source","")}
    return None

def download_retry(url, target, limit):
    for attempt in range(3):
        try:
            return fetch(url,target,limit)
        except urllib.error.HTTPError as error:
            if error.code not in (408,429,500,502,503,504) or attempt==2:
                raise
            delay=10*(2**attempt)
            if error.code==429:
                retry=error.headers.get("Retry-After","60")
                try:
                    delay=max(delay,int(retry))
                except ValueError:
                    # An HTTP-date may extend the cooldown; do not retry early.
                    raise
                if delay>120:
                    raise
            time.sleep(delay)
        except (TimeoutError,ConnectionError,urllib.error.URLError):
            if attempt==2:
                raise
            time.sleep(10*(2**attempt))

def feed_meta(path):
    meta=dict(line.split(":",1) for line in pathlib.Path(path).read_text(encoding="utf-8-sig").splitlines() if ":" in line)
    digest=meta["sha256"].strip().lower()
    size=int(meta["size"])
    packed=int(meta["gzSize"])
    if not re.fullmatch(r"[a-f0-9]{64}",digest) or not 0<size<=2*1024**3 or not 0<packed<=512*1024**2:
        raise ValueError("Invalid NVD META")
    return {"sha256":digest,"size":size,"gz_size":packed,"modified":meta["lastModifiedDate"].strip()}

def verify_unpack(source,target,meta):
    digest=hashlib.sha256()
    size=0
    with gzip.open(source,"rb") as inp, open(target,"wb") as out:
        while chunk:=inp.read(1024*1024):
            size+=len(chunk)
            if size>meta["size"]:
                raise ValueError("NVD feed exceeds declared size")
            digest.update(chunk)
            out.write(chunk)
    if size!=meta["size"] or digest.hexdigest()!=meta["sha256"]:
        raise ValueError("NVD uncompressed SHA-256 or size mismatch")

def iter_feed(path):
    # NVD yearly files are large. Stream the vulnerabilities array rather than
    # constructing the entire JSON document in memory.
    decoder=json.JSONDecoder()
    with open(path,encoding="utf-8-sig") as src:
        buf=src.read(65536)
        while not (match:=re.search(r'"vulnerabilities"\s*:\s*\[',buf)):
            if len(buf)>=1024*1024:
                raise ValueError("NVD array missing")
            chunk=src.read(65536)
            if not chunk:
                raise ValueError("NVD array missing")
            buf+=chunk
        header=json.loads(buf[:match.start()]+'"vulnerabilities":[]}')
        if header.get("format")!="NVD_CVE" or header.get("version")!="2.0":
            raise ValueError("Unsupported NVD format")
        expected=header["totalResults"]
        if not isinstance(expected,int) or not 0<expected<=500000:
            raise ValueError("Invalid NVD record count")
        buf=buf[match.end():]
        count=0
        first=True
        def read_token():
            nonlocal buf
            buf=buf.lstrip()
            while not buf:
                chunk=src.read(65536)
                if not chunk:
                    raise ValueError("Truncated NVD array")
                buf=chunk.lstrip()
        while True:
            read_token()
            if buf.startswith("]"):
                if count!=expected:
                    raise ValueError("NVD record count mismatch")
                if (buf[1:]+src.read(65536)).strip()!="}" or src.read(1):
                    raise ValueError("Unexpected NVD footer")
                return
            if not first:
                if not buf.startswith(","):
                    raise ValueError("Invalid NVD record delimiter")
                buf=buf[1:]
                read_token()
            first=False
            while True:
                try:
                    item,end=decoder.raw_decode(buf)
                    break
                except json.JSONDecodeError:
                    chunk=src.read(65536)
                    if not chunk or len(buf)>32*1024*1024:
                        raise ValueError("Invalid or oversized NVD record")
                    buf+=chunk
            if not isinstance(item,dict) or not isinstance(item.get("cve"),dict):
                raise ValueError("Invalid NVD record")
            buf=buf[end:]
            count+=1
            if count>expected:
                raise ValueError("NVD record count overflow")
            yield item["cve"]

def update_nvd(out,osv_file,previous=None):
    osv=json.loads(pathlib.Path(osv_file).read_text(encoding="utf-8-sig"))
    if osv.get("schema")!=1:
        raise ValueError("Unsupported OSV snapshot")
    targets={}
    for entry in osv["entries"]:
        for cve in entry["cves"]:
            if re.fullmatch(r"CVE-\d{4}-\d{4,}",cve):
                year=str(max(2002,int(cve.split("-")[1])))
                targets.setdefault(year,set()).add(cve)
    if sum(map(len,targets.values()))<100:
        raise ValueError("Insufficient OSV aliases for NVD enrichment")
    old={}
    if previous:
        try:
            old=json.loads(pathlib.Path(previous).read_text(encoding="utf-8-sig"))
        except (OSError,ValueError):
            old={}
    results={}
    feeds={}
    with tempfile.TemporaryDirectory() as work:
        tmp=pathlib.Path(work)
        for year,ids in sorted(targets.items()):
            prefix=NVD+"nvdcve-2.0-"+year
            print(f"WT_DETAIL|NVD {year}: checking metadata",flush=True)
            meta_path=tmp/"feed.meta"
            download_retry(prefix+".meta",meta_path,65536)
            meta=feed_meta(meta_path)
            selection=hashlib.sha256("\n".join(sorted(ids)).encode()).hexdigest()
            cached=old.get("feeds",{}).get(year,{})
            old_entries=old.get("entries",{})
            previous_ids={key for key in old_entries if key in ids}
            if (cached.get("sha256")==meta["sha256"] and cached.get("selection_sha256")==selection
                    and cached.get("matched")==len(previous_ids)):
                matches={key:old_entries[key] for key in previous_ids}
                print("NVD",year,"unchanged",flush=True)
            else:
                compressed=tmp/"feed.json.gz"
                raw=tmp/"feed.json"
                # A daily publication may occur between downloading META and
                # GZIP; re-read META once if the declared content changed.
                for attempt in range(2):
                    print(f"WT_DETAIL|NVD {year}: downloading official feed",flush=True)
                    download_retry(prefix+".json.gz",compressed,512*1024**2)
                    try:
                        if compressed.stat().st_size!=meta["gz_size"]:
                            raise ValueError("NVD compressed size mismatch")
                        verify_unpack(compressed,raw,meta)
                        break
                    except (ValueError,OSError):
                        if attempt==1:
                            raise
                        download_retry(prefix+".meta",meta_path,65536)
                        meta=feed_meta(meta_path)
                print(f"WT_DETAIL|NVD {year}: verifying and indexing",flush=True)
                matches={}
                for cve in iter_feed(raw):
                    id=cve["id"]
                    if id not in ids:
                        continue
                    if id in matches:
                        raise ValueError("Duplicate NVD ID")
                    matches[id]={"metric":nvd_metric(cve),"status":cve.get("vulnStatus","")}
                compressed.unlink()
                raw.unlink()
                print("NVD",year,len(matches),"/",len(ids),"aliases",flush=True)
            results.update(matches)
            feeds[year]={**meta,"selection_sha256":selection,"requested":len(ids),"matched":len(matches)}
    requested=sum(map(len,targets.values()))
    if len(results)<100:
        raise ValueError("NVD snapshot contains too few matches")
    result={"schema":1,"retrieved_at":dt.datetime.now(dt.timezone.utc).isoformat(),
            "source":NVD,"scope":"CVE identifiers in local Android OSV catalog; enrichment only",
            "requested":requested,"matched":len(results),"feeds":feeds,"entries":results}
    pathlib.Path(out).write_text(json.dumps(result,separators=(",",":")),encoding="utf-8")

def main(out):
    with tempfile.TemporaryDirectory() as tmp:
        tmp=pathlib.Path(tmp)
        print("WT_DETAIL|Downloading Android OSV catalog",flush=True)
        zh=fetch(OSV,tmp/"osv.zip",256*1024*1024)
        print("WT_DETAIL|Downloading CISA KEV catalog",flush=True)
        kh=fetch(KEV,tmp/"kev.json",32*1024*1024)
        kevdata=json.loads((tmp/"kev.json").read_text(encoding="utf-8-sig"))
        kev={v["cveID"] for v in kevdata["vulnerabilities"]}
        if len(kev)<100:
            raise ValueError("Incomplete KEV feed")
        entries=[]
        seen=0
        total=0
        with zipfile.ZipFile(tmp/"osv.zip") as z:
            for info in z.infolist():
                if not info.filename.endswith(".json"):
                    continue
                total += info.file_size
                if info.file_size>32*1024*1024 or total>2*1024*1024*1024:
                    raise ValueError("OSV uncompressed data exceeds limit")
                v=json.loads(z.read(info))
                seen+=1
                entries.extend(records(v,kev))
        if seen<100 or len(entries)<100:
            raise ValueError("Incomplete or unsupported Android feed")
        entries=list({json.dumps(x,sort_keys=True):x for x in entries}.values())
        result={"schema":1,"retrieved_at":dt.datetime.now(dt.timezone.utc).isoformat(),
                "sources":{"osv":OSV,"osv_sha256":zh,"kev":KEV,"kev_sha256":kh},
                "records_read":seen,"entries":entries}
        pathlib.Path(out).write_text(json.dumps(result,ensure_ascii=False,separators=(",",":")),encoding="utf-8")
if __name__=="__main__":
    if len(sys.argv)==2 and sys.argv[1]=="--self-test":
        fixture={"id":"ASB-test","aliases":["CVE-2026-1234"],"affected":[{"package":{"ecosystem":"Android","name":"platform/test"},"versions":["16"],"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"16:0"},{"fixed":"16:2026-09-01"}]}],"ecosystem_specific":{"spl":"2026-09-01","severity":"High"}}]}
        fixture["published"]="2026-09-07T00:00:00Z"
        row=records(fixture,{"CVE-2026-1234"})[0]
        assert row["kev"] and row["published"]=="2026-09-07"
        assert published_date(None) is None and published_date("bad") is None
        fixture["affected"][0]["ranges"][0]["events"][0]["introduced"]="16:2026-01-01"
        assert not records(fixture,set())
        assert nvd_metric({"metrics":{"cvssMetricV31":[{"source":"nvd@nist.gov","cvssData":{"baseScore":8.8,"version":"3.1","baseSeverity":"HIGH"}}]}})["score"]==8.8
        assert nvd_metric({}) is None
        with tempfile.TemporaryDirectory() as work:
            tmp=pathlib.Path(work)
            fixture={"format":"NVD_CVE","version":"2.0","totalResults":2,"vulnerabilities":[{"cve":{"id":"CVE-2025-1234"}},{"cve":{"id":"CVE-2025-1235"}}]}
            raw=json.dumps(fixture).encode()
            (tmp/"feed.gz").write_bytes(gzip.compress(raw))
            meta={"size":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
            verify_unpack(tmp/"feed.gz",tmp/"feed.json",meta)
            assert [v["id"] for v in iter_feed(tmp/"feed.json")]==["CVE-2025-1234","CVE-2025-1235"]
            try:
                verify_unpack(tmp/"feed.gz",tmp/"bad.json",{**meta,"sha256":"0"*64})
            except ValueError:
                pass
            else:
                raise AssertionError("Corrupt feed accepted")
            fixture["totalResults"]=3
            (tmp/"truncated.json").write_text(json.dumps(fixture),encoding="utf-8")
            try:
                list(iter_feed(tmp/"truncated.json"))
            except ValueError:
                pass
            else:
                raise AssertionError("Incomplete feed accepted")
        print("CVE importer fixtures passed")
    elif len(sys.argv) in (4,5) and sys.argv[1]=="--nvd":
        update_nvd(sys.argv[2],sys.argv[3],sys.argv[4] if len(sys.argv)==5 else None)
    else:
        main(sys.argv[1])


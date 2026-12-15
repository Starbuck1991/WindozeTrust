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
import urllib.parse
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
                           "kev":any(c in kev for c in aliases)})
    return result
NVD="https://services.nvd.nist.gov/rest/json/cves/2.0"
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

def update_nvd(out):
    index=0
    results={}
    expected=None
    fetched=0
    while True:
        params=urllib.parse.urlencode({"virtualMatchString":"cpe:2.3:o:google:android","resultsPerPage":2000,"startIndex":index})
        req=urllib.request.Request(NVD+"?"+params,headers={"User-Agent":"WindozeTrust/0.1"})
        with urllib.request.urlopen(req,timeout=120) as response:
            payload=response.read(64*1024*1024+1)
        if len(payload)>64*1024*1024:
            raise ValueError("NVD page too large")
        page=json.loads(payload)
        total=page["totalResults"]
        rows=page["vulnerabilities"]
        if expected is None:
            expected=total
        if total!=expected or page["startIndex"]!=index or not rows or not 100<=total<=100000:
            raise ValueError("NVD pagination changed or incomplete")
        for item in rows:
            cve=item["cve"]
            id=cve["id"]
            if not re.fullmatch(r"CVE-\d{4}-\d{4,}",id):
                raise ValueError("Invalid NVD ID")
            if id in results:
                raise ValueError("Duplicate NVD ID")
            results[id]={"metric":nvd_metric(cve),"status":cve.get("vulnStatus","")}
        fetched+=len(rows)
        if fetched==expected:
            break
        if fetched>expected:
            raise ValueError("NVD page overflow")
        index=fetched
        time.sleep(6.5)
    result={"schema":1,"retrieved_at":dt.datetime.now(dt.timezone.utc).isoformat(),
            "source":NVD,"scope":"Google Android CPE query; enrichment only","entries":results}
    pathlib.Path(out).write_text(json.dumps(result,separators=(",",":")),encoding="utf-8")

def main(out):
    with tempfile.TemporaryDirectory() as tmp:
        tmp=pathlib.Path(tmp)
        zh=fetch(OSV,tmp/"osv.zip",256*1024*1024)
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
        assert records(fixture,{"CVE-2026-1234"})[0]["kev"]
        fixture["affected"][0]["ranges"][0]["events"][0]["introduced"]="16:2026-01-01"
        assert not records(fixture,set())
        assert nvd_metric({"metrics":{"cvssMetricV31":[{"source":"nvd@nist.gov","cvssData":{"baseScore":8.8,"version":"3.1","baseSeverity":"HIGH"}}]}})["score"]==8.8
        assert nvd_metric({}) is None
        print("CVE importer fixtures passed")
    elif len(sys.argv)==3 and sys.argv[1]=="--nvd":
        update_nvd(sys.argv[2])
    else:
        main(sys.argv[1])

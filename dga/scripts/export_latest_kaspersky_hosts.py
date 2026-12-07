#!/usr/bin/env python3
"""Read the newest Kaspersky URL JSON per configured feed on server27.

The remote source is read-only. Only hostname indicators and feed/snapshot
metadata are streamed back; full URL paths, query strings and JSON records are
not copied. SSH host-key verification remains enabled.
"""
import argparse
import base64
import csv
import json
import os
import subprocess
import sys
from pathlib import Path


REMOTE_CODE = r'''import base64,glob,json,os,sys
from urllib.parse import urlsplit
ROOT='/home/nkamg/nkrepo/data/samples/Kaspersky'
FEEDS=['APT_URL_Data_Feed','Botnet_C&C_URL_Data_Feed','Malicious_URL_Data_Feed','Mobilee_Botnet_C&C_URL_Data_Feed','Phishing_URL_Data_Feed','Ransomware_URL_Data_Feed']
def objects(path):
    dec=json.JSONDecoder()
    with open(path,'r',encoding='utf-8') as f:
        buf=''; pos=0; eof=False; started=False
        while True:
            if pos>65536: buf=buf[pos:]; pos=0
            while True:
                while pos<len(buf) and buf[pos].isspace(): pos+=1
                if not started:
                    if pos<len(buf) and buf[pos]=='[': pos+=1; started=True; continue
                    if eof: return
                    more=f.read(1024*1024)
                    if not more: eof=True
                    buf+=more; continue
                if pos<len(buf) and buf[pos] in ',': pos+=1; continue
                if pos<len(buf) and buf[pos]==']': return
                break
            try:
                obj,end=dec.raw_decode(buf,pos)
            except json.JSONDecodeError:
                if eof: raise
                more=f.read(1024*1024)
                if not more: eof=True
                buf+=more; continue
            yield obj; pos=end
def host_from_mask(value):
    if not isinstance(value,str): return None
    s=value.strip().replace('\\/','/')
    if not s or any(ord(c)<32 for c in s) or '@' in s or '\\' in s: return None
    s=s.lstrip('*.')
    if '://' not in s and not s.startswith('//'): s='https://'+s
    try: h=urlsplit(s).hostname
    except Exception: return None
    if not h: return None
    h=h.rstrip('.').lower()
    try: h=h.encode('idna').decode('ascii')
    except Exception: return None
    if len(h)>253 or '.' not in h: return None
    return h
writer=sys.stdout
writer.write('feed\tsnapshot\thost\n')
for feed in FEEDS:
    paths=[p for p in glob.glob(os.path.join(ROOT,feed,'*.json')) if os.path.isfile(p)]
    if not paths: continue
    path=max(paths,key=lambda p:os.path.basename(p)); snap=os.path.basename(path)
    for item in objects(path):
        host=host_from_mask(item.get('mask') if isinstance(item,dict) else None)
        if host: writer.write(feed+'\t'+snap+'\t'+host+'\n')
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, help="new TSV output path")
    parser.add_argument("--key", default=str(Path.home() / ".ssh" / "id_ed25519"))
    parser.add_argument("--known-hosts", default=r"C:\Users\张嘉鹏\Desktop\测试一下\.ssh-server27-known_hosts")
    args = parser.parse_args()
    output = Path(args.output)
    if output.exists():
        raise SystemExit("Refusing to overwrite existing output: {}".format(output))
    for p in (args.key, args.known_hosts):
        if not Path(p).is_file():
            raise SystemExit("Required registered SSH file is missing: {}".format(p))
    code = base64.b64encode(REMOTE_CODE.encode("utf-8")).decode("ascii")
    remote = "python3 -c 'import base64;exec(compile(base64.b64decode(\"{}\"),\"<readonly-export>\",\"exec\"))'".format(code)
    command = [
        "ssh", "-T", "-i", args.key, "-p", "44605", "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + args.known_hosts,
        "nkamg@10.134.13.242", remote,
    ]
    output.parent.mkdir(parents=True, exist_ok=True)
    temp = output.with_name("." + output.name + ".partial")
    if temp.exists():
        raise SystemExit("Refusing to overwrite stale partial output: {}".format(temp))
    try:
        with temp.open("xb") as handle:
            proc = subprocess.Popen(command, stdout=handle, stderr=subprocess.PIPE)
            _, err = proc.communicate()
        if proc.returncode:
            raise RuntimeError("SSH export failed (exit {}): {}".format(proc.returncode, err.decode("utf-8", "replace")[-2000:]))
        with temp.open("r", encoding="utf-8", newline="") as handle:
            reader = csv.DictReader(handle, delimiter="\t")
            if reader.fieldnames != ["feed", "snapshot", "host"]:
                raise RuntimeError("Unexpected export header: {}".format(reader.fieldnames))
            rows = sum(1 for _ in reader)
        temp.replace(output)
        print(json.dumps({"output": str(output), "hostname_rows": rows, "bytes": output.stat().st_size}, ensure_ascii=False))
    except Exception:
        print("Partial export retained for diagnosis: {}".format(temp), file=sys.stderr)
        raise


if __name__ == "__main__":
    main()

"""Read-only service smoke checks; prints no credentials."""
import base64
import json
import ssl
import subprocess
import time
import urllib.error
import urllib.request

from initialize import ROOT, credentials, search_request


def verify():
    values = credentials()
    from report_store import load_catalog, read_report
    report_root, groups = load_catalog()
    for sha, reports in groups.items():
        for row in reports.values():
            read_report(report_root, sha, row)
    print("Verified JSON reports", sum(len(rows) for rows in groups.values()))
    context = ssl.create_default_context(cafile=str(ROOT / "certs/root-ca.pem"))
    try:
        urllib.request.urlopen("https://127.0.0.1:19220/", context=context, timeout=10)
        raise RuntimeError("Search unexpectedly allows anonymous access")
    except urllib.error.HTTPError as error:
        assert error.code == 401, error.code
        print("Search anonymous access rejected with 401")
    for username, password_key in [("trace_reader", "SEARCH_READER_PASSWORD"), ("trace_import", "SEARCH_IMPORT_PASSWORD")]:
        request = urllib.request.Request("https://127.0.0.1:19220/trace-samples/_search", data=b'{"size":0}',
            headers={"Content-Type": "application/json", "Authorization": "Basic " + base64.b64encode(
                (username + ":" + values[password_key]).encode()).decode()})
        with urllib.request.urlopen(request, context=context, timeout=15) as response:
            print(username, "search hits", json.load(response)["hits"]["total"])
    authorization = "Basic " + base64.b64encode(
        ("trace_reader:" + values["SEARCH_READER_PASSWORD"]).encode()).decode()
    for sha in groups:
        request = urllib.request.Request("https://127.0.0.1:19220/trace-samples/_search",
            data=json.dumps({"size": 1, "query": {"term": {"sha256": sha}}}).encode(),
            headers={"Content-Type": "application/json", "Authorization": authorization})
        with urllib.request.urlopen(request, context=context, timeout=15) as response:
            hits = json.load(response)["hits"]["hits"]
            assert len(hits) == 1 and hits[0]["_source"]["sha256"] == sha
    print("Verified search to JSON groups", len(groups))
    with urllib.request.urlopen("http://127.0.0.1:18080/health", timeout=15) as response:
        print("AI health", response.status, response.read().decode())
    payload = {"model": "qwen2.5-3b-instruct", "messages": [
        {"role": "system", "content": "你是安全分析助手，使用中文简短回答。"},
        {"role": "user", "content": "SHA256在样本报告中有什么用途？用一句话回答。"},
    ], "temperature": 0, "max_tokens": 80, "stream": False}
    request = urllib.request.Request("http://127.0.0.1:18080/v1/chat/completions", data=json.dumps(payload).encode(),
                                     headers={"Content-Type": "application/json"})
    start = time.monotonic()
    with urllib.request.urlopen(request, timeout=120) as response:
        answer = json.load(response)
    print("AI seconds", round(time.monotonic() - start, 2))
    print("AI answer", answer["choices"][0]["message"]["content"])
    print("AI usage", answer.get("usage"))
    for endpoint, data in [("/apply-template", {"messages": payload["messages"]}), ("/tokenize", {"content": "安全分析"})]:
        request = urllib.request.Request("http://127.0.0.1:18080" + endpoint, data=json.dumps(data).encode(),
                                         headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(request, timeout=15) as response:
            print("AI compatibility", endpoint, response.status)


if __name__ == "__main__":
    verify()

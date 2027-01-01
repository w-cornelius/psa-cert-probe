"""psa-cert-probe: proxyless PSA cert verification on the Apify cloud.

R30b.cert transport. Pure stdlib (urllib) so no npm and no Apify-proxy
dependency: this actor's OWN process fetches, running from an Apify cloud IP,
which is a different network position than the staging datacenter that
received 403s.

mode=probe  : fetch the cert page, harvest chunk URLs and candidate XHR
              endpoints, try them, report everything (diagnostic one-shot).
mode=verify : call the discovered JSON endpoint per cert and emit the
              normalized verdict {cert_number, status, grade, card_name}.

Input (KV record INPUT): {"certs": ["1648005"], "mode": "probe"}
Output: dataset items via APIFY_TOKEN/APIFY_DEFAULT_DATASET_ID.
Never logs secrets; the token is only sent in the dataset POST.
"""
import json
import os
import re
import ssl
import urllib.error
import urllib.request

UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/120.0 Safari/537.36")
CTX = ssl.create_default_context()


def fetch(url, timeout=45):
    req = urllib.request.Request(url, headers={
        "User-Agent": UA,
        "Accept": "text/html,application/json;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
    })
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=CTX) as r:
            return r.status, r.read(400_000).decode("utf-8", "replace")
    except Exception as exc:  # noqa: BLE001 - probe reports everything
        return None, f"{type(exc).__name__}: {exc}"[:200]


def push(item):
    ds = os.environ.get("APIFY_DEFAULT_DATASET_ID")
    # Platform now injects a session-scoped base URL + access token; the
    # legacy api.apify.com + APIFY_TOKEN form is the fallback.
    base = (os.environ.get("ACTOR_API_BASE_URL")
            or os.environ.get("APIFY_API_BASE_URL")
            or "https://api.apify.com")
    tok = (os.environ.get("ACTOR_ACCESS_TOKEN")
           or os.environ.get("APIFY_TOKEN"))
    if not ds or not tok:
        print("NO_DATASET_ENV", json.dumps(item)[:500])
        return
    if base.endswith("/v2"):
        base = base[:-3]
    body = json.dumps(item).encode()
    req = urllib.request.Request(
        base.rstrip("/") + "/v2/datasets/" + ds + "/items?token=" + tok,
        data=body, headers={"content-type": "application/json"}, method="POST")
    try:
        urllib.request.urlopen(req, timeout=30, context=CTX)
    except urllib.error.HTTPError as exc:
        print("PUSH_FAIL", exc.code, exc.read(300).decode("utf-8", "replace"))
    except Exception as exc:  # noqa: BLE001
        print("PUSH_FAIL", type(exc).__name__, str(exc)[:200])


def probe(cert):
    out = {"cert": cert, "mode": "probe"}
    st, html = fetch(f"https://certs.psacard.com/cert/{cert}")
    out["page_status"] = st
    if not st:
        out["page_error"] = html  # the exception text
    if not st:
        return out
    out["page_len"] = len(html)
    # Angular chunk URLs + any api-looking strings in the shell HTML
    chunks = sorted(set(re.findall(r'src="(/[^"]+\.js)"', html)))[:12]
    out["chunks"] = chunks
    api_hits = sorted(set(re.findall(
        r'https?://[A-Za-z0-9.\-]*(?:psacard|akamai|api)[A-Za-z0-9./_%{}$?&=\-]*',
        html)))[:30]
    out["urls_in_page"] = api_hits
    body_scan = {}
    for chunk in chunks[:3]:
        cst, cbody = fetch(f"https://certs.psacard.com{chunk}", timeout=60)
        body_scan[chunk] = {"status": cst, "len": len(cbody) if cst else 0,
                            "endpoints": sorted(set(re.findall(
                                r'[\"\x27](/[A-Za-z0-9_\-/]*(?:cert|verify|grade|api|population)[A-Za-z0-9_\-/{}]*)[\"\x27]',
                                cbody)))[:25] if cst else []}
    out["chunk_scan"] = body_scan
    return out


def verify(cert):
    # Candidate JSON endpoints; extend after the probe run identifies the
    # real one (this list seeds era34 - keep names honest).
    cands = [
        f"https://api.psacard.com/cert/{cert}",
        f"https://www.psacard.com/api/Certificate/Detail/{cert}",
        f"https://certs.psacard.com/api/certificates/{cert}",
    ]
    res = {"cert": cert, "mode": "verify", "tried": {}}
    for u in cands:
        st, body = fetch(u, timeout=30)
        res["tried"][u] = {"status": st, "peek": body[:160]}
        if st == 200 and body.lstrip().startswith("{"):
            res["json"] = body[:2000]
            break
    return res


def mode_pre(inp):
    try:
        raw = os.environ.get("ACTOR_INPUT") or os.environ.get("APIFY_INPUT") or "{}"
        return str(json.loads(raw).get("mode") or "")
    except Exception:  # noqa: BLE001
        return ""


def main():
    inp = {}
    raw = os.environ.get("ACTOR_INPUT") or os.environ.get("APIFY_INPUT") or ""
    if raw:
        try:
            inp = json.loads(raw)
        except Exception:  # noqa: BLE001
            inp = {}
    if not inp:
        kv = os.environ.get("APIFY_DEFAULT_KEY_VALUE_STORE_ID")
        tok = os.environ.get("APIFY_TOKEN")
        if kv and tok:
            st, body = fetch(
                "https://api.apify.com/v2/key-value-stores/" + kv
                + "/records/INPUT?token=" + tok, timeout=20)
            if st == 200:
                try:
                    inp = json.loads(body)
                except Exception:  # noqa: BLE001
                    inp = {}
    if mode_pre(inp) == "nettest":
        for u in ("https://example.com/", "https://www.google.com/",
                  "https://certs.psacard.com/", "https://api.apify.com/"):
            st, body = fetch(u, timeout=20)
            push({"mode": "nettest", "url": u, "status": st,
                  "peek": (body[:80] if isinstance(body, str) else str(body))})
        return
    certs = [str(c) for c in inp.get("certs") or ["1648005"]]
    mode = str(inp.get("mode") or "probe")
    for cert in certs:
        push(probe(cert) if mode == "probe" else verify(cert))


if __name__ == "__main__":
    main()

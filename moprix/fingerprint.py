"""Lightweight response-based web technology fingerprinting from HTTP responses."""
from __future__ import annotations
import re
import ssl
import urllib.error
import urllib.request
from html.parser import HTMLParser



class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Keep technology fingerprinting on the URL supplied by the operator."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _open_response(request, timeout: float, context):
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=context), _NoRedirect()
    )
    return opener.open(request, timeout=timeout)


class _TitleParser(HTMLParser):
    def __init__(self):
        super().__init__(); self.in_title=False; self.parts=[]
    def handle_starttag(self,tag,attrs):
        if tag.lower()=="title": self.in_title=True
    def handle_endtag(self,tag):
        if tag.lower()=="title": self.in_title=False
    def handle_data(self,data):
        if self.in_title and len("".join(self.parts))<300: self.parts.append(data)

def analyze(url: str, timeout: float=5.0, verify_tls: bool=True) -> dict:
    """Fetch a bounded response and report evidence-based technology hints."""
    if "://" not in url: url="https://"+url
    ctx=ssl.create_default_context()
    if not verify_tls: ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
    req=urllib.request.Request(url,headers={"User-Agent":"moprix/0.12.0 (+https://github.com/ikergarciaf/moprix)","Range":"bytes=0-65535"})
    try:
        with _open_response(req, timeout, ctx) as response:
            headers=dict(response.headers); final=response.geturl()
            body=response.read(65536).decode("utf-8","replace")
            status=response.status
    except urllib.error.HTTPError as exc:
        headers=dict(exc.headers); final=url; status=exc.code
        try: body=exc.read(65536).decode("utf-8","replace")
        except OSError: body=""
    except (urllib.error.URLError,OSError,ValueError) as exc:
        return {"url":url,"error":str(exc),"technologies":[]}
    lower={k.lower():v for k,v in headers.items()}
    evidence=[]
    def add(name,source,detail):
        evidence.append({"name":name,"source":source,"evidence":str(detail)[:180]})
    server=lower.get("server","")
    powered=lower.get("x-powered-by","")
    if server:
        for pattern,name in [(r"nginx","Nginx"),(r"apache","Apache HTTP Server"),(r"microsoft-iis","Microsoft IIS"),(r"caddy","Caddy")]:
            if re.search(pattern,server,re.I): add(name,"Server header",server)
    if powered:
        for pattern,name in [(r"php","PHP"),(r"express","Express"),(r"asp\.net","ASP.NET"),(r"next\.js","Next.js")]:
            if re.search(pattern,powered,re.I): add(name,"X-Powered-By header",powered)
    signatures=[
        (r"wp-content|wp-includes","WordPress","HTML path"),
        (r"content=\".*drupal","Drupal","HTML generator"),
        (r"__next_data__|/_next/static/","Next.js","HTML asset marker"),
        (r"data-reactroot|react-dom","React","HTML marker"),
        (r"cdn\.shopify\.com|shopify-section","Shopify","HTML asset marker"),
        (r"laravel_session","Laravel","Cookie name"),
        (r"django","Django","Response header or HTML"),
        (r"Joomla!","Joomla","HTML generator"),
    ]
    haystack=body+"\n"+"\n".join(f"{k}: {v}" for k,v in headers.items())
    for pattern,name,source in signatures:
        match=re.search(pattern,haystack,re.I)
        if match: add(name,source,match.group(0))
    parser=_TitleParser()
    try: parser.feed(body)
    except Exception: pass
    return {"url":final,"status":status,"title":" ".join(" ".join(parser.parts).split()) or None,
            "technologies":evidence,"note":"Fingerprinting uses observable response clues; results are indicative, not definitive."}

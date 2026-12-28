"""Command line interface for moprix."""
from __future__ import annotations
import argparse, ipaddress, io, json, sys, zipfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse
from moprix import __version__, compare, completions, crawler, fingerprint, headers, inventory, ports, profiles, report, subdomains, tls, ui, web_assessment

BANNER = """\n+------------------------------------------+\n|                  moprix                  |\n|       Network reconnaissance toolkit     |\n|                 v{v:<8}                 |\n+------------------------------------------+\n"""
WEB_PORTS=[(443,"https"),(80,"http"),(8443,"https"),(8080,"http"),(8000,"http")]
TLS_PORTS=(443,8443)
COMMANDS={"quick","ports","headers","subdomains","tls","web","crawl","all","completion","compare","inventory","report"}

def normalize_target(raw: str) -> str:
    host=urlparse(raw.strip() if "://" in raw else "//"+raw.strip()).hostname
    if not host: raise ValueError(f"Invalid target: {raw!r}")
    return host

def is_ip(host: str) -> bool:
    try: ipaddress.ip_address(host); return True
    except ValueError: return False

def build_parser() -> argparse.ArgumentParser:
    p=argparse.ArgumentParser(prog="moprix",description="moprix — authorized network and web reconnaissance.")
    p.add_argument("--version",action="version",version=f"moprix {__version__}")
    sub=p.add_subparsers(dest="command",required=True)
    def common(sp):
        sp.add_argument("target",help="Domain, IP or URL")
        sp.add_argument("-o","--output",help="Write report (.pdf, .html, .json, .md or .zip bundle)")
        sp.add_argument("--json",action="store_true",help="Print JSON to stdout")
        sp.add_argument("-q","--quiet",action="store_true",help="Suppress banner and status messages")
        sp.add_argument("--no-color",action="store_true",help="Disable colored output")
        sp.add_argument("--report-mode",choices=("executive","technical","full"),default="full",help="PDF report content (default: full)")
        sp.add_argument("--language",choices=("es","en"),default="es",help="Report language (default: Spanish)")
    def port_opts(sp):
        sp.add_argument("-p","--ports",help="e.g. 22,80,8000-8100 (default: common ports)")
        sp.add_argument("-t","--timeout",type=float,default=1.0,help="Connect timeout in seconds")
        sp.add_argument("--no-banner",action="store_true",help="Skip banner grabbing")
    def threads(sp): sp.add_argument("--threads",type=int,help="Worker threads (default: 100 ports, 50 DNS)")
    sp=sub.add_parser("quick",help="Quick reconnaissance (default when a target is supplied)")
    common(sp); port_opts(sp); threads(sp); sp.add_argument("--insecure",action="store_true",help="Skip TLS verification")
    sp=sub.add_parser("ports",help="TCP port scan with conservative banner grabbing")
    common(sp); port_opts(sp); threads(sp)
    sp=sub.add_parser("headers",help="HTTP security header audit")
    common(sp); sp.add_argument("--insecure",action="store_true",help="Skip TLS verification")
    sp=sub.add_parser("subdomains",help="DNS subdomain discovery (wordlist)")
    common(sp); sp.add_argument("-w","--wordlist",help="Custom wordlist file"); threads(sp)
    sp=sub.add_parser("tls",help="TLS and certificate inspection")
    common(sp); sp.add_argument("--port",type=int,default=443)
    sp=sub.add_parser("web",help="Low-impact web configuration checks (cookies, CORS and HTTP methods)")
    common(sp); sp.add_argument("--insecure",action="store_true",help="Skip TLS verification")
    sp=sub.add_parser("crawl",help="Bounded same-origin web surface discovery")
    common(sp); sp.add_argument("--max-pages",type=int,default=30,help="Maximum HTML pages to visit (1-500)")
    sp.add_argument("--max-depth",type=int,default=2,help="Maximum link depth (0-10)")
    sp.add_argument("--max-requests",type=int,default=40,help="Hard HTTP request budget including robots.txt and sitemaps (1-1000)")
    sp.add_argument("--delay",type=float,default=1.0,help="Minimum seconds between HTTP requests (0.5-60)")
    sp.add_argument("--timeout",type=float,default=5.0,help="HTTP request timeout in seconds")
    sp.add_argument("--insecure",action="store_true",help="Skip TLS verification")
    sp=sub.add_parser("all",help="Standard modules; subdomain discovery is opt-in")
    common(sp); port_opts(sp); sp.add_argument("--insecure",action="store_true",help="Skip TLS verification")
    sp.add_argument("--profile",choices=("standard","deep"),default="standard",help="Assessment profile (deep scans ports 1-1024 plus common ports and crawls a detected web service)")
    sp.add_argument("--profile-file",help="Load reusable scan settings from a JSON profile file")
    sp.add_argument("--max-pages",type=int,default=30,help="Deep profile crawler page limit (1-500)")
    sp.add_argument("--max-depth",type=int,default=2,help="Deep profile crawler depth (0-10)")
    sp.add_argument("--max-requests",type=int,default=40,help="Deep profile crawler request budget (1-1000)")
    sp.add_argument("--delay",type=float,default=1.0,help="Deep profile crawler delay (0.5-60 seconds)")
    sp.add_argument("--crawl-timeout",type=float,default=5.0,help="Deep profile HTTP request timeout in seconds")
    sp.add_argument("--include-subdomains",action="store_true",help="Also enumerate subdomains")
    sp.add_argument("-w","--wordlist",help="Custom subdomain wordlist"); threads(sp)
    sp=sub.add_parser("report",help="Render a saved JSON assessment without running another scan")
    sp.add_argument("report",help="Saved moprix JSON assessment")
    sp.add_argument("-o","--output",required=True,help="Output report (.pdf, .html, .json, .md or .zip bundle)")
    sp.add_argument("--language",choices=("es","en"),default="es",help="Report language (default: Spanish)")
    sp.add_argument("--report-mode",choices=("executive","technical","full"),default="full",help="PDF report content (default: full)")
    sp.add_argument("-q","--quiet",action="store_true",help="Suppress status messages")
    sp.add_argument("--no-color",action="store_true",help="Disable colored output")
    sp=sub.add_parser("inventory",help="Export a normalised asset inventory from a saved JSON report")
    sp.add_argument("report",help="Saved moprix JSON assessment")
    sp.add_argument("-o","--output",help="Write inventory (.json or .csv)")
    sp.add_argument("--json",action="store_true",help="Print JSON to stdout")
    sp.add_argument("-q","--quiet",action="store_true",help="Suppress status messages")
    sp.add_argument("--no-color",action="store_true",help="Disable colored output")
    sp=sub.add_parser("compare",help="Compare two saved moprix JSON reports")
    sp.add_argument("baseline",help="Earlier moprix JSON report")
    sp.add_argument("current",help="Newer moprix JSON report")
    sp.add_argument("-o","--output",help="Write comparison (.pdf, .html, .json, .md or .zip)")
    sp.add_argument("--json",action="store_true",help="Print JSON to stdout")
    sp.add_argument("-q","--quiet",action="store_true",help="Suppress banner and status messages")
    sp.add_argument("--no-color",action="store_true",help="Disable colored output")
    sp.add_argument("--report-mode",choices=("executive","technical","full"),default="full",help="PDF report content (default: full)")
    sp.add_argument("--language",choices=("es","en"),default="es",help="Report language (default: Spanish)")
    sp=sub.add_parser("completion",help="Print a shell completion script")
    sp.add_argument("shell",choices=sorted(completions.SCRIPTS))
    return p

def render_report_bundle(data: dict, report_mode: str="full", language: str="es") -> bytes:
    """Render one complete report in each supported format and package them."""
    from moprix.pdf_report import render_pdf

    files = {
        "informe.pdf": render_pdf(data, mode=report_mode, language=language),
        "informe.html": report.to_html(data, language=language).encode("utf-8"),
        "informe.json": report.to_json(data).encode("utf-8"),
        "informe.md": report.to_markdown(data, language=language).encode("utf-8"),
    }
    manifest = {
        "target": data.get("target"),
        "generated_at": data.get("generated"),
        "assessment_version": data.get("version", "unknown"),
        "report_renderer_version": __version__,
        "package_created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "language": language,
        "pdf_mode": report_mode,
        "files": list(files),
    }
    readme = (
        "Moprix - paquete de informes\n"
        "================================\n\n"
        "Este paquete contiene el mismo análisis en cuatro formatos.\n"
        f"Evaluación original: Moprix {data.get('version', 'desconocido')}. Generador de informes: Moprix {__version__}.\n"
        "- informe.pdf: documento completo para lectura y entrega.\n"
        "- informe.html: versión web independiente.\n"
        "- informe.json: datos estructurados para reutilización.\n"
        "- informe.md: versión de texto en Markdown.\n\n"
        "Los datos técnicos y las evidencias se conservan en el JSON. "
        "Los hallazgos requieren validación manual.\n"
    )
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
        for name, content in files.items():
            archive.writestr(name, content)
        archive.writestr("README.txt", readme.encode("utf-8"))
        archive.writestr("manifest.json", json.dumps(manifest, ensure_ascii=False, indent=2).encode("utf-8"))
    return buffer.getvalue()


def write_output(data: dict,path: str,report_mode: str="full",language: str="es") -> None:
    ext=Path(path).suffix.lower()
    renderers={".json":report.to_json,".md":report.to_markdown,".html":report.to_html,".pdf":__import__("moprix.pdf_report",fromlist=["render_pdf"]).render_pdf}
    if ext not in (*renderers, ".zip"): raise ValueError("Output file must end in .pdf, .html, .json, .md or .zip")
    out=Path(path); out.parent.mkdir(parents=True,exist_ok=True)
    if ext==".zip":
        out.write_bytes(render_report_bundle(data,report_mode,language))
        return
    rendered=renderers[ext](data,mode=report_mode,language=language) if ext==".pdf" else renderers[ext](data,language=language) if ext in (".html",".md") else renderers[ext](data)
    if ext==".pdf": out.write_bytes(rendered)
    else: out.write_text(rendered,encoding="utf-8")

def pick_web_url(host: str,open_ports: list[dict]) -> str | None:
    numbers={p["port"] for p in open_ports}
    candidates=[(p,s) for p,s in WEB_PORTS if p in numbers]
    known={p for p,_ in WEB_PORTS}
    candidates += [(p["port"],"http") for p in open_ports if p.get("service")=="http" and p["port"] not in known]
    if not candidates: return None
    port,scheme=candidates[0]
    default=(scheme=="https" and port==443) or (scheme=="http" and port==80)
    url_host = f"[{host}]" if ":" in host else host
    return f"{scheme}://{url_host}"+("" if default else f":{port}")

def run(args: argparse.Namespace,host: str) -> dict:
    cmd,quiet=args.command,args.quiet
    if cmd=="all" and getattr(args,"profile","standard")=="deep":
        if not 1 <= args.max_pages <= 500: raise ValueError("max-pages must be between 1 and 500")
        if not 0 <= args.max_depth <= 10: raise ValueError("max-depth must be between 0 and 10")
        if not 1 <= args.max_requests <= 1000: raise ValueError("max-requests must be between 1 and 1000")
        if not 0.5 <= args.delay <= 60: raise ValueError("delay must be between 0.5 and 60 seconds")
        if args.crawl_timeout <= 0: raise ValueError("crawl-timeout must be greater than zero")
    sections={}; skipped=[]
    if cmd in ("ports","quick","all"):
        if getattr(args,"ports",None):
            port_list=ports.parse_ports(args.ports)
        elif cmd=="all" and getattr(args,"profile","standard")=="deep":
            port_list=sorted(set(range(1,1025)) | set(ports.TOP_PORTS))
        else:
            port_list=ports.TOP_PORTS
        ui.status(f"Scanning {len(port_list)} TCP ports on {host}...",quiet)
        progress=ui.Progress("ports",enabled=not quiet)
        try:
            sections["ports"]=ports.scan(host,port_list,timeout=args.timeout,threads=getattr(args,"threads",None) or 100,banners=not args.no_banner,progress=progress)
        except BaseException:
            progress.close(completed=False)
            raise
        else:
            progress.close()
    open_list=sections.get("ports",{}).get("open_ports",[])
    open_numbers={p["port"] for p in open_list}
    if cmd=="crawl":
        crawl_url=args.target if "://" in args.target else "https://"+args.target
        ui.status(f"Discovering same-origin web surface on {crawl_url}...",quiet)
        sections["crawl"]=crawler.crawl(crawl_url,max_pages=args.max_pages,max_depth=args.max_depth,max_requests=args.max_requests,delay=args.delay,timeout=args.timeout,verify_tls=not args.insecure)
    if cmd=="web":
        ui.status(f"Checking cookies, CORS and HTTP methods on {args.target}...",quiet)
        sections["web"]=web_assessment.audit(args.target,verify_tls=not getattr(args,"insecure",False))
    if cmd=="headers" or cmd in ("quick","all"):
        url=args.target if cmd=="headers" else pick_web_url(host,open_list)
        if url:
            ui.status(f"Auditing HTTP security headers on {url}...",quiet)
            sections["headers"]=headers.audit(url,verify_tls=not getattr(args,"insecure",False))
            sections["fingerprint"]=fingerprint.analyze(url,verify_tls=not getattr(args,"insecure",False))
            if cmd=="all":
                ui.status(f"Checking cookies, CORS and HTTP methods on {url}...",quiet)
                sections["web"]=web_assessment.audit(url,verify_tls=not getattr(args,"insecure",False))
                if getattr(args,"profile","standard")=="deep":
                    ui.status(f"Discovering same-origin web surface on {url}...",quiet)
                    sections["crawl"]=crawler.crawl(url,max_pages=args.max_pages,max_depth=args.max_depth,
                        max_requests=args.max_requests,delay=args.delay,timeout=args.crawl_timeout,
                        verify_tls=not getattr(args,"insecure",False))
        elif cmd!="headers": skipped.append("headers: no web port detected")
    if cmd=="subdomains" or (cmd=="all" and args.include_subdomains):
        if is_ip(host):
            if cmd=="subdomains": raise ValueError("Subdomain discovery requires a domain name, not an IP address")
            skipped.append("subdomains: target is an IP address")
        else:
            words=subdomains.load_wordlist(args.wordlist)
            ui.status(f"Resolving {len(words)} common subdomain names...",quiet)
            progress=ui.Progress("subdomains",enabled=not quiet)
            try:
                sections["subdomains"]=subdomains.enumerate_subdomains(host,words,threads=getattr(args,"threads",None) or 50,progress=progress)
            except BaseException:
                progress.close(completed=False)
                raise
            else:
                progress.close()
    elif cmd=="all": skipped.append("subdomains: not requested (use --include-subdomains)")
    if cmd=="tls":
        ui.status(f"Inspecting TLS on {host}:{args.port}...",quiet); sections["tls"]=tls.inspect(host,args.port)
    elif cmd in ("quick","all"):
        port=next((p for p in TLS_PORTS if p in open_numbers),None)
        if port:
            ui.status(f"Inspecting TLS on port {port}...",quiet); sections["tls"]=tls.inspect(host,port)
        else: skipped.append("tls: no known TLS port detected")
    if skipped: sections["skipped"]=skipped
    return sections

def interactive() -> int:
    """Offer the two common scan modes; keep specialist commands in the CLI."""
    ui.setup()
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        print("Use 'moprix --help' or run 'moprix example.com' for quick reconnaissance.")
        return 0
    print(ui.cyan(BANNER.format(v=__version__)))
    print("\nUse moprix only on systems you own or are authorised to assess.")
    print("\n  1) Quick scan       Recommended for a first look")
    print("  2) Full scan        Standard network and web checks")
    print("  0) Exit")
    try:
        choice=input("\nChoose an option: ").strip()
        if choice=="0": return 0
        if choice not in ("1","2"):
            ui.warn("Please choose 1, 2 or 0.")
            return 2
        target=input("Target (domain, IP or URL): ").strip()
        if not target:
            ui.warn("A target is required.")
            return 2
        output=input("Report file (Enter to skip, e.g. report.zip): ").strip()
        command=["quick" if choice=="1" else "all",target]
        if output:
            command.extend(["-o",output])
        return main(command)
    except (EOFError,KeyboardInterrupt):
        print()
        return 130

def main(argv: list[str] | None=None) -> int:
    if argv is None: argv=sys.argv[1:]
    if not argv: return interactive()
    if argv[0] not in COMMANDS and not argv[0].startswith("-"): argv=["quick",*argv]
    args=build_parser().parse_args(argv)
    if args.command=="completion":
        print(completions.SCRIPTS[args.shell],end=""); return 0
    if args.command=="report":
        ui.setup(False if args.no_color else None)
        try:
            if Path(args.output).suffix.lower() not in (".pdf",".html",".json",".md",".zip"):
                raise ValueError("Output file must end in .pdf, .html, .json, .md or .zip")
            source=compare.load_report(args.report)
            write_output(source,args.output,args.report_mode,args.language)
            ui.status(f"Report written to {args.output}",args.quiet)
            return 0
        except (ValueError,FileNotFoundError) as exc:
            ui.error(str(exc)); return 2
    if args.command=="inventory":
        ui.setup(False if args.no_color else None)
        try:
            if args.output and Path(args.output).suffix.lower() not in (".json",".csv"):
                raise ValueError("Inventory output must end in .json or .csv")
            source=compare.load_report(args.report)
            result=inventory.build_inventory(source)
            print(inventory.to_json(result) if args.json else inventory.to_terminal(result))
            if args.output:
                output=Path(args.output)
                output.parent.mkdir(parents=True,exist_ok=True)
                rendered=inventory.to_csv(result) if output.suffix.lower()==".csv" else inventory.to_json(result)
                with output.open("w",encoding="utf-8",newline="") as stream:
                    stream.write(rendered)
                ui.status(f"Asset inventory written to {args.output}",args.quiet)
            return 0
        except (ValueError,FileNotFoundError) as exc:
            ui.error(str(exc)); return 2
    if args.command=="compare":
        ui.setup(False if args.no_color else None)
        try:
            if args.output and Path(args.output).suffix.lower() not in (".json",".md",".html",".pdf",".zip"):
                raise ValueError("Output file must end in .pdf, .html, .json, .md or .zip")
            baseline=compare.load_report(args.baseline)
            current=compare.load_report(args.current)
            result=compare.compare_reports(baseline,current)
            data=report.build(result["target"],comparison=result)
            print(report.to_json(data) if args.json else report.to_terminal(data))
            if args.output:
                write_output(data,args.output,args.report_mode,args.language)
                ui.status(f"Comparison written to {args.output}",args.quiet)
            return 0
        except (ValueError,FileNotFoundError) as exc:
            ui.error(str(exc)); return 2
    ui.setup(False if args.no_color else None)
    if not args.quiet: print(ui.cyan(BANNER.format(v=__version__)),file=sys.stderr)
    try:
        if args.command=="all" and args.profile_file:
            settings=profiles.load_profile(args.profile_file)
            profiles.apply_profile(args,settings,explicit_options=set(argv))
            if settings.get("name"):
                ui.status(f"Using custom profile: {settings['name']}",args.quiet)
        host=normalize_target(args.target)
        if args.output and Path(args.output).suffix.lower() not in (".json", ".md", ".html", ".pdf", ".zip"):
            raise ValueError("Output file must end in .pdf, .html, .json, .md or .zip")
        if getattr(args,"timeout",1.0)<=0: raise ValueError("Timeout must be greater than zero")
        sections=run(args,host)
    except (ValueError,FileNotFoundError) as exc: ui.error(str(exc)); return 2
    except KeyboardInterrupt: print(file=sys.stderr); ui.warn("Interrupted."); return 130
    data=report.build(host,**sections)
    print(report.to_json(data) if args.json else report.to_terminal(data))
    if args.output:
        write_output(data,args.output,args.report_mode,args.language); ui.status(f"Report written to {args.output}",args.quiet)
    failed=any(isinstance(v,dict) and v.get("error") for v in sections.values())
    if args.command in ("quick","all"): failed=bool(sections.get("ports",{}).get("error"))
    return 1 if failed else 0

if __name__=="__main__": raise SystemExit(main())

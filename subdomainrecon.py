import tkinter as tk
from tkinter import ttk, scrolledtext, filedialog, messagebox
import threading
import socket
import queue
import time
import os
import json
import urllib.request
import urllib.error
import ssl
import re
import datetime

# ─────────────────────────────────────────────────────────────
#  Built-in wordlist  (~250 entries)
# ─────────────────────────────────────────────────────────────
WORDLIST = [
    "www","mail","ftp","webmail","smtp","pop","ns1","ns2","ns3","ns4","ns5",
    "vpn","vpn2","m","smtp2","mail2","mail3","remote","blog","support","api",
    "api2","api3","dev","dev2","staging","stage","test","test2","admin","admin2",
    "portal","secure","shop","web","web2","cloud","app","app2","mx","mx1","mx2",
    "email","mobile","static","static2","cdn","cdn2","media","media2","img",
    "images","download","downloads","gateway","proxy","proxy2","beta","demo",
    "old","new","backup","backup2","login","dashboard","help","docs","wiki",
    "forum","status","monitor","analytics","panel","cpanel","whm","webdisk",
    "autodiscover","autoconfig","imap","pop3","smtp3","exchange","owa",
    "intranet","internal","corp","office","auth","sso","id","account","accounts",
    "pay","payment","billing","crm","erp","git","gitlab","github","jenkins",
    "jira","confluence","kb","assets","files","s3","bucket","storage","upload",
    "uploads","data","db","database","server","server1","server2","server3",
    "host","host1","host2","node","node1","node2","lb","load","aws","gcp",
    "azure","k8s","kube","docker","ci","cd","v1","v2","v3","sandbox","uat",
    "qa","prod","production","preview","review","canary","edge","origin",
    "cache","relay","imap4","webservice","ws","wss","live","video","stream",
    "chat","im","meet","voip","sip","rdp","ssh","sftp","ftp2","net","network",
    "fw","firewall","router","switch","radius","ldap","ad","dc","dc1","dc2",
    "dns","dns1","dns2","ntp","syslog","nagios","zabbix","grafana","kibana",
    "elastic","logstash","redis","memcache","kafka","rabbit","mq","queue",
    "worker","job","scheduler","cron","hook","webhook","callback","event",
    "push","pull","sync","batch","report","reports","bi","metrics","logs",
    "health","ping","check","signup","register","verify","reset","confirm",
    "invite","join","setup","config","manage","mgmt","console","terminal",
    "thumb","gallery","avatar","profile","user","users","member","members",
    "customer","customers","partner","partners","store","cart","checkout",
    "order","orders","invoice","ticket","tickets","desk","helpdesk","faq",
    "community","social","feed","ads","track","tracking","security","trust",
    "abuse","api-v1","api-v2","graphql","grpc","socket","io","cdn3","assets3",
    "share","shared","archive","archives","release","releases","artifact",
    "registry","repo","repos","code","build","builds","deploy","deployments",
    "infra","infrastructure","cluster","clusters","pod","pods","services",
    "gateway2","ingress","egress","waf","ids","ips","siem","vault","secrets",
    "pki","ca","cert","certs","crl","ocsp","saml","oauth","openid","oidc",
    "directory","catalog","search","suggest","recommend","ai","ml","model",
    "train","inference","predict","etl","pipeline","stream2","events","bus",
    "notify","notification","notifications","alert","alerts","alarm","alarms",
    "dashboard2","reporting","export","import","migrate","migration","legacy",
    "classic","v4","v5","2","3","4","int","integration","integrations","ext",
    "external","partner2","b2b","b2c","marketplace","exchange2","hub","hubs",
    "connect","connects","relay2","forwarder","collector","aggregator","broker",
]

# ─────────────────────────────────────────────────────────────
#  Passive OSINT sources
# ─────────────────────────────────────────────────────────────

def _get(url, timeout=14):
    ctx = ssl.create_default_context()
    req = urllib.request.Request(url, headers={
        "User-Agent": "Mozilla/5.0 SubdomainRecon/2.1",
        "Accept": "application/json, text/plain, */*",
    })
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
        return r.read().decode("utf-8", errors="ignore")

def _clean(name, domain):
    name = name.strip().lstrip("*.").lower()
    return name if (name.endswith(f".{domain}") and name != domain) else None

# 1. crt.sh – certificate transparency
def fetch_crtsh(domain):
    try:
        data = json.loads(_get(f"https://crt.sh/?q=%25.{domain}&output=json"))
        found = set()
        for e in data:
            for n in e.get("name_value","").splitlines():
                c = _clean(n, domain)
                if c: found.add(c)
        return list(found)
    except Exception:
        return []

# 2. HackerTarget
def fetch_hackertarget(domain):
    try:
        text = _get(f"https://api.hackertarget.com/hostsearch/?q={domain}")
        found = []
        for line in text.splitlines():
            p = line.split(",")
            if p:
                c = _clean(p[0], domain)
                if c: found.append(c)
        return found
    except Exception:
        return []

# 3. AlienVault OTX
def fetch_alienvault(domain):
    try:
        data = json.loads(_get(f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns"))
        found = set()
        for r in data.get("passive_dns", []):
            c = _clean(r.get("hostname",""), domain)
            if c: found.add(c)
        return list(found)
    except Exception:
        return []

# 4. ThreatCrowd
def fetch_threatcrowd(domain):
    try:
        data = json.loads(_get(f"https://www.threatcrowd.org/searchApi/v2/domain/report/?domain={domain}"))
        found = []
        for sub in data.get("subdomains", []):
            c = _clean(sub, domain)
            if c: found.append(c)
        return found
    except Exception:
        return []

# 5. RapidDNS
def fetch_rapiddns(domain):
    try:
        html = _get(f"https://rapiddns.io/subdomain/{domain}?full=1")
        subs = re.findall(r'<td>([a-z0-9._-]+\.' + re.escape(domain) + r')</td>', html)
        return list({s for s in subs if _clean(s, domain)})
    except Exception:
        return []

# 6. Anubis DB
def fetch_anubis(domain):
    try:
        data = json.loads(_get(f"https://jldc.me/anubis/subdomains/{domain}"))
        found = []
        for sub in data:
            c = _clean(sub, domain)
            if c: found.append(c)
        return found
    except Exception:
        return []

# 7. URLScan.io
def fetch_urlscan(domain):
    try:
        data = json.loads(_get(f"https://urlscan.io/api/v1/search/?q=domain:{domain}&size=200"))
        found = set()
        for r in data.get("results", []):
            page = r.get("page", {})
            for field in ("domain", "ptr"):
                c = _clean(page.get(field, ""), domain)
                if c: found.add(c)
        return list(found)
    except Exception:
        return []

# 8. BufferOver (Riddler)
def fetch_bufferover(domain):
    try:
        data = json.loads(_get(f"https://dns.bufferover.run/dns?q=.{domain}"))
        found = set()
        for record in (data.get("FDNS_A") or []) + (data.get("RDNS") or []):
            parts = record.split(",")
            for p in parts:
                c = _clean(p, domain)
                if c: found.add(c)
        return list(found)
    except Exception:
        return []

# DNS resolve
def resolve_host(hostname, timeout=1.0):
    old = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        return socket.gethostbyname(hostname)
    except socket.gaierror:
        return None
    finally:
        socket.setdefaulttimeout(old)

SOURCES = [
    ("crt.sh",       fetch_crtsh),
    ("HackerTarget", fetch_hackertarget),
    ("AlienVault",   fetch_alienvault),
    ("ThreatCrowd",  fetch_threatcrowd),
    ("RapidDNS",     fetch_rapiddns),
    ("Anubis DB",    fetch_anubis),
    ("URLScan.io",   fetch_urlscan),
    ("BufferOver",   fetch_bufferover),
]

# ─────────────────────────────────────────────────────────────
#  GUI
# ─────────────────────────────────────────────────────────────

class SubdomainScanner:
    BG     = "#0f1117"
    CARD   = "#1a1d27"
    PANEL  = "#222536"
    ACCENT = "#6366f1"
    GREEN  = "#22c55e"
    BLUE   = "#60a5fa"
    GRAY   = "#64748b"
    FG     = "#e2e8f0"
    ENTRY  = "#111320"
    RED    = "#ef4444"
    YELLOW = "#f59e0b"
    ORANGE = "#fb923c"

    def __init__(self):
        self.root = tk.Tk()
        self.root.title("Subdomain Recon v2")
        self.root.geometry("980x720")
        self.root.configure(bg=self.BG)
        self.root.resizable(True, True)
        self.root.minsize(820, 580)

        self.stop_event    = threading.Event()
        self.result_queue  = queue.Queue()
        self.found_count   = 0
        self.scanned_count = 0
        self.total_count   = 0
        self.all_found     = []   # [(subdomain, ip, source)]
        self.src_vars      = {}   # name -> BooleanVar

        self._build_ui()

    # ── build ───────────────────────────────────────────────────

    def _build_ui(self):
        # top bar
        bar = tk.Frame(self.root, bg=self.ACCENT, height=46)
        bar.pack(fill="x"); bar.pack_propagate(False)
        tk.Label(bar, text="  Subdomain Recon  v2", font=("Helvetica",13,"bold"),
                 bg=self.ACCENT, fg="white").pack(side="left", padx=14, pady=8)
        self.time_label = tk.Label(bar, text="", font=("Helvetica",9),
                                   bg=self.ACCENT, fg="#c7d2fe")
        self.time_label.pack(side="right", padx=14)

        body = tk.Frame(self.root, bg=self.BG)
        body.pack(fill="both", expand=True, padx=14, pady=10)

        # ── LEFT panel ─────────────────────────────
        left = tk.Frame(body, bg=self.BG, width=275)
        left.pack(side="left", fill="y", padx=(0,10))
        left.pack_propagate(False)

        self._lbl(left, "TARGET DOMAIN")
        self.domain_var = tk.StringVar(value="example.com")
        tk.Entry(left, textvariable=self.domain_var,
                 bg=self.ENTRY, fg=self.FG, insertbackground=self.FG,
                 font=("Helvetica",11), relief="flat", bd=4
                 ).pack(fill="x", pady=(0,8))

        self._lbl(left, "WORDLIST")
        wr = tk.Frame(left, bg=self.BG); wr.pack(fill="x", pady=(0,8))
        self.wordlist_var = tk.StringVar(value="Built-in (default)")
        tk.Entry(wr, textvariable=self.wordlist_var, bg=self.ENTRY, fg=self.GRAY,
                 font=("Helvetica",9), relief="flat", bd=3
                 ).pack(side="left", fill="x", expand=True)
        tk.Button(wr, text="Browse", bg=self.PANEL, fg=self.FG, relief="flat",
                  font=("Helvetica",8), cursor="hand2",
                  command=self._browse_wordlist).pack(side="left", padx=(4,0))

        self._lbl(left, "SCAN OPTIONS")
        self._spinrow(left, "Threads",     "thread_var",  tk.IntVar,    100,  1, 500)
        self._spinrow(left, "Timeout (s)", "timeout_var", tk.DoubleVar, 1.0, 0.5, 10.0, 0.5)

        self._lbl(left, "PASSIVE SOURCES")
        src_scroll = tk.Frame(left, bg=self.BG)
        src_scroll.pack(fill="x", pady=(0,4))
        for name, _ in SOURCES:
            self.src_vars[name] = self._chk(src_scroll, name, True)

        # toggle all
        tog = tk.Frame(left, bg=self.BG); tog.pack(fill="x", pady=(0,8))
        tk.Button(tog, text="All On",  bg=self.PANEL, fg=self.FG, relief="flat",
                  font=("Helvetica",8), cursor="hand2",
                  command=lambda: self._toggle_srcs(True)).pack(side="left", padx=(0,4))
        tk.Button(tog, text="All Off", bg=self.PANEL, fg=self.FG, relief="flat",
                  font=("Helvetica",8), cursor="hand2",
                  command=lambda: self._toggle_srcs(False)).pack(side="left")

        # start/stop
        bf = tk.Frame(left, bg=self.BG); bf.pack(fill="x", pady=(4,0))
        self.start_btn = tk.Button(bf, text="▶  Start Scan",
                                    bg=self.ACCENT, fg="white",
                                    font=("Helvetica",11,"bold"), relief="flat",
                                    cursor="hand2", command=self._start_scan)
        self.start_btn.pack(fill="x", pady=(0,5))
        self.stop_btn = tk.Button(bf, text="■  Stop",
                                   bg=self.RED, fg="white",
                                   font=("Helvetica",11,"bold"), relief="flat",
                                   cursor="hand2", state="disabled",
                                   command=self._stop_scan)
        self.stop_btn.pack(fill="x")

        # stats strip
        sf = tk.Frame(left, bg=self.PANEL, pady=8)
        sf.pack(fill="x", pady=(12,0))
        self.sv_found   = self._stat(sf, "Found",   "0", self.GREEN)
        self.sv_scanned = self._stat(sf, "Scanned", "0", self.BLUE)
        self.sv_total   = self._stat(sf, "Total",   "0", self.GRAY)

        # ── RIGHT results ──────────────────────────
        right = tk.Frame(body, bg=self.BG)
        right.pack(side="left", fill="both", expand=True)

        hr = tk.Frame(right, bg=self.BG); hr.pack(fill="x", pady=(0,4))
        tk.Label(hr, text="Results", bg=self.BG, fg=self.FG,
                 font=("Helvetica",11,"bold")).pack(side="left")
        tk.Button(hr, text="Export CSV",  bg=self.PANEL, fg=self.FG, relief="flat",
                  font=("Helvetica",9), cursor="hand2",
                  command=lambda: self._save("csv")).pack(side="right")
        tk.Button(hr, text="Export TXT",  bg=self.PANEL, fg=self.FG, relief="flat",
                  font=("Helvetica",9), cursor="hand2",
                  command=lambda: self._save("txt")).pack(side="right", padx=(0,4))
        tk.Button(hr, text="Clear", bg=self.PANEL, fg=self.FG, relief="flat",
                  font=("Helvetica",9), cursor="hand2",
                  command=self._clear).pack(side="right", padx=(0,4))

        self.results_text = scrolledtext.ScrolledText(
            right, bg=self.ENTRY, fg=self.GREEN, font=("Courier",10),
            relief="flat", bd=0, insertbackground=self.FG, state="disabled")
        self.results_text.pack(fill="both", expand=True)
        self.results_text.tag_config("found",  foreground=self.GREEN)
        self.results_text.tag_config("ip",     foreground=self.BLUE)
        self.results_text.tag_config("info",   foreground=self.GRAY)
        self.results_text.tag_config("src",    foreground=self.YELLOW)
        self.results_text.tag_config("warn",   foreground=self.ORANGE)
        self.results_text.tag_config("head",   foreground=self.ACCENT)
        self.results_text.tag_config("pass_nr",foreground="#a78bfa")

        # progress bar + status
        pf = tk.Frame(self.root, bg=self.BG)
        pf.pack(fill="x", padx=14, pady=(0,8))
        style = ttk.Style(); style.theme_use("clam")
        style.configure("R.Horizontal.TProgressbar",
                        troughcolor=self.PANEL, background=self.ACCENT, thickness=6)
        self.progress_var = tk.DoubleVar()
        ttk.Progressbar(pf, variable=self.progress_var, maximum=100,
                         style="R.Horizontal.TProgressbar").pack(fill="x")
        self.status_var = tk.StringVar(value="Ready — enter a domain and click Start.")
        tk.Label(pf, textvariable=self.status_var, bg=self.BG, fg=self.GRAY,
                 font=("Helvetica",9)).pack(anchor="w", pady=(2,0))

    # ── helpers ─────────────────────────────────────────────────

    def _lbl(self, p, t):
        tk.Label(p, text=t, bg=self.BG, fg=self.GRAY,
                 font=("Helvetica",8,"bold")).pack(anchor="w", pady=(8,2))

    def _spinrow(self, p, label, attr, VCls, default, lo, hi, inc=1):
        r = tk.Frame(p, bg=self.BG); r.pack(fill="x", pady=2)
        tk.Label(r, text=label, bg=self.BG, fg=self.FG,
                 font=("Helvetica",9), width=14, anchor="w").pack(side="left")
        v = VCls(value=default); setattr(self, attr, v)
        tk.Spinbox(r, from_=lo, to=hi, increment=inc, textvariable=v,
                   width=7, bg=self.ENTRY, fg=self.FG, insertbackground=self.FG,
                   font=("Helvetica",10), relief="flat", bd=3,
                   buttonbackground=self.PANEL).pack(side="left")

    def _chk(self, p, text, default=True):
        v = tk.BooleanVar(value=default)
        tk.Checkbutton(p, text=text, variable=v, bg=self.BG, fg=self.FG,
                       selectcolor=self.ENTRY, activebackground=self.BG,
                       activeforeground=self.FG,
                       font=("Helvetica",9)).pack(anchor="w")
        return v

    def _stat(self, p, label, val, color):
        col = tk.Frame(p, bg=self.PANEL); col.pack(side="left", expand=True)
        v = tk.StringVar(value=val)
        tk.Label(col, textvariable=v, bg=self.PANEL, fg=color,
                 font=("Helvetica",15,"bold")).pack()
        tk.Label(col, text=label, bg=self.PANEL, fg=self.GRAY,
                 font=("Helvetica",8)).pack()
        return v

    def _toggle_srcs(self, state):
        for v in self.src_vars.values():
            v.set(state)

    # ── actions ─────────────────────────────────────────────────

    def _browse_wordlist(self):
        p = filedialog.askopenfilename(filetypes=[("Text","*.txt"),("All","*.*")])
        if p: self.wordlist_var.set(p)

    def _clear(self):
        self.results_text.config(state="normal")
        self.results_text.delete("1.0","end")
        self.results_text.config(state="disabled")
        self.found_count = 0; self.all_found.clear(); self.sv_found.set("0")

    def _save(self, fmt="txt"):
        if not self.all_found:
            messagebox.showinfo("Info","No results to export."); return
        ext = ".csv" if fmt == "csv" else ".txt"
        p = filedialog.asksaveasfilename(defaultextension=ext,
                filetypes=[("CSV","*.csv"),("Text","*.txt")])
        if not p: return
        with open(p,"w") as f:
            if fmt == "csv":
                f.write("subdomain,ip,source\n")
                for s,i,src in self.all_found:
                    f.write(f"{s},{i},{src}\n")
            else:
                f.write(f"# Subdomain Recon — {datetime.datetime.now():%Y-%m-%d %H:%M}\n")
                for s,i,src in self.all_found:
                    f.write(f"{s}\t{i}\t[{src}]\n")
        messagebox.showinfo("Exported", f"Saved {len(self.all_found)} results to:\n{p}")

    def _log(self, text, tag="info"):
        self.results_text.config(state="normal")
        self.results_text.insert("end", text+"\n", tag)
        self.results_text.see("end")
        self.results_text.config(state="disabled")

    # ── scan orchestration ───────────────────────────────────────

    def _start_scan(self):
        domain = self.domain_var.get().strip()
        if not domain:
            messagebox.showerror("Error","Please enter a target domain."); return
        domain = domain.replace("http://","").replace("https://","").split("/")[0].lower()
        self.domain_var.set(domain)

        wl = self.wordlist_var.get().strip()
        if os.path.isfile(wl):
            with open(wl,"r",errors="ignore") as f:
                words = [l.strip() for l in f if l.strip()]
        else:
            words = WORDLIST

        self.stop_event.clear()
        self.found_count = self.scanned_count = self.total_count = 0
        self.all_found.clear()
        self.progress_var.set(0)
        self._clear()
        self._scan_start_time = time.time()

        self.start_btn.config(state="disabled")
        self.stop_btn.config(state="normal")

        self._log(f"  Subdomain Recon v2  ·  {datetime.datetime.now():%Y-%m-%d %H:%M:%S}", "head")
        self._log(f"  Target  : {domain}", "head")
        self._log(f"  Wordlist: {len(words)} entries | Threads: {self.thread_var.get()} | Timeout: {self.timeout_var.get()}s","head")
        self._log("─"*64, "info")

        threading.Thread(target=self._master_worker,
                         args=(domain,words), daemon=True).start()
        self._poll_queue()
        self._update_timer()

    def _stop_scan(self):
        self.stop_event.set()
        self.status_var.set("Stopping…")

    def _update_timer(self):
        if hasattr(self, "_scan_start_time") and self.stop_btn["state"] == "normal":
            elapsed = time.time() - self._scan_start_time
            m, s = divmod(int(elapsed), 60)
            self.time_label.config(text=f"⏱  {m:02d}:{s:02d}")
            self.root.after(1000, self._update_timer)
        else:
            if hasattr(self, "_scan_start_time"):
                elapsed = time.time() - self._scan_start_time
                m, s = divmod(int(elapsed), 60)
                self.time_label.config(text=f"✓  {m:02d}:{s:02d}")

    # ── master worker ────────────────────────────────────────────

    def _master_worker(self, domain, words):
        passive = {}   # sub -> source_name

        for name, fn in SOURCES:
            if self.stop_event.is_set(): break
            if not self.src_vars[name].get(): continue
            self.result_queue.put(("status", f"Querying {name}…", None))
            try:
                results = fn(domain)
                if results:
                    for r in results:
                        if r not in passive:
                            passive[r] = name
                    self.result_queue.put(("src_ok", f"  ✔  {name:<18} {len(results)} found", None))
                else:
                    self.result_queue.put(("src_warn", f"  ✘  {name:<18} no results", None))
            except Exception as e:
                self.result_queue.put(("src_warn", f"  ✘  {name:<18} error: {e}", None))

        if passive and not self.stop_event.is_set():
            self.result_queue.put(("log","─"*64,"info"))
            self.result_queue.put(("log",f"  PASSIVE  ({len(passive)} unique subdomains)","src"))
            self.result_queue.put(("status", f"Resolving {len(passive)} passive hits…", None))
            for sub, src in sorted(passive.items()):
                if self.stop_event.is_set(): break
                ip = resolve_host(sub, self.timeout_var.get())
                if ip:
                    self.result_queue.put(("found", sub, ip, src))
                else:
                    self.result_queue.put(("found_nr", sub, "—", src))

        if not self.stop_event.is_set():
            self.result_queue.put(("log","─"*64,"info"))
            self.result_queue.put(("log","  BRUTE-FORCE  (DNS)","src"))
            already = {s for s,_,__ in self.all_found}
            brute   = [w for w in words if f"{w}.{domain}" not in already]
            self.total_count = len(brute)
            self.result_queue.put(("set_total", self.total_count, None))
            self._brute_force(domain, brute)

        self.result_queue.put(("done", None, None))

    def _brute_force(self, domain, words):
        lock  = threading.Lock()
        maxth = self.thread_var.get()
        tout  = self.timeout_var.get()
        ths   = []

        def check(w):
            if self.stop_event.is_set(): return
            sub = f"{w}.{domain}"
            ip  = resolve_host(sub, tout)
            if ip:
                self.result_queue.put(("found", sub, ip, "brute-force"))
            with lock:
                self.scanned_count += 1
            self.result_queue.put(("progress", self.scanned_count, None))

        for w in words:
            if self.stop_event.is_set(): break
            t = threading.Thread(target=check, args=(w,), daemon=True)
            t.start(); ths.append(t)
            while sum(1 for th in ths if th.is_alive()) >= maxth:
                time.sleep(0.02)
        for t in ths: t.join()

    # ── queue poll ───────────────────────────────────────────────

    def _poll_queue(self):
        try:
            while True:
                item = self.result_queue.get_nowait()
                kind = item[0]

                if kind == "found":
                    _, sub, ip, src = item
                    key = (sub, ip, src)
                    if sub not in {s for s,_,__ in self.all_found}:
                        self.all_found.append(key)
                        self.found_count += 1
                        self.sv_found.set(str(self.found_count))
                        self._log(f"  ✓  {sub}", "found")
                        self._log(f"     {ip}   [{src}]", "ip")

                elif kind == "found_nr":
                    _, sub, ip, src = item
                    if sub not in {s for s,_,__ in self.all_found}:
                        self.all_found.append((sub, ip, src))
                        self.found_count += 1
                        self.sv_found.set(str(self.found_count))
                        self._log(f"  ◎  {sub}   (passive, unresolved)  [{src}]", "pass_nr")

                elif kind == "progress":
                    _, n, __ = item
                    self.sv_scanned.set(str(n))
                    if self.total_count:
                        self.progress_var.set(n/self.total_count*100)
                        self.status_var.set(
                            f"Brute-forcing…  {n}/{self.total_count}  |  Found: {self.found_count}")

                elif kind == "set_total":
                    self.total_count = item[1]; self.sv_total.set(str(item[1]))

                elif kind == "status":
                    self.status_var.set(item[1])

                elif kind in ("src_ok", "src_warn"):
                    tag = "src" if kind == "src_ok" else "warn"
                    self._log(item[1], tag)

                elif kind == "log":
                    self._log(item[1], item[2])

                elif kind == "done":
                    self._scan_done(); return

        except queue.Empty:
            pass
        self.root.after(50, self._poll_queue)

    def _scan_done(self):
        stopped = self.stop_event.is_set()
        self._log("─"*64, "info")
        msg = "Scan stopped" if stopped else "Scan complete"
        elapsed = time.time() - getattr(self, "_scan_start_time", time.time())
        m, s = divmod(int(elapsed), 60)
        self._log(f"  {msg}  ·  {self.found_count} unique subdomains  ·  {m:02d}m {s:02d}s", "head")
        self.status_var.set(f"{msg}  —  {self.found_count} subdomains  |  {m:02d}m {s:02d}s elapsed")
        self.progress_var.set(100)
        self.start_btn.config(state="normal")
        self.stop_btn.config(state="disabled")

    def run(self):
        self.root.mainloop()


if __name__ == "__main__":
    app = SubdomainScanner()
    app.run()
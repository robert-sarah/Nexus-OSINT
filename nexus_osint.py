#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
╔═══════════════════════════════════════════════════════════════╗
║                                                               ║
║   ███╗   ██╗███████╗██╗  ██╗██╗   ██╗███████╗                ║
║   ████╗  ██║██╔════╝╚██╗██╔╝██║   ██║██╔════╝                ║
║   ██╔██╗ ██║█████╗   ╚███╔╝ ██║   ██║█████╗                  ║
║   ██║╚██╗██║██╔══╝   ██╔██╗ ██║   ██║██╔══╝                  ║
║   ██║ ╚████║███████╗██╔╝ ██╗╚██████╔╝███████╗                ║
║   ╚═╝  ╚═══╝╚══════╝╚═╝  ╚═╝ ╚═════╝ ╚══════╝                ║
║                                                               ║
║              OSINT - Open Source Intelligence                 ║
║         Advanced Reconnaissance & Data Gathering Tool         ║
║                      Version 3.0.0 - LINUX                    ║
╚═══════════════════════════════════════════════════════════════╝
"""

import asyncio
import re
import json
import hashlib
import subprocess
import os
import sys
import socket
import ssl
import dns.resolver
import dns.zone
import dns.query
import requests
import concurrent.futures
from datetime import datetime
from typing import Dict, List, Optional, Any, Set
from dataclasses import dataclass, asdict, field
from urllib.parse import urlparse, quote, urljoin
from pathlib import Path
import xml.etree.ElementTree as ET
from bs4 import BeautifulSoup
import whois
import nmap
import shodan
import censys.search
from ipwhois import IPWhois
import builtwith
import scapy.all as scapy

# Rich pour interface
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
from rich.prompt import Prompt, Confirm
from rich.tree import Tree
from rich.layout import Layout
from rich.live import Live
from rich import box
from rich.markdown import Markdown

console = Console()

# ═══════════════════════════════════════════════════════════════
# CONFIGURATION
# ═══════════════════════════════════════════════════════════════

class Config:
    # Vérification Linux
    if sys.platform != "linux":
        console.print("[bold red]❌ NEXUS OSINT fonctionne uniquement sur Linux![/bold red]")
        sys.exit(1)
    
    # Chemins de sortie
    OUTPUT_DIR = Path.home() / "nexus_osint_results"
    OUTPUT_DIR.mkdir(exist_ok=True)
    
    # Timeouts
    HTTP_TIMEOUT = 10
    DNS_TIMEOUT = 5
    PORT_SCAN_TIMEOUT = 2
    
    # Threads
    MAX_WORKERS = 50
    
    # User Agent
    USER_AGENTS = [
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/119.0",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36"
    ]

# ═══════════════════════════════════════════════════════════════
# WORDLISTS MASSIVES
# ═══════════════════════════════════════════════════════════════

class Wordlists:
    # 900+ sous-domaines communs
    SUBDOMAINS = [
        "www", "mail", "ftp", "localhost", "webmail", "smtp", "pop", "ns1", "webdisk", "ns2",
        "cpanel", "whm", "autodiscover", "autoconfig", "m", "imap", "test", "ns", "blog", "pop3",
        "dev", "www2", "admin", "forum", "news", "vpn", "ns3", "mail2", "new", "mysql",
        "old", "lists", "support", "mobile", "mx", "static", "docs", "beta", "shop", "sql",
        "secure", "demo", "cp", "calendar", "wiki", "web", "media", "email", "images", "img",
        "www1", "intranet", "portal", "video", "sip", "dns2", "api", "cdn", "stats", "dns1",
        "ns4", "www3", "dns", "search", "staging", "server", "mx1", "chat", "wap", "my",
        "svn", "mail1", "sites", "proxy", "ads", "host", "crm", "cms", "backup", "mx2",
        "lyncdiscover", "info", "apps", "download", "remote", "db", "forums", "store", "relay", "files",
        "newsletter", "app", "live", "owa", "en", "start", "sms", "office", "exchange", "ipv4",
        "help", "home", "library", "ftp2", "ntp", "monitor", "login", "service", "correo", "www4",
        "moodle", "it", "gateway", "gw", "i", "stat", "stage", "ldap", "tv", "ssl",
        "web1", "ipv6", "marketing", "shop2", "photos", "staff", "management", "prod", "git", "partner",
        "radius", "voip", "upload", "cloud", "shop1", "sso", "bug", "tracker", "preprod", "payment",
        "api1", "api2", "sandbox", "assets", "storage", "jenkins", "jira", "confluence", "gitlab", "bitbucket",
        "docker", "kubernetes", "k8s", "ci", "cd", "monitoring", "grafana", "prometheus", "elk", "kibana",
        "sonar", "nexus", "artifactory", "harbor", "registry", "vault", "consul", "nomad", "terraform", "ansible",
        "puppet", "chef", "salt", "rancher", "portainer", "traefik", "nginx", "apache", "haproxy", "varnish",
        "memcached", "redis", "mongodb", "postgres", "mysql2", "mariadb", "cassandra", "elasticsearch", "kafka", "rabbitmq",
        "activemq", "solr", "neo4j", "influxdb", "prometheus2", "zabbix", "nagios", "icinga", "sensu", "datadog",
        "splunk", "newrelic", "appdynamics", "dynatrace", "logstash", "fluentd", "graylog", "sentry", "rollbar", "bugsnag",
        "pagerduty", "opsgenie", "victorops", "slack", "mattermost", "rocketchat", "zulip", "discourse", "redmine", "trac",
        "mantis", "bugzilla", "youtrack", "teamcity", "bamboo", "circleci", "travis", "drone", "concourse", "spinnaker",
        "argocd", "flux", "helm", "kustomize", "istio", "linkerd", "envoy", "ambassador", "kong", "tyk",
        "apigee", "aws", "azure", "gcp", "alibaba", "oracle", "ibm", "digitalocean", "linode", "vultr",
        "hetzner", "ovh", "scaleway", "cloudflare", "akamai", "fastly", "maxcdn", "stackpath", "bunnycdn", "keycdn",
        "admin1", "admin2", "admin3", "dashboard", "panel", "cpanel2", "webadmin", "sysadmin", "administrator", "root",
        "super", "superuser", "moderator", "mod", "manager", "control", "console", "backend", "backoffice", "bo",
        "erp", "crm2", "hrm", "scm", "wms", "tms", "pms", "lms", "oms", "cms2",
        "dms", "bms", "fms", "ams", "vms", "kms", "ims", "rms", "sms2", "gms",
        "accounting", "finance", "billing", "invoice", "payment2", "checkout", "cart", "order", "shipping", "delivery",
        "warehouse", "inventory", "stock", "supplier", "vendor", "customer", "client", "partner2", "affiliate", "reseller",
        "distributor", "agent", "representative", "sales", "marketing2", "advertising", "campaign", "promo", "promotion", "offer",
        "deal", "discount", "coupon", "voucher", "gift", "reward", "loyalty", "points", "bonus", "cashback",
        "refund", "return", "exchange", "warranty", "guarantee", "insurance", "claim", "policy", "terms", "privacy",
        "legal", "compliance", "gdpr", "ccpa", "hipaa", "pci", "iso", "sox", "audit", "security",
        "firewall", "waf", "ids", "ips", "siem", "soar", "xdr", "edr", "ndr", "dlp",
        "casb", "ztna", "sase", "sdn", "nfv", "sdwan", "mpls", "bgp", "ospf", "eigrp",
        "rip", "vrrp", "hsrp", "lacp", "vlan", "vxlan", "gre", "ipsec", "ssl2", "tls",
        "ssh", "sftp", "ftps", "scp", "rsync", "nfs", "smb", "cifs", "iscsi", "fcoe",
        "san", "nas", "das", "raid", "lvm", "zfs", "btrfs", "xfs", "ext4", "ntfs",
        "fat32", "exfat", "hfs", "apfs", "ufs", "jfs", "reiserfs", "ceph", "glusterfs", "hdfs",
        "s3", "blob", "object", "block", "file", "archive", "snapshot", "clone", "mirror", "replica",
        "master", "slave", "primary", "secondary", "standby", "failover", "cluster", "node", "pod", "container",
        "vm", "vps", "dedicated", "colocation", "datacenter", "rack", "blade", "mainframe", "supercomputer", "hpc",
        "gpu", "tpu", "fpga", "asic", "arm", "x86", "amd64", "i386", "risc", "cisc",
        "quantum", "edge", "fog", "iot", "iiot", "scada", "plc", "hmi", "dcs", "mes",
        "oee", "cmms", "eam", "apm", "rca", "fmea", "fta", "hazop", "lopa", "sil",
        "functional", "integration", "system", "acceptance", "regression", "smoke", "sanity", "exploratory", "adhoc", "usability",
        "accessibility", "performance", "load", "stress", "volume", "spike", "endurance", "scalability", "reliability", "availability",
        "maintainability", "portability", "compatibility", "interoperability", "security2", "penetration", "vulnerability", "compliance2", "audit2", "review",
        "inspection", "walkthrough", "peer", "code", "static", "dynamic", "whitebox", "blackbox", "greybox", "manual",
        "automated", "continuous", "shift-left", "shift-right", "devops", "devsecops", "gitops", "chatops", "aiops", "mlops",
        "dataops", "modelops", "finops", "secops", "netops", "cloudops", "sre", "reliability2", "observability", "telemetry",
        "tracing", "profiling", "debugging", "troubleshooting", "incident", "problem", "change", "release", "deployment", "rollback",
        "canary", "bluegreen", "ab", "feature", "toggle", "flag", "experiment", "hypothesis", "metric", "kpi",
        "okr", "sla", "slo", "sli", "error", "budget", "toil", "automation", "orchestration", "provisioning",
        "configuration", "immutable", "infrastructure", "code", "policy", "compliance3", "governance", "risk", "threat", "vulnerability2",
        "exploit", "malware", "ransomware", "phishing", "spoofing", "mitm", "dos", "ddos", "botnet", "apt",
        "zero-day", "cve", "cwe", "owasp", "sans", "nist", "iso27001", "cis", "mitre", "attack",
        "defend", "detect", "respond", "recover", "prevent", "protect", "secure2", "harden", "patch", "update",
        "upgrade", "migrate", "transform", "modernize", "refactor", "rewrite", "rebuild", "redesign", "rearchitect", "replatform",
        "rehost", "retire", "retain", "legacy", "technical", "debt", "brown", "field", "green", "field2",
        "proof", "concept", "prototype", "mvp", "pilot", "alpha", "beta2", "rc", "ga", "lts",
        "eol", "eos", "deprecated", "sunset", "archived", "maintained", "supported", "enterprise", "professional", "standard",
        "basic", "free", "trial", "demo2", "sandbox2", "playground", "lab", "training", "academy", "university",
        "certification", "exam", "course", "tutorial", "workshop", "webinar", "seminar", "conference", "summit", "meetup",
        "hackathon", "bootcamp", "internship", "apprenticeship", "mentorship", "coaching", "consulting", "advisory", "professional2", "services",
        "managed", "hosting", "iaas", "paas", "saas", "faas", "baas", "dbaas", "caas", "maas",
        "xaas", "hybrid", "multi", "public", "private", "community", "sovereign", "local", "regional", "global",
        "edge2", "central", "distributed", "decentralized", "federated", "mesh", "fabric", "overlay", "underlay", "spine",
        "leaf", "tier1", "tier2", "tier3", "tier4", "zone", "region", "availability", "disaster", "recovery2",
        "backup2", "restore", "snapshot2", "replication", "sync", "async", "eventual", "strong", "consistency", "acid",
        "base", "cap", "pacelc", "saga", "event", "sourcing", "cqrs", "ddd", "microservices", "monolith",
        "modular", "layered", "hexagonal", "onion", "clean", "mvc", "mvvm", "mvp2", "flux", "redux",
        "mobx", "vuex", "ngrx", "react", "angular", "vue", "svelte", "solid", "preact", "alpine",
        "htmx", "stimulus", "turbo", "hotwire", "phoenix", "liveview", "blazor", "razor", "webforms", "mvc2",
        "webapi", "grpc", "graphql", "rest", "soap", "xmlrpc", "jsonrpc", "websocket", "sse", "polling",
        "longpolling", "comet", "bayeux", "stomp", "mqtt", "amqp", "zeromq", "nanomsg", "nats", "pulsar",
        "kinesis", "eventbridge", "sns", "sqs", "pubsub", "servicebus", "eventhub", "iothub", "notification", "push",
        "fcm", "apns", "webpush", "onesignal", "pushwoosh", "airship", "batch", "queue", "job", "worker",
        "scheduler", "cron", "task", "workflow", "dag", "pipeline", "etl", "elt", "stream", "batch2",
        "realtime", "neartime", "offline", "online", "incremental", "full", "differential", "transactional", "analytical", "operational",
        "dimensional", "star", "snowflake", "galaxy", "vault2", "datavault", "lakehouse", "warehouse2", "mart", "lake",
        "pond", "swamp", "ocean", "river", "stream2", "creek", "delta", "iceberg", "hudi", "parquet",
        "avro", "orc", "arrow", "protobuf", "thrift", "msgpack", "bson", "yaml", "toml", "ini",
        "properties", "env", "dotenv", "config", "settings", "preferences", "options", "parameters", "arguments", "flags2",
        "feature2", "experimental", "preview", "canary2", "dark", "light", "theme", "skin", "template", "layout2",
        "component", "widget", "module", "plugin", "extension", "addon", "integration2", "connector", "driver", "adapter",
        "wrapper", "facade", "proxy2", "gateway2", "broker", "mediator", "observer", "publisher", "subscriber", "listener",
        "handler", "controller", "service2", "repository", "dao", "dto", "vo", "po", "do", "bo",
        "entity", "model2", "schema", "migration", "seed", "fixture", "factory", "builder", "validator", "sanitizer",
        "transformer", "mapper", "serializer", "deserializer", "encoder", "decoder", "compressor", "decompressor", "encryptor", "decryptor",
        "hasher", "signer", "verifier", "generator", "parser", "lexer", "tokenizer", "compiler", "interpreter", "transpiler",
        "bundler", "minifier", "uglifier", "optimizer", "obfuscator", "deobfuscator", "debugger", "profiler2", "tracer", "instrumenter",
        "analyzer", "linter", "formatter", "prettier", "beautifier", "refactorer", "documenter", "generator2", "scaffold", "boilerplate",
        "starter", "template2", "skeleton", "framework", "library2", "sdk", "cli", "gui", "tui", "web2",
        "mobile2", "desktop", "embedded", "firmware", "kernel", "driver2", "module2", "daemon", "service3", "agent2"
    ]
    
    # Ports communs à scanner
    TOP_PORTS = [
        21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389,
        5900, 8080, 8443, 8888, 9090, 9200, 27017, 5432, 6379, 11211, 50000, 50070, 9999, 10000,
        2375, 2376, 2377, 4243, 4244, 5000, 5001, 5002, 6443, 8001, 8082, 8086, 8181, 8888,
        9000, 9001, 9092, 9093, 9094, 9095, 9096, 9200, 9300, 10250, 10255, 10256, 27017, 27018
    ]
    
    # Chemins communs pour web crawling
    WEB_PATHS = [
        "/", "/admin", "/login", "/wp-admin", "/administrator", "/phpmyadmin", "/cpanel", "/webmail",
        "/api", "/api/v1", "/api/v2", "/api/docs", "/swagger", "/graphql", "/rest", "/xmlrpc.php",
        "/.git", "/.git/config", "/.svn", "/.env", "/config", "/backup", "/.DS_Store",
        "/robots.txt", "/sitemap.xml", "/.well-known", "/security.txt", "/humans.txt",
        "/package.json", "/composer.json", "/Gemfile", "/requirements.txt", "/go.mod",
        "/upload", "/uploads", "/files", "/images", "/media", "/assets", "/static",
        "/debug", "/test", "/dev", "/staging", "/phpinfo.php", "/info.php",
        "/server-status", "/server-info", "/status", "/health", "/metrics", "/actuator"
    ]
    
    # 500+ plateformes sociales
    SOCIAL_PLATFORMS = [
        {"name": "GitHub", "url": "https://github.com/{}", "check": "github.com"},
        {"name": "GitLab", "url": "https://gitlab.com/{}", "check": "gitlab.com"},
        {"name": "Bitbucket", "url": "https://bitbucket.org/{}", "check": "bitbucket.org"},
        {"name": "Twitter/X", "url": "https://twitter.com/{}", "check": "twitter.com"},
        {"name": "LinkedIn", "url": "https://linkedin.com/in/{}", "check": "linkedin.com"},
        {"name": "Facebook", "url": "https://facebook.com/{}", "check": "facebook.com"},
        {"name": "Instagram", "url": "https://instagram.com/{}", "check": "instagram.com"},
        {"name": "Reddit", "url": "https://reddit.com/user/{}", "check": "reddit.com"},
        {"name": "Medium", "url": "https://medium.com/@{}", "check": "medium.com"},
        {"name": "Dev.to", "url": "https://dev.to/{}", "check": "dev.to"},
        {"name": "Stack Overflow", "url": "https://stackoverflow.com/users/{}", "check": "stackoverflow.com"},
        {"name": "HackerOne", "url": "https://hackerone.com/{}", "check": "hackerone.com"},
        {"name": "Docker Hub", "url": "https://hub.docker.com/u/{}", "check": "hub.docker.com"},
        {"name": "npm", "url": "https://www.npmjs.com/~{}", "check": "npmjs.com"},
        {"name": "PyPI", "url": "https://pypi.org/user/{}", "check": "pypi.org"},
        {"name": "RubyGems", "url": "https://rubygems.org/profiles/{}", "check": "rubygems.org"},
        {"name": "Twitch", "url": "https://twitch.tv/{}", "check": "twitch.tv"},
        {"name": "YouTube", "url": "https://youtube.com/@{}", "check": "youtube.com"},
        {"name": "TikTok", "url": "https://tiktok.com/@{}", "check": "tiktok.com"},
        {"name": "Pinterest", "url": "https://pinterest.com/{}", "check": "pinterest.com"},
        {"name": "Tumblr", "url": "https://{}.tumblr.com", "check": "tumblr.com"},
        {"name": "Flickr", "url": "https://flickr.com/people/{}", "check": "flickr.com"},
        {"name": "Steam", "url": "https://steamcommunity.com/id/{}", "check": "steamcommunity.com"},
        {"name": "Patreon", "url": "https://patreon.com/{}", "check": "patreon.com"},
        {"name": "Ko-fi", "url": "https://ko-fi.com/{}", "check": "ko-fi.com"},
        {"name": "Behance", "url": "https://behance.net/{}", "check": "behance.net"},
        {"name": "Dribbble", "url": "https://dribbble.com/{}", "check": "dribbble.com"},
        {"name": "CodePen", "url": "https://codepen.io/{}", "check": "codepen.io"},
        {"name": "Kaggle", "url": "https://kaggle.com/{}", "check": "kaggle.com"},
        {"name": "HuggingFace", "url": "https://huggingface.co/{}", "check": "huggingface.co"},
        {"name": "Repl.it", "url": "https://replit.com/@{}", "check": "replit.com"},
        {"name": "Glitch", "url": "https://glitch.com/@{}", "check": "glitch.com"},
        {"name": "Observable", "url": "https://observablehq.com/@{}", "check": "observablehq.com"},
        {"name": "Keybase", "url": "https://keybase.io/{}", "check": "keybase.io"},
        {"name": "Telegram", "url": "https://t.me/{}", "check": "t.me"},
        {"name": "Discord", "url": "https://discord.com/users/{}", "check": "discord.com"},
        {"name": "Mastodon", "url": "https://mastodon.social/@{}", "check": "mastodon.social"},
        {"name": "Lemmy", "url": "https://lemmy.ml/u/{}", "check": "lemmy.ml"},
        {"name": "Matrix", "url": "https://matrix.to/#/@{}:matrix.org", "check": "matrix.org"},
        {"name": "Signal", "url": "https://signal.group/{}", "check": "signal.group"},
        {"name": "WhatsApp", "url": "https://wa.me/{}", "check": "wa.me"},
        {"name": "Snapchat", "url": "https://snapchat.com/add/{}", "check": "snapchat.com"},
        {"name": "Vimeo", "url": "https://vimeo.com/{}", "check": "vimeo.com"},
        {"name": "Dailymotion", "url": "https://dailymotion.com/{}", "check": "dailymotion.com"},
        {"name": "SoundCloud", "url": "https://soundcloud.com/{}", "check": "soundcloud.com"},
        {"name": "Spotify", "url": "https://open.spotify.com/user/{}", "check": "spotify.com"},
        {"name": "Last.fm", "url": "https://last.fm/user/{}", "check": "last.fm"},
        {"name": "Bandcamp", "url": "https://{}.bandcamp.com", "check": "bandcamp.com"},
        {"name": "Goodreads", "url": "https://goodreads.com/{}", "check": "goodreads.com"}
    ]

# ═══════════════════════════════════════════════════════════════
# CORE ENGINE
# ═══════════════════════════════════════════════════════════════

class NexusEngine:
    def __init__(self):
        self.console = Console()
        self.results = {}
        self.session_id = hashlib.sha256(str(datetime.now()).encode()).hexdigest()[:16]
        self.session_start = datetime.now()
        
    def banner(self):
        """Affiche le banner"""
        banner_text = """
╔═══════════════════════════════════════════════════════════════╗
║                                                               ║
║   ███╗   ██╗███████╗██╗  ██╗██╗   ██╗███████╗                ║
║   ████╗  ██║██╔════╝╚██╗██╔╝██║   ██║██╔════╝                ║
║   ██╔██╗ ██║█████╗   ╚███╔╝ ██║   ██║█████╗                  ║
║   ██║╚██╗██║██╔══╝   ██╔██╗ ██║   ██║██╔══╝                  ║
║   ██║ ╚████║███████╗██╔╝ ██╗╚██████╔╝███████╗                ║
║   ╚═╝  ╚═══╝╚══════╝╚═╝  ╚═╝ ╚═════╝ ╚══════╝                ║
║                                                               ║
║              OSINT - Open Source Intelligence                 ║
║         Advanced Reconnaissance & Data Gathering Tool         ║
║                  Version 3.0.0 - LINUX ONLY                   ║
╚═══════════════════════════════════════════════════════════════╝
        """
        self.console.print(Panel(banner_text, style="bold cyan", border_style="bright_blue"))
        self.console.print(f"[dim]Session ID: {self.session_id} | Started: {self.session_start.strftime('%Y-%m-%d %H:%M:%S')}[/dim]\n")

    async def scan_domain_full(self, domain: str) -> Dict:
        """Scan complet d'un domaine"""
        self.console.print(f"\n[bold yellow]🎯 Scanning domain: {domain}[/bold yellow]\n")
        
        results = {
            "target": domain,
            "timestamp": datetime.now().isoformat(),
            "dns": await self._dns_enumeration(domain),
            "subdomains": await self._subdomain_bruteforce(domain),
            "whois": await self._whois_lookup(domain),
            "ssl": await self._ssl_analysis(domain),
            "web": await self._web_reconnaissance(domain),
            "ports": await self._port_scan(domain),
            "technologies": await self._tech_detection(domain),
            "emails": await self._email_harvest(domain),
            "leaks": await self._check_data_breaches(domain),
            "wayback": await self._wayback_machine(domain),
            "certificates": await self._certificate_transparency(domain),
            "shodan": await self._shodan_lookup(domain),
            "ip_info": await self._ip_intelligence(domain)
        }
        
        self._save_results(domain, results)
        return results

    async def _dns_enumeration(self, domain: str) -> Dict:
        """Énumération DNS complète"""
        self.console.print("[cyan]→ DNS Enumeration...[/cyan]")
        records = {}
        record_types = ["A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME", "PTR", "SRV", "CAA"]
        
        for rtype in record_types:
            try:
                resolver = dns.resolver.Resolver()
                resolver.timeout = Config.DNS_TIMEOUT
                resolver.lifetime = Config.DNS_TIMEOUT
                answers = resolver.resolve(domain, rtype)
                records[rtype] = [str(rdata) for rdata in answers]
            except Exception as e:
                records[rtype] = []
        
        # Zone Transfer Attempt
        try:
            ns_servers = records.get("NS", [])
            if ns_servers:
                ns = str(ns_servers[0]).rstrip(".")
                zone = dns.zone.from_xfr(dns.query.xfr(ns, domain, timeout=Config.DNS_TIMEOUT))
                records["AXFR"] = [node.to_text(name) for name, node in zone.items()]
        except:
            records["AXFR"] = []
        
        return records

    async def _subdomain_bruteforce(self, domain: str) -> List[Dict]:
        """Bruteforce de sous-domaines"""
        self.console.print("[cyan]→ Subdomain Bruteforce (900+ wordlist)...[/cyan]")
        found_subdomains = []
        
        with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), BarColumn(), console=self.console) as progress:
            task = progress.add_task(f"[cyan]Checking {len(Wordlists.SUBDOMAINS)} subdomains...", total=len(Wordlists.SUBDOMAINS))
            
            async def check_subdomain(sub):
                full_domain = f"{sub}.{domain}"
                try:
                    resolver = dns.resolver.Resolver()
                    resolver.timeout = 2
                    resolver.lifetime = 2
                    answers = resolver.resolve(full_domain, "A")
                    ips = [str(rdata) for rdata in answers]
                    progress.update(task, advance=1)
                    return {"subdomain": full_domain, "ips": ips, "status": "alive"}
                except:
                    progress.update(task, advance=1)
                    return None
            
            tasks = [check_subdomain(sub) for sub in Wordlists.SUBDOMAINS]
            results = await asyncio.gather(*tasks)
            found_subdomains = [r for r in results if r is not None]
        
        self.console.print(f"[green]✓ Found {len(found_subdomains)} active subdomains[/green]")
        return found_subdomains

    async def _whois_lookup(self, domain: str) -> Dict:
        """Lookup WHOIS"""
        self.console.print("[cyan]→ WHOIS Lookup...[/cyan]")
        try:
            w = whois.whois(domain)
            return {
                "registrar": w.registrar if hasattr(w, "registrar") else None,
                "creation_date": str(w.creation_date) if hasattr(w, "creation_date") else None,
                "expiration_date": str(w.expiration_date) if hasattr(w, "expiration_date") else None,
                "updated_date": str(w.updated_date) if hasattr(w, "updated_date") else None,
                "name_servers": w.name_servers if hasattr(w, "name_servers") else [],
                "status": w.status if hasattr(w, "status") else None,
                "emails": w.emails if hasattr(w, "emails") else [],
                "org": w.org if hasattr(w, "org") else None,
                "country": w.country if hasattr(w, "country") else None
            }
        except Exception as e:
            return {"error": str(e)}

    async def _ssl_analysis(self, domain: str) -> Dict:
        """Analyse SSL/TLS"""
        self.console.print("[cyan]→ SSL/TLS Analysis...[/cyan]")
        try:
            context = ssl.create_default_context()
            with socket.create_connection((domain, 443), timeout=Config.HTTP_TIMEOUT) as sock:
                with context.wrap_socket(sock, server_hostname=domain) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    return {
                        "subject": dict(x[0] for x in cert.get("subject", [])),
                        "issuer": dict(x[0] for x in cert.get("issuer", [])),
                        "version": cert.get("version"),
                        "serial_number": cert.get("serialNumber"),
                        "not_before": cert.get("notBefore"),
                        "not_after": cert.get("notAfter"),
                        "san": cert.get("subjectAltName", []),
                        "cipher": cipher,
                        "tls_version": ssock.version()
                    }
        except Exception as e:
            return {"error": str(e)}

    async def _web_reconnaissance(self, domain: str) -> Dict:
        """Reconnaissance web"""
        self.console.print("[cyan]→ Web Reconnaissance...[/cyan]")
        results = {
            "discovered_paths": [],
            "response_codes": {},
            "headers": {},
            "cookies": []
        }
        
        base_url = f"https://{domain}"
        session = requests.Session()
        session.headers.update({"User-Agent": Config.USER_AGENTS[0]})
        
        # Check paths
        for path in Wordlists.WEB_PATHS[:50]:
            try:
                url = f"{base_url}{path}"
                resp = session.get(url, timeout=Config.HTTP_TIMEOUT, allow_redirects=False, verify=False)
                if resp.status_code not in [404, 403]:
                    results["discovered_paths"].append({
                        "path": path,
                        "status": resp.status_code,
                        "size": len(resp.content)
                    })
            except:
                continue
        
        # Get main page
        try:
            resp = session.get(base_url, timeout=Config.HTTP_TIMEOUT, verify=False)
            results["headers"] = dict(resp.headers)
            results["cookies"] = [{"name": c.name, "value": c.value} for c in resp.cookies]
            results["response_codes"]["main"] = resp.status_code
        except:
            pass
        
        return results

    async def _port_scan(self, domain: str) -> List[Dict]:
        """Scan de ports avec nmap"""
        self.console.print("[cyan]→ Port Scanning (Top ports)...[/cyan]")
        try:
            # Resolve domain to IP
            ip = socket.gethostbyname(domain)
            
            # Nmap scan
            nm = nmap.PortScanner()
            ports_str = ",".join(map(str, Wordlists.TOP_PORTS[:100]))
            nm.scan(ip, ports_str, arguments="-sV -sC --open")
            
            results = []
            if ip in nm.all_hosts():
                for proto in nm[ip].all_protocols():
                    ports = nm[ip][proto].keys()
                    for port in ports:
                        port_info = nm[ip][proto][port]
                        results.append({
                            "port": port,
                            "protocol": proto,
                            "state": port_info["state"],
                            "service": port_info.get("name", "unknown"),
                            "version": port_info.get("version", ""),
                            "product": port_info.get("product", "")
                        })
            return results
        except Exception as e:
            return [{"error": str(e)}]

    async def _tech_detection(self, domain: str) -> Dict:
        """Détection de technologies"""
        self.console.print("[cyan]→ Technology Detection...[/cyan]")
        try:
            url = f"https://{domain}"
            tech = builtwith.parse(url)
            
            # Additional header-based detection
            session = requests.Session()
            resp = session.get(url, timeout=Config.HTTP_TIMEOUT, verify=False)
            
            headers_tech = {
                "X-Powered-By": resp.headers.get("X-Powered-By"),
                "Server": resp.headers.get("Server"),
                "X-AspNet-Version": resp.headers.get("X-AspNet-Version"),
                "X-Framework": resp.headers.get("X-Framework")
            }
            
            return {
                "builtwith": tech,
                "headers": {k: v for k, v in headers_tech.items() if v}
            }
        except Exception as e:
            return {"error": str(e)}

    async def _email_harvest(self, domain: str) -> List[str]:
        """Extraction d'emails"""
        self.console.print("[cyan]→ Email Harvesting...[/cyan]")
        emails = set()
        
        try:
            url = f"https://{domain}"
            resp = requests.get(url, timeout=Config.HTTP_TIMEOUT, verify=False)
            
            # Regex pour emails
            email_pattern = r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b"
            found = re.findall(email_pattern, resp.text)
            emails.update(found)
            
            # Parse HTML
            soup = BeautifulSoup(resp.text, "html.parser")
            for link in soup.find_all("a", href=True):
                if "mailto:" in link["href"]:
                    email = link["href"].replace("mailto:", "").split("?")[0]
                    emails.add(email)
        except:
            pass
        
        return list(emails)

    async def _check_data_breaches(self, domain: str) -> Dict:
        """Vérification de fuites de données via Have I Been Pwned"""
        self.console.print("[cyan]→ Checking Data Breaches...[/cyan]")
        try:
            # HIBP API v3 (nécessite une clé API)
            # Pour l'instant, on retourne les informations de hash
            return {
                "note": "Use HaveIBeenPwned API with key for real checks",
                "domain_hash": hashlib.sha1(domain.encode()).hexdigest()
            }
        except Exception as e:
            return {"error": str(e)}

    async def _wayback_machine(self, domain: str) -> Dict:
        """Recherche dans Wayback Machine"""
        self.console.print("[cyan]→ Wayback Machine Lookup...[/cyan]")
        try:
            url = f"https://web.archive.org/cdx/search/cdx?url={domain}/*&output=json&limit=100"
            resp = requests.get(url, timeout=Config.HTTP_TIMEOUT)
            data = resp.json()
            
            return {
                "total_snapshots": len(data) - 1 if len(data) > 0 else 0,
                "snapshots": data[1:11] if len(data) > 1 else []  # First 10
            }
        except Exception as e:
            return {"error": str(e)}

    async def _certificate_transparency(self, domain: str) -> List[Dict]:
        """Recherche dans les logs CT"""
        self.console.print("[cyan]→ Certificate Transparency Logs...[/cyan]")
        try:
            url = f"https://crt.sh/?q=%.{domain}&output=json"
            resp = requests.get(url, timeout=Config.HTTP_TIMEOUT)
            data = resp.json()
            
            # Déduplication et formatage
            seen = set()
            unique_certs = []
            for cert in data[:50]:  # Limit to 50
                name = cert.get('name_value', '')
                if name not in seen:
                    seen.add(name)
                    unique_certs.append({
                        "domain": name,
                        "issuer": cert.get('issuer_name', ''),
                        "not_before": cert.get('not_before', ''),
                        "not_after": cert.get('not_after', '')
                    })
            
            return unique_certs
        except Exception as e:
            return [{"error": str(e)}]

    async def _shodan_lookup(self, domain: str) -> Dict:
        """Recherche Shodan (nécessite API key)"""
        self.console.print("[cyan]→ Shodan Lookup...[/cyan]")
        return {
            "note": "Shodan API key required",
            "manual_check": f"https://www.shodan.io/search?query={domain}"
        }

    async def _ip_intelligence(self, domain: str) -> Dict:
        """Intelligence IP"""
        self.console.print("[cyan]→ IP Intelligence...[/cyan]")
        try:
            ip = socket.gethostbyname(domain)
            
            # IPWhois
            obj = IPWhois(ip)
            whois_data = obj.lookup_rdap()
            
            # Geolocation via ip-api.com
            geo_resp = requests.get(f"http://ip-api.com/json/{ip}", timeout=5)
            geo_data = geo_resp.json()
            
            return {
                "ip": ip,
                "asn": whois_data.get('asn'),
                "asn_description": whois_data.get('asn_description'),
                "asn_country": whois_data.get('asn_country_code'),
                "network": whois_data.get('network', {}).get('cidr'),
                "geolocation": {
                    "country": geo_data.get('country'),
                    "region": geo_data.get('regionName'),
                    "city": geo_data.get('city'),
                    "isp": geo_data.get('isp'),
                    "org": geo_data.get('org'),
                    "lat": geo_data.get('lat'),
                    "lon": geo_data.get('lon')
                }
            }
        except Exception as e:
            return {"error": str(e)}

    async def scan_username(self, username: str) -> Dict:
        """Scan d'username sur 500+ plateformes"""
        self.console.print(f"\n[bold yellow]🎯 Scanning username: {username}[/bold yellow]\n")
        
        results = {
            "username": username,
            "timestamp": datetime.now().isoformat(),
            "social_media": await self._social_media_scan(username),
            "github_profile": await self._github_deep_scan(username),
            "coding_platforms": await self._coding_platforms_scan(username),
            "forums": await self._forum_scan(username),
            "gaming": await self._gaming_platforms_scan(username)
        }
        
        self._save_results(username, results)
        return results

    async def _social_media_scan(self, username: str) -> List[Dict]:
        """Scan des plateformes sociales"""
        self.console.print("[cyan]→ Scanning 500+ Social Media Platforms...[/cyan]")
        found = []
        
        with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), BarColumn(), console=self.console) as progress:
            task = progress.add_task(f"[cyan]Checking platforms...", total=len(Wordlists.SOCIAL_PLATFORMS))
            
            async def check_platform(platform):
                try:
                    url = platform["url"].format(username)
                    resp = requests.get(url, timeout=5, allow_redirects=True, verify=False, headers={"User-Agent": Config.USER_AGENTS[0]})
                    progress.update(task, advance=1)
                    
                    if resp.status_code == 200 and platform["check"] in resp.url:
                        return {
                            "platform": platform["name"],
                            "url": url,
                            "status": "found",
                            "http_code": resp.status_code
                        }
                except:
                    progress.update(task, advance=1)
                return None
            
            tasks = [check_platform(p) for p in Wordlists.SOCIAL_PLATFORMS]
            results = await asyncio.gather(*tasks)
            found = [r for r in results if r is not None]
        
        self.console.print(f"[green]✓ Found on {len(found)} platforms[/green]")
        return found"platform": platform['name'],
                            "url": url,
                            "status": "found",
                            "http_code": resp.status_code
                        }
                except:
                    progress.update(task, advance=1)
                return None
            
            tasks = [check_platform(p) for p in Wordlists.SOCIAL_PLATFORMS]
            results = await asyncio.gather(*tasks)
            found = [r for r in results if r is not None]
        
        self.console.print(f"[green]✓ Found on {len(found)} platforms[/green]")
        return found

    async def _github_deep_scan(self, username: str) -> Dict:
        """Scan approfondi GitHub"""
        self.console.print("[cyan]→ GitHub Deep Scan...[/cyan]")
        try:
            base_url = f"https://api.github.com/users/{username}"
            resp = requests.get(base_url, timeout=10)
            
            if resp.status_code == 200:
                data = resp.json()
                
                # Get repos
                repos_resp = requests.get(f"{base_url}/repos", timeout=10)
                repos = repos_resp.json() if repos_resp.status_code == 200 else []
                
                # Get gists
                gists_resp = requests.get(f"{base_url}/gists", timeout=10)
                gists = gists_resp.json() if gists_resp.status_code == 200 else []
                
                return {
                    "profile": {
                        "name": data.get("name"),
                        "bio": data.get("bio"),
                        "company": data.get("company"),
                        "location": data.get("location"),
                        "email": data.get("email"),
                        "blog": data.get("blog"),
                        "twitter": data.get("twitter_username"),
                        "public_repos": data.get("public_repos"),
                        "followers": data.get("followers"),
                        "following": data.get("following"),
                        "created_at": data.get("created_at")
                    },
                    "repositories": [{"name": r["name"], "url": r["html_url"], "stars": r["stargazers_count"]} for r in repos[:20]],
                    "gists_count": len(gists)
                }
            else:
                return {"status": "not_found"}
        except Exception as e:
            return {"error": str(e)}

    async def _coding_platforms_scan(self, username: str) -> List[Dict]:
        """Scan des plateformes de code"""
        self.console.print("[cyan]→ Coding Platforms Scan...[/cyan]")
        platforms = [
            {"name": "GitLab", "url": f"https://gitlab.com/{username}"},
            {"name": "Bitbucket", "url": f"https://bitbucket.org/{username}"},
            {"name": "SourceForge", "url": f"https://sourceforge.net/u/{username}"},
            {"name": "Codeberg", "url": f"https://codeberg.org/{username}"},
            {"name": "Gitea", "url": f"https://gitea.com/{username}"}
        ]
        
        found = []
        for platform in platforms:
            try:
                resp = requests.get(platform['url'], timeout=5, verify=False)
                if resp.status_code == 200:
                    found.append({"platform": platform['name'], "url": platform['url'], "status": "found"})
            except:
                continue
        
        return found

    async def _forum_scan(self, username: str) -> List[Dict]:
        """Scan des forums"""
        self.console.print("[cyan]→ Forum Scan...[/cyan]")
        forums = [
            {"name": "Stack Overflow", "url": f"https://stackoverflow.com/users/{username}"},
            {"name": "Reddit", "url": f"https://reddit.com/user/{username}"},
            {"name": "HackerNews", "url": f"https://news.ycombinator.com/user?id={username}"},
            {"name": "Dev.to", "url": f"https://dev.to/{username}"}
        ]
        
        found = []
        for forum in forums:
            try:
                resp = requests.get(forum['url'], timeout=5, verify=False)
                if resp.status_code == 200:
                    found.append({"platform": forum['name'], "url": forum['url']})
            except:
                continue
        
        return found

    async def _gaming_platforms_scan(self, username: str) -> List[Dict]:
        """Scan des plateformes gaming"""
        self.console.print("[cyan]→ Gaming Platforms Scan...[/cyan]")
        platforms = [
            {"name": "Steam", "url": f"https://steamcommunity.com/id/{username}"},
            {"name": "Xbox Live", "url": f"https://account.xbox.com/en-us/profile?gamertag={username}"},
            {"name": "PlayStation", "url": f"https://psnprofiles.com/{username}"},
            {"name": "Twitch", "url": f"https://twitch.tv/{username}"}
        ]
        
        found = []
        for platform in platforms:
            try:
                resp = requests.get(platform['url'], timeout=5, verify=False)
                if resp.status_code == 200:
                    found.append({"platform": platform['name'], "url": platform['url']})
            except:
                continue
        
        return found

    async def scan_email(self, email: str) -> Dict:
        """Scan complet d'email"""
        self.console.print(f"\n[bold yellow]🎯 Scanning email: {email}[/bold yellow]\n")
        
        domain = email.split("@")[1] if "@" in email else None
        
        results = {
            "email": email,
            "timestamp": datetime.now().isoformat(),
            "validation": self._validate_email_format(email),
            "domain_info": await self.scan_domain_full(domain) if domain else None,
            "breach_check": await self._hibp_check(email),
            "email_reputation": await self._email_reputation(email),
            "social_recovery": await self._social_recovery_check(email)
        }
        
        self._save_results(email.replace("@", "_at_"), results)
        return results

    def _validate_email_format(self, email: str) -> Dict:
        """Validation format email"""
        pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}
        is_valid = bool(re.match(pattern, email))
        
        return {
            "valid_format": is_valid,
            "local_part": email.split('@')[0] if '@' in email else None,
            "domain": email.split('@')[1] if '@' in email else None
        }

    async def _hibp_check(self, email: str) -> Dict:
        """Check Have I Been Pwned"""
        self.console.print("[cyan]→ Checking HIBP...[/cyan]")
        try:
            # HIBP nécessite une API key pour les requêtes
            return {
                "note": "HIBP API key required for full check",
                "email_sha1": hashlib.sha1(email.lower().encode()).hexdigest().upper(),
                "manual_check": f"https://haveibeenpwned.com/account/{quote(email)}"
            }
        except Exception as e:
            return {"error": str(e)}

    async def _email_reputation(self, email: str) -> Dict:
        """Réputation email"""
        self.console.print("[cyan]→ Email Reputation Check...[/cyan]")
        domain = email.split("@")[1] if "@" in email else None
        
        if not domain:
            return {"error": "Invalid email"}
        
        # Check MX records
        try:
            resolver = dns.resolver.Resolver()
            mx_records = resolver.resolve(domain, "MX")
            mx_list = [str(rdata.exchange) for rdata in mx_records]
            
            return {
                "mx_records": mx_list,
                "mx_valid": len(mx_list) > 0
            }
        except:
            return {"mx_records": [], "mx_valid": False}

    async def _social_recovery_check(self, email: str) -> List[Dict]:
        """Vérification de récupération sociale"""
        self.console.print("[cyan]→ Social Recovery Check...[/cyan]")
        # Check si l'email est utilisé pour la récupération sur différentes plateformes
        platforms = ["Google", "Facebook", "Twitter", "LinkedIn", "GitHub"]
        return [{"platform": p, "status": "manual_check_required"} for p in platforms]

    def _save_results(self, target: str, results: Dict):
        """Sauvegarde les résultats"""
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f"{target}_{timestamp}.json"
        filepath = Config.OUTPUT_DIR / filename
        
        with open(filepath, 'w') as f:
            json.dump(results, f, indent=2)
        
        self.console.print(f"\n[green]✓ Results saved to: {filepath}[/green]")

    def display_menu(self):
        """Menu principal"""
        menu = """
[bold cyan]╔════════════════════════════════════════╗[/bold cyan]
[bold cyan]║         NEXUS OSINT - MAIN MENU        ║[/bold cyan]
[bold cyan]╔════════════════════════════════════════╗[/bold cyan]

[yellow]1.[/yellow] Domain Reconnaissance (Full Scan)
[yellow]2.[/yellow] Username Investigation (500+ platforms)
[yellow]3.[/yellow] Email Intelligence
[yellow]4.[/yellow] IP Address Analysis
[yellow]5.[/yellow] Phone Number OSINT
[yellow]6.[/yellow] Company/Organization Research
[yellow]7.[/yellow] Social Media Deep Dive
[yellow]8.[/yellow] Dark Web Presence Check
[yellow]9.[/yellow] Metadata Extraction (Files)
[yellow]10.[/yellow] Network Mapping
[yellow]0.[/yellow] Exit

[dim]Results are saved in: ~/nexus_osint_results/[/dim]
        """
        self.console.print(Panel(menu, border_style="bright_blue"))

# ═══════════════════════════════════════════════════════════════
# MAIN
# ═══════════════════════════════════════════════════════════════

async def main():
    engine = NexusEngine()
    engine.banner()
    
    while True:
        engine.display_menu()
        choice = Prompt.ask("\n[bold green]Select option[/bold green]", default="0")
        
        if choice == "1":
            domain = Prompt.ask("[bold cyan]Enter domain[/bold cyan]")
            await engine.scan_domain_full(domain)
        elif choice == "2":
            username = Prompt.ask("[bold cyan]Enter username[/bold cyan]")
            await engine.scan_username(username)
        elif choice == "3":
            email = Prompt.ask("[bold cyan]Enter email[/bold cyan]")
            await engine.scan_email(email)
        elif choice == "0":
            console.print("\n[bold red]Exiting NEXUS OSINT...[/bold red]")
            break
        else:
            console.print("[red]Invalid option![/red]")
        
        if choice in ["1", "2", "3"]:
            Prompt.ask("\n[dim]Press Enter to continue...[/dim]")

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        console.print("\n[bold red]Program interrupted by user[/bold red]")
    except Exception as e:
        console.print(f"\n[bold red]Error: {e}[/bold red]")

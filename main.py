import os
import re
import shutil
import json
import stat
import subprocess
import tempfile
import urllib.request
from urllib.parse import urlparse

# ==========================================
# 1. Configuration & Target Repositories
# ==========================================

REPOSITORIES = [
    "https://github.com/keiyoushi/extensions-source.git",
    "https://github.com/aniyomiorg/aniyomi-extensions.git",
    "https://github.com/LNReader/lnreader-sources.git",
    "https://github.com/kodjodevf/mangayomi-extensions.git",
    "https://github.com/miru-project/repo.git",
    "https://gitlab.com/shosetsuorg/extensions.git",
    "https://github.com/Aidoku-Community/sources.git",
    "https://github.com/Smexhy/yomu-aidoku-sources.git",
    "https://github.com/Suwayomi/tachiyomi-extension",
    "https://github.com/yuzono/tachiyomi-extensions",
    "https://github.com/timschneeb/tachiyomi-extensions",
    "https://github.com/keiyoushi/extensions",
]

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

def resolve_path(path_str: str) -> str:
    if os.path.isabs(path_str):
        return path_str
    if os.path.exists(path_str):
        return os.path.abspath(path_str)
    return os.path.join(BASE_DIR, path_str)

INPUT_FILE = "blocklist.txt"
OUTPUT_FILE = INPUT_FILE

# Exact match or subdomain match for legitimate platforms & CDNs
EXCLUSION_FILE = "whitelist.json"
EXCLUDED_DOMAINS = set()
with open(resolve_path(EXCLUSION_FILE), "r") as f:
        EXCLUDED_DOMAINS = set(json.load(f))

INVALID_SYMBOLS = {
    '+', '!', '#', '$', '%', '^', '&', '*', '(', ')', '=', '[', ']', '{', '}', '<', '>', ',', ';', '"', "'", '/', '?', '\\', '|', '_', '~', '`', ' ',
}
SCAN_EXTENSIONS = {
    ".kt", ".kts", ".java", ".json", ".js", ".ts", ".xml", ".html",
    ".css", ".py", ".md", ".txt", ".yml", ".yaml", ".gradle", ".properties", ".sh",
}
SKIP_DIR_NAMES = {".git", ".github", "node_modules", "build", "dist",
                  "bin", "obj", "docs", "test", "tests", "assets"}
MAX_FILE_BYTES = 3 * 1024 * 1024


# Regex to catch variables like "a.callee.object.name" or "w.init.callee.property"
VARIABLE_PATTERN = re.compile(r'^[a-z]\.[a-z0-9\.]+$', re.IGNORECASE)

# ==========================================
# 2. IANA Top Level Domain Fetcher
# ==========================================

def fetch_valid_tlds() -> set:
    print("-> Fetching official IANA TLD list...")
    tlds = set()
    url = "https://data.iana.org/TLD/tlds-alpha-by-domain.txt"
    try:
        req = urllib.request.Request(url)
        with urllib.request.urlopen(req) as response:
            for line in response:
                line = line.decode('utf-8').strip().lower()
                if line and not line.startswith('#'):
                    tlds.add(line)
        print(f"   Loaded {len(tlds)} valid TLDs.")
    except Exception as e:
        print(f"   [!] Failed to fetch TLDs: {e}")
        tlds.update({"com", "net", "org", "io", "co", "to", "moe", "tv", "ru", "cc", "app", "name", "info"})
    return tlds

VALID_TLDS = fetch_valid_tlds()

# ==========================================
# 3. Helper Functions & Logic
# ==========================================

HOSTNAME_RE = re.compile(
    r'^(?=.{1,253}$)'
    r'(?:a-z0-9?\.)+'
    r'[a-z]{2,63}$'
)

def handle_remove_readonly(func, path, exc_info):
    os.chmod(path, stat.S_IWRITE)
    func(path)

def is_excluded(domain: str) -> bool:
    domain = domain.lower().strip()
    if domain in EXCLUDED_DOMAINS:
        return True
    for excluded in EXCLUDED_DOMAINS:
        if domain.endswith("." + excluded):
            return True
    return False

def extract_domains_from_file(file_path: str) -> set:
    found_domains = set()
    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()

        candidates = []

        urls = HOSTNAME_RE.findall(content)
        for url in urls:
            try:
                parsed = urlparse(url)
                if parsed.hostname:
                    candidates.append(parsed.hostname)
            except Exception:
                pass

        naked_domains = HOSTNAME_RE.findall(content)
        candidates.extend(naked_domains)

        for raw_domain in candidates:
            domain = raw_domain.lower().strip(".")

            if "." not in domain or domain.replace(".", "").isdigit():
                continue
            if "$" in domain or "{" in domain or "}" in domain:
                continue

            if VARIABLE_PATTERN.match(domain):
                continue

            tld = domain.split(".")[-1]
            if tld not in VALID_TLDS:
                continue

            if not is_excluded(domain):
                found_domains.add(domain)

    except Exception:
        pass

    return found_domains

# ==========================================
# 4. Main Orchestration
# ==========================================

def process_repositories():
    all_domains = set()
    def add_domain(raw: str) -> None:
        if not raw or any([s in raw for s in INVALID_SYMBOLS]): return None
        d = raw.lower().strip().strip('.,;:"\'()[]<>|')
        d = d.replace('\\', '')      # drm\.cdn\.jp and drm\\.cdn\\.jp -> drm.cdn.jp
        d = d.strip('.')
        if d.startswith('www.'):
            d = d[4:]
        all_domains.add(d)

    resolved_input = resolve_path(INPUT_FILE) if INPUT_FILE else None
    if resolved_input and os.path.exists(resolved_input):
        print(f"-> Reading initial domains from '{resolved_input}'...")
        try:
            with open(resolved_input, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    domain = line.strip().lower()
                    if domain.startswith("www."):
                        domain = domain[4:]
                    if domain and not domain.startswith("#") and not is_excluded(domain):
                        add_domain(domain)
            print(f"   Loaded {len(all_domains)} initial domains from '{resolved_input}'.")
        except Exception as e:
            print(f"  [!] Failed to read input file: {e}")
    elif INPUT_FILE:
        print(f"  [!] Input file '{INPUT_FILE}' not found. Starting with empty set.")

    for idx, repo_url in enumerate(REPOSITORIES, 1):
        print(f"\n[{idx}/{len(REPOSITORIES)}] Processing: {repo_url}")
        temp_dir = tempfile.mkdtemp(prefix="repo_scan_")

        try:
            print("  -> Shallow cloning repository...")
            result = subprocess.run(
                ["git", "clone", "--depth", "1", "--single-branch", repo_url, temp_dir],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

            if result.returncode != 0:
                print("  [!] Clone failed. Skipping repository.")
                continue

            print("  -> Scanning source files...")
            for root, dirs, files in os.walk(temp_dir):
                dirs[:] = [d for d in dirs if d not in SKIP_DIR_NAMES]
                for file in files:
                    if os.path.splitext(file)[1].lower() not in SCAN_EXTENSIONS:
                        continue
                    file_path = os.path.join(root, file)
                    if os.path.getsize(file_path) > MAX_FILE_BYTES:
                        continue
                    extracted = extract_domains_from_file(file_path)
                    for domain in extracted:
                        add_domain(domain)

        finally:
            print("  -> Deleting clone...")
            shutil.rmtree(temp_dir, onerror=handle_remove_readonly)

    sorted_domains = sorted(all_domains)
    resolved_output = resolve_path(OUTPUT_FILE)
    os.makedirs(os.path.dirname(os.path.abspath(resolved_output)), exist_ok=True)
    with open(resolved_output, "w", encoding="utf-8") as f:
        for domain in sorted_domains:
            f.write(f"{domain}\n")

    print("\n" + "=" * 40)
    print(f"DONE: {len(sorted_domains)} unique domains saved to '{resolved_output}'.")
    print("=" * 40)

if __name__ == "__main__":
    process_repositories()

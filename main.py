import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import time
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

import requests

BASE_DIR = Path(__file__).resolve().parent
SETTINGS_FILE = BASE_DIR / "settings.json"

URL_RE = re.compile(r"https?://((?:[a-z0-9-]+\.)+[a-z]{2,63})", re.IGNORECASE)


class RequestBudgetExceeded(Exception):
    pass


def resolve_path(path_str: str) -> Path:
    p = Path(path_str)
    if p.is_absolute():
        return p
    if Path.cwd().joinpath(p).exists():
        return Path.cwd().joinpath(p).resolve()
    return (BASE_DIR / p).resolve()


def load_settings() -> dict:
    if not SETTINGS_FILE.exists():
        raise FileNotFoundError(f"Missing settings file: {SETTINGS_FILE}")
    return json.loads(SETTINGS_FILE.read_text(encoding="utf-8"))


def load_blocklist(path: Path) -> set[str]:
    if not path.exists():
        return set()
    return {
        line.strip().lower()
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines()
        if line.strip() and not line.strip().startswith("#")
    }


def save_blocklist(path: Path, domains: set[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    sorted_domains = sorted(domains)
    path.write_text(
        "\n".join(sorted_domains) + ("\n" if sorted_domains else ""),
        encoding="utf-8",
    )


def load_whitelist(path: Path) -> set[str]:
    if not path.exists():
        return set()
    data = json.loads(path.read_text(encoding="utf-8"))
    return {entry.strip().lower() for entry in data if isinstance(entry, str) and entry.strip()}


def save_whitelist(path: Path, whitelist: set[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(sorted(whitelist), indent=2) + "\n", encoding="utf-8")


def is_whitelisted(domain: str, whitelist: set[str], check_parents: bool = False) -> bool:
    d = domain.lower().strip(".")
    if d in whitelist:
        return True
    if check_parents:
        parts = d.split(".")
        for i in range(1, len(parts) - 1):
            if ".".join(parts[i:]) in whitelist:
                return True
    return False


def clean_domain(raw: str, invalid_symbols: set[str]) -> str | None:
    if not raw or any(sym in raw for sym in invalid_symbols):
        return None
    d = raw.lower().strip().strip('.,;:"\'()[]<>|')
    d = d.replace("\\", "").strip(".")
    if d.startswith("www."):
        d = d[4:]
    return d or None


def normalize_host(url: str, invalid_symbols: set[str]) -> str | None:
    try:
        host = (urlparse(url).hostname or "").lower().strip(".")
        if not host:
            return None
        return clean_domain(host, invalid_symbols)
    except ValueError:
        return None


# ==========================================
# 1. Git Repository Scanner
# ==========================================

def fetch_valid_tlds(url: str) -> set[str]:
    print("-> Fetching official IANA TLD list...")
    tlds: set[str] = set()
    try:
        req = urllib.request.Request(url)
        with urllib.request.urlopen(req, timeout=30) as response:
            for line in response:
                decoded = line.decode("utf-8").strip().lower()
                if decoded and not decoded.startswith("#"):
                    tlds.add(decoded)
        print(f"   Loaded {len(tlds)} valid TLDs.")
    except Exception as exc:
        raise SystemExit(f"Failed to fetch TLD list: {exc}")
    return tlds


def handle_remove_readonly(func, path, exc_info):
    os.chmod(path, stat.S_IWRITE)
    func(path)


def extract_domains_from_file(
    file_path: Path,
    valid_tlds: set[str],
    whitelist: set[str],
    invalid_symbols: set[str],
) -> set[str]:
    found: set[str] = set()
    try:
        content = file_path.read_text(encoding="utf-8", errors="ignore")
        for raw_domain in URL_RE.findall(content):
            domain = raw_domain.lower().strip(".")
            if "." not in domain or domain.replace(".", "").isdigit():
                continue
            if "$" in domain or "{" in domain or "}" in domain:
                continue
            tld = domain.split(".")[-1]
            if tld not in valid_tlds:
                continue
            cleaned = clean_domain(domain, invalid_symbols)
            if cleaned and not is_whitelisted(cleaned, whitelist, check_parents=False):
                found.add(cleaned)
    except Exception:
        pass
    return found


def run_git_scanner(
    settings: dict,
    blocklist: set[str],
    whitelist: set[str],
    blocklist_path: Path,
) -> None:
    cfg = settings["git_scan"]
    if not cfg.get("enabled", True):
        print("-> Git scanner disabled in settings.json; skipping.")
        return

    repos = cfg.get("repositories", [])
    scan_exts = {e.lower() for e in cfg.get("scan_extensions", [])}
    skip_dirs = set(cfg.get("skip_dir_names", []))
    max_bytes = int(cfg.get("max_file_bytes", 3 * 1024 * 1024))
    invalid_symbols = set(cfg.get("invalid_symbols", []))
    valid_tlds = fetch_valid_tlds(cfg["tld_url"])

    # Prune any pre-existing whitelisted entries
    blocklist.difference_update(d for d in blocklist if is_whitelisted(d, whitelist, check_parents=False))

    for idx, repo_url in enumerate(repos, 1):
        print(f"\n[{idx}/{len(repos)}] Processing: {repo_url}")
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
                dirs[:] = [d for d in dirs if d not in skip_dirs]
                for file_name in files:
                    file_path = Path(root) / file_name
                    if file_path.suffix.lower() not in scan_exts:
                        continue
                    if file_path.is_symlink():
                        continue
                    try:
                        if file_path.stat().st_size > max_bytes:
                            continue
                    except OSError:
                        continue

                    for domain in extract_domains_from_file(file_path, valid_tlds, whitelist, invalid_symbols):
                        if not is_whitelisted(domain, whitelist, check_parents=False):
                            blocklist.add(domain)
        finally:
            print("  -> Deleting clone...")
            shutil.rmtree(temp_dir, onerror=handle_remove_readonly)

    save_blocklist(blocklist_path, blocklist)
    print(f"\n-> Git scan complete. Blocklist size: {len(blocklist)}")


# ==========================================
# 2. Brave Search Populator
# ==========================================

def save_state(path: Path, state: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state, indent=2, ensure_ascii=False), encoding="utf-8")


def brave_search(
    session: requests.Session,
    api_key: str,
    query: str,
    offset: int,
    state: dict,
    state_path: Path,
    cfg: dict,
) -> dict:
    max_requests = int(cfg.get("max_requests", 1000))
    if state["requests_used"] >= max_requests:
        raise RequestBudgetExceeded(f"Reached max_requests={max_requests}")

    headers = {
        "Accept": "application/json",
        "X-Subscription-Token": api_key,
    }
    params = {
        "q": query,
        "count": min(max(int(cfg.get("count", 20)), 1), 20),
        "offset": min(max(offset, 0), 9),
        "safesearch": cfg.get("safesearch", "off"),
        "operators": cfg.get("operators", "true"),
    }
    max_retries = int(cfg.get("max_retries", 4))
    timeout = float(cfg.get("timeout", 30))

    for attempt in range(max_retries + 1):
        state["requests_used"] += 1
        save_state(state_path, state)

        resp = session.get(cfg["api_url"], headers=headers, params=params, timeout=timeout)
        if resp.status_code == 429:
            if state["requests_used"] >= max_requests:
                raise RequestBudgetExceeded(f"Reached max_requests={max_requests}")
            retry_after = float(resp.headers.get("Retry-After", 1.5 * (attempt + 1)))
            time.sleep(retry_after)
            continue
        if resp.status_code >= 500 and attempt < max_retries:
            if state["requests_used"] >= max_requests:
                raise RequestBudgetExceeded(f"Reached max_requests={max_requests}")
            time.sleep(1.5 * (attempt + 1))
            continue
        resp.raise_for_status()
        return resp.json()

    resp.raise_for_status()
    return {}


def search_populate(
    query: str,
    session: requests.Session,
    api_key: str,
    blocklist: set[str],
    whitelist: set[str],
    added: set[str],
    state: dict,
    state_path: Path,
    cfg: dict,
    invalid_symbols: set[str],
) -> None:
    max_pages = min(max(int(cfg.get("pages", 5)), 1), 10)
    delay = float(cfg.get("delay", 0.25))

    for page in range(max_pages):
        payload = brave_search(session, api_key, query, page, state, state_path, cfg)
        results = payload.get("web", {}).get("results", [])
        for item in results:
            host = normalize_host(item.get("url", ""), invalid_symbols)
            if not host or is_whitelisted(host, whitelist, check_parents=True):
                continue
            if host not in blocklist:
                blocklist.add(host)
                added.add(host)

        if not payload.get("query", {}).get("more_results_available", False):
            break
        if delay:
            time.sleep(delay)


def run_brave_search(
    settings: dict,
    blocklist: set[str],
    whitelist: set[str],
    blocklist_path: Path,
    keywords_path: Path,
    state_path: Path,
) -> None:
    cfg = settings["brave_search"]
    if not cfg.get("enabled", True):
        print("-> Brave Search disabled in settings.json; skipping.")
        return

    api_key_env = cfg.get("api_key_env", "BRAVE_SEARCH_API_KEY")
    api_key = os.getenv(api_key_env, "").strip()
    if not api_key:
        raise RuntimeError(f"Set {api_key_env} in your environment.")

    if not keywords_path.exists():
        raise FileNotFoundError(f"Missing keywords file: {keywords_path}")

    kw_data = json.loads(keywords_path.read_text(encoding="utf-8"))
    format_groups = kw_data.get("format_groups", [])
    prompts = kw_data.get("prompts", [])
    invalid_symbols = set(settings.get("git_scan", {}).get("invalid_symbols", []))

    state = {"requests_used": 0, "completed_queries": []}
    if state_path.exists():
        loaded = json.loads(state_path.read_text(encoding="utf-8"))
        state["requests_used"] = int(loaded.get("requests_used", 0))
        state["completed_queries"] = list(loaded.get("completed_queries", []))

    completed = set(state["completed_queries"])
    added: set[str] = set()
    queries_run = 0
    requests_before = state["requests_used"]
    max_requests = int(cfg.get("max_requests", 1000))
    delay = float(cfg.get("delay", 0.25))

    try:
        with requests.Session() as session:
            for fmt_group in format_groups:
                for prompt in prompts:
                    if state["requests_used"] >= max_requests:
                        raise RequestBudgetExceeded(f"Reached max_requests={max_requests}")

                    query = f"{fmt_group} {prompt}".strip()
                    if query in completed:
                        continue

                    try:
                        search_populate(
                            query,
                            session,
                            api_key,
                            blocklist,
                            whitelist,
                            added,
                            state,
                            state_path,
                            cfg,
                            invalid_symbols,
                        )
                    except requests.HTTPError as exc:
                        print(f"HTTP error for query {query!r}: {exc}")
                        break

                    completed.add(query)
                    queries_run += 1
                    state["completed_queries"] = sorted(completed)
                    save_state(state_path, state)
                    save_blocklist(blocklist_path, blocklist)

                    if delay:
                        time.sleep(delay)
    except RequestBudgetExceeded as exc:
        print(f"Stopped: {exc}")

    total_queries = len(format_groups) * len(prompts)
    session_requests = state["requests_used"] - requests_before
    print(f"Queries completed this session: {queries_run} (total: {len(completed)}/{total_queries})")
    print(f"API requests used this session: {session_requests} (total: {state['requests_used']}/{max_requests})")
    print(f"New hosts added: {len(added)} (total blocklist size: {len(blocklist)})")

    os.remove(state_path) if state_path.exists() else None


# ==========================================
# 3. Main Entrypoint
# ==========================================

def main() -> None:
    settings = load_settings()
    paths = settings["paths"]

    blocklist_path = resolve_path(paths["blocklist_file"])
    whitelist_path = resolve_path(paths["whitelist_file"])
    keywords_path = resolve_path(paths["keywords_file"])
    state_path = resolve_path(paths["state_file"])

    blocklist = load_blocklist(blocklist_path)
    whitelist = load_whitelist(whitelist_path)

    run_git_scanner(settings, blocklist, whitelist, blocklist_path)
    run_brave_search(settings, blocklist, whitelist, blocklist_path, keywords_path, state_path)

    if paths.get("rewrite_whitelist", True):
        save_whitelist(whitelist_path, whitelist)

    print("\n" + "=" * 40)
    print(f"DONE: {len(blocklist)} unique domains saved to '{blocklist_path}'.")
    print("=" * 40)


if __name__ == "__main__":
    main()
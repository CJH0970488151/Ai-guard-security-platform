import math
import re
import sqlite3
from collections import Counter
from pathlib import Path
from typing import Dict, List, Set, Tuple
from urllib.parse import urlparse

import httpx
import joblib
import numpy as np

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "aiguard.db"
MODEL_PATH = Path(__file__).resolve().parent / "models" / "url_lgbm_model.joblib"
url_model = joblib.load(MODEL_PATH) if MODEL_PATH.exists() else None

# 本地黑名單（作為外部 API 查無資料或斷線時的備援）
KNOWN_MALICIOUS_DOMAINS: Set[str] = {
    "evil-phishing-demo.xyz",
    "fake-bank-login.top",
    "malware-dropper.tk",
}

SUSPICIOUS_URL_KEYWORDS = [
    "login", "verify", "update", "secure", "account",
    "bank", "free", "gift", "confirm", "signin", "paypal"
]
SUSPICIOUS_TLDS = (".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".zip", ".gq", ".pw")

LOG_ATTACK_PATTERNS: List[Tuple[str, str, int]] = [
    ("SQL Injection", r"(\bunion\s+select\b|\bor\s+1\s*=\s*1\b|select\s+.*\s+from|drop\s+table|%27|--\s*$)", 90),
    ("XSS 跨站腳本", r"(<script|%3cscript|javascript:|onerror=|onload=)", 85),
    ("路徑遍歷 (Path Traversal)", r"(\.\./|\.\.\\|%2e%2e|/etc/passwd|win\.ini)", 90),
    ("敏感檔案掃描", r"(/\.env|/wp-admin|/phpmyadmin|/config\.php|\.git/)", 70),
    ("暴力破解 / 大量 401/403", r"(status\s*[:=]\s*(401|403|404)|failed\s+password|invalid\s+user)", 65),
]


def shannon_entropy(s: str) -> float:
    """計算字串熵值"""
    if not s:
        return 0.0
    counts = Counter(s)
    total = len(s)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def extract_url_features(url: str) -> List[float]:
    """抽取 17 個 URL 特徵（剝離 http(s):// 與 www.，與新版 Kaggle 訓練完全一致）"""
    url_str = str(url).lower().strip()
    is_http = 1 if url_str.startswith("http://") else 0

    url_clean = re.sub(r"^https?://", "", url_str)
    url_clean = re.sub(r"^www\.", "", url_clean)

    try:
        parsed = urlparse(f"http://{url_clean}")
        host = parsed.hostname or ""
        path = parsed.path or ""
    except ValueError:
        host = ""
        path = ""

    url_len = len(url_clean)
    host_len = len(host)
    dot_count = url_clean.count(".")
    hyphen_count = url_clean.count("-")
    at_count = url_clean.count("@")
    qmark_count = url_clean.count("?")
    eq_count = url_clean.count("=")
    slash_count = url_clean.count("/")
    digit_count = sum(c.isdigit() for c in url_clean)
    has_ip = 1 if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host) else 0
    kw_count = sum(1 for kw in SUSPICIOUS_URL_KEYWORDS if kw in url_clean)

    path_len = len(path)
    digit_ratio = digit_count / max(url_len, 1)
    entropy = shannon_entropy(url_clean)
    tld_is_suspicious = 1 if host.endswith(SUSPICIOUS_TLDS) else 0
    subdir_count = path.count("/")

    return [
        url_len, host_len, dot_count, hyphen_count, at_count,
        qmark_count, eq_count, slash_count, digit_count,
        has_ip, is_http, kw_count,
        path_len, digit_ratio, entropy, tld_is_suspicious, subdir_count
    ]


def load_allowlist_from_db() -> Set[str]:
    """從 SQLite 動態讀取可信白名單"""
    if not DB_PATH.exists():
        return set()
    try:
        with sqlite3.connect(DB_PATH) as conn:
            rows = conn.execute("SELECT domain FROM domain_allowlist").fetchall()
        return {row[0].lower().strip(".") for row in rows if row[0]}
    except sqlite3.Error:
        return set()


def is_domain_match(host: str, domain_set: Set[str]) -> bool:
    """精確比對主網域或其合法子網域，防止 google.com.evil.xyz 混淆繞過"""
    if not host:
        return False
    host = host.lower().strip(".")
    return any(host == d or host.endswith(f".{d}") for d in domain_set)


def query_urlhaus_api(url: str) -> Dict | None:
    """呼叫外部免費威脅情資 API：abuse.ch URLhaus（免 API Key）"""
    try:
        with httpx.Client(timeout=3.0) as client:
            res = client.post(
                "https://urlhaus-api.abuse.ch/v1/url/",
                data={"url": url},
            )
            if res.status_code != 200:
                return None
            data = res.json()
            if data.get("query_status") == "ok":
                threat = data.get("threat", "malware")
                url_status = data.get("url_status", "unknown")
                return {
                    "input_type": "URL (URLhaus Threat Intel)",
                    "risk_score": 100,
                    "risk_level": "高危",
                    "is_malicious": True,
                    "reasons": [
                        f"命中外部威脅情資 URLhaus 黑名單 (類型: {threat}, 狀態: {url_status})"
                    ],
                }
    except Exception:
        return None
    return None


def check_threat_intel(raw_url: str, host: str, url_lower: str) -> Dict | None:
    """第一層：本地黑名單 -> SQLite 白名單 -> 外部 URLhaus API"""
    # 1. 本地黑名單秒擋
    if is_domain_match(host, KNOWN_MALICIOUS_DOMAINS):
        return {
            "input_type": "URL (Local Blocklist)",
            "risk_score": 100,
            "risk_level": "高危",
            "is_malicious": True,
            "reasons": ["命中本地威脅情資黑名單 (Known Malicious Domain)"],
        }

    # 2. SQLite 動態白名單（依然會檢查路徑是否夾帶攻擊特徵）
    allowlist = load_allowlist_from_db()
    if is_domain_match(host, allowlist):
        for name, pattern, score in LOG_ATTACK_PATTERNS:
            if re.search(pattern, url_lower, flags=re.IGNORECASE):
                return {
                    "input_type": "URL (Allowlist + Attack Check)",
                    "risk_score": score,
                    "risk_level": "高危" if score >= 70 else "中危",
                    "is_malicious": score >= 70,
                    "reasons": [f"雖屬 SQLite 白名單網域，但路徑偵測到攻擊特徵：{name}"],
                }
        return {
            "input_type": "URL (SQLite Allowlist)",
            "risk_score": 0,
            "risk_level": "安全",
            "is_malicious": False,
            "reasons": ["命中 SQLite 可信網域白名單"],
        }

    # 3. 外部即時威脅情資 API (URLhaus)
    urlhaus_hit = query_urlhaus_api(raw_url.strip())
    if urlhaus_hit is not None:
        return urlhaus_hit

    return None


def analyze_url(url: str) -> Dict:
    """雙層防禦：第一層 黑白名單與外部 API -> 第二層 LightGBM + 規則解釋"""
    url_lower = url.lower().strip()
    try:
        parsed = urlparse(url_lower if "://" in url_lower else f"http://{url_lower}")
        host = parsed.hostname or ""
    except ValueError:
        host = ""

    # --- 第一層：SQLite 白名單 + 本地黑名單 + URLhaus 外部 API ---
    ti_result = check_threat_intel(url, host, url_lower)
    if ti_result is not None:
        return ti_result

    # --- 第二層：LightGBM 靜態特徵推論 + 規則輔助解釋 ---
    reasons: List[str] = []
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
        reasons.append("使用 IP 位址代替網域名稱")
    if len(url_lower) > 75:
        reasons.append("URL 長度異常過長")

    normalized_host = (
        host.replace(".com.tw", ".com")
        .replace(".edu.tw", ".edu")
        .replace(".gov.tw", ".gov")
        .replace(".org.tw", ".org")
    )
    if normalized_host.count(".") >= 3:
        reasons.append("子網域層級過多")

    if "@" in url_lower:
        reasons.append("包含 '@' 混淆字元")
    if host.endswith(SUSPICIOUS_TLDS):
        reasons.append("使用常見高風險頂級網域 (TLD)")
    hit_keywords = [kw for kw in SUSPICIOUS_URL_KEYWORDS if kw in url_lower]
    if hit_keywords:
        reasons.append(f"包含敏感關鍵字 ({', '.join(hit_keywords[:3])})")
    if url_lower.startswith("http://"):
        reasons.append("未加密的 HTTP 連線")

    if url_model is not None:
        features = np.array([extract_url_features(url)], dtype=np.float32)
        malicious_prob = float(url_model.predict_proba(features)[0][1])
        score = int(round(malicious_prob * 100))
        reasons.insert(0, f"LightGBM 模型預測惡意機率 {score}%")
    else:
        score = min(len(reasons) * 25, 100)

    risk_level = "高危" if score >= 70 else ("中危" if score >= 40 else "安全")

    return {
        "input_type": "URL (LightGBM)" if url_model is not None else "URL (Rule-based)",
        "risk_score": score,
        "risk_level": risk_level,
        "is_malicious": score >= 70,
        "reasons": reasons if reasons else ["未發現明顯惡意特徵"],
    }

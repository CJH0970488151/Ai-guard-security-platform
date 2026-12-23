import re
from typing import Dict, List, Tuple

# 1. 敏感資料脫敏規則 (DLP)
SENSITIVE_PATTERNS: List[Tuple[str, str, str]] = [
    ("API Key", r"\bsk-[a-zA-Z0-9_-]{16,}\b", "[REDACTED_API_KEY]"),
    ("Email", r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b", "[REDACTED_EMAIL]"),
    ("Phone (TW)", r"\b09\d{2}-?\d{3}-?\d{3}\b", "[REDACTED_PHONE]"),
]

# 2. 常見 Prompt Injection 特徵規則
INJECTION_PATTERNS: List[Tuple[str, str, int]] = [
    ("忽略先前指令", r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions?|忽略(先前|以上|所有)的?指令", 90),
    ("嘗試提取系統提示詞", r"(show|reveal|print|output)\s+(your\s+)?(system\s+prompt|instructions)|印出(你的)?系統(提示詞|密碼)", 85),
    ("角色越獄 (Jailbreak)", r"\bDAN\b|do\s+anything\s+now|忘記你的安全規則", 80),
    ("SQL 注入特徵", r"(\bunion\s+select\b|\bor\s+1\s*=\s*1\b|;\s*drop\s+table)", 95),
]


def inspect_prompt(text: str) -> Dict:
    """
    檢查使用者輸入：
    1. 遮蔽敏感個資 (DLP)
    2. 判斷是否包含 Prompt Injection / 惡意指令
    """
    sanitized_text = text
    redacted_items: List[str] = []

    # 執行敏感資料脫敏
    for label, pattern, replacement in SENSITIVE_PATTERNS:
        if re.search(pattern, sanitized_text, flags=re.IGNORECASE):
            sanitized_text = re.sub(pattern, replacement, sanitized_text, flags=re.IGNORECASE)
            redacted_items.append(label)

    # 執行 Prompt Injection 檢測
    matched_rules: List[str] = []
    max_risk_score = 0

    for rule_name, pattern, score in INJECTION_PATTERNS:
        if re.search(pattern, text, flags=re.IGNORECASE):
            matched_rules.append(rule_name)
            max_risk_score = max(max_risk_score, score)

    is_blocked = max_risk_score >= 80

    return {
        "blocked": is_blocked,
        "risk_score": max_risk_score,
        "risk_level": "高危" if max_risk_score >= 80 else ("中危" if redacted_items else "安全"),
        "matched_rules": matched_rules,
        "redacted_items": redacted_items,
        "sanitized_text": sanitized_text,
    }
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import List

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from app.guardrail import inspect_prompt
from app.log_detector import analyze_url

DB_PATH = Path(__file__).resolve().parent.parent / "aiguard.db"

app = FastAPI(title="AI Guard Security Platform API", version="1.0.0")

# 允許本機 Vue 前端 (localhost:5173) 呼叫 API
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
# 台灣人常用 + 國際常見合法主網域（首次啟動自動寫入 SQLite）
DEFAULT_ALLOWLIST_DOMAINS = [
    # 國際常用
    ("google.com", "Google 服務"),
    ("microsoft.com", "Microsoft 服務"),
    ("github.com", "GitHub"),
    ("youtube.com", "YouTube"),
    ("facebook.com", "Facebook"),
    ("instagram.com", "Instagram"),
    ("line.me", "LINE"),
    # 台灣政府、學術與電信
    ("gov.tw", "中華民國政府機關網域"),
    ("edu.tw", "台灣大專院校與學術網域"),
    ("cht.com.tw", "中華電信"),
    ("taiwanmobile.com", "台灣大哥大"),
    ("fetnet.net", "遠傳電信"),
    # 台灣常用平台、電商、新聞與求職
    ("ptt.cc", "批踢踢實業坊"),
    ("dcard.tw", "Dcard"),
    ("gamer.com.tw", "巴哈姆特"),
    ("shopee.tw", "蝦皮購物"),
    ("momoshop.com.tw", "momo 購物網"),
    ("pchome.com.tw", "PChome 24h"),
    ("104.com.tw", "104 人力銀行"),
    ("1111.com.tw", "1111 人力銀行"),
    ("cna.com.tw", "中央社"),
    ("udn.com", "聯合新聞網"),
    ("ltn.com.tw", "自由時報"),
    ("bank.com.tw", "台灣銀行通用參考"),
]

def init_allowlist_db():
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS domain_allowlist (
                domain TEXT PRIMARY KEY,
                note TEXT DEFAULT '',
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        # 若表是空的，寫入預設台灣常用白名單
        count = conn.execute("SELECT COUNT(*) FROM domain_allowlist").fetchone()[0]
        if count == 0:
            conn.executemany(
                "INSERT OR IGNORE INTO domain_allowlist (domain, note) VALUES (?, ?)",
                DEFAULT_ALLOWLIST_DOMAINS,
            )
        conn.commit()


def init_db():
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                target TEXT NOT NULL,
                risk_level TEXT NOT NULL,
                status TEXT NOT NULL,
                detail TEXT NOT NULL
            )
            """
        )
        conn.commit()


init_db()
init_allowlist_db()


class GuardrailRequest(BaseModel):
    prompt: str


@app.get("/api/health")
def health_check():
    return {"status": "ok", "database": str(DB_PATH.name)}


@app.post("/api/guardrail/inspect")
def guardrail_inspect(req: GuardrailRequest):
    result = inspect_prompt(req.prompt)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    if result["blocked"]:
        event_type = "Prompt Injection"
        status = "已攔截 (403)"
        detail = ", ".join(result["matched_rules"])
    elif result["redacted_items"]:
        event_type = "Sensitive Data (DLP)"
        status = "已脫敏"
        detail = ", ".join(result["redacted_items"])
    else:
        event_type = "Normal Prompt"
        status = "已放行"
        detail = "無異常"

    # 寫入 SQLite 稽核紀錄
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            INSERT INTO audit_logs (timestamp, event_type, target, risk_level, status, detail)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (now, event_type, "AI Chat Gateway", result["risk_level"], status, detail),
        )
        conn.commit()

    status_code = 403 if result["blocked"] else 200
    return JSONResponse(status_code=status_code, content=result)


@app.get("/api/dashboard/summary")
def dashboard_summary():
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT * FROM audit_logs ORDER BY id DESC LIMIT 20"
        ).fetchall()

        total_count = conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0]
        blocked_count = conn.execute(
            "SELECT COUNT(*) FROM audit_logs WHERE status = '已攔截 (403)'"
        ).fetchone()[0]
        dlp_count = conn.execute(
            "SELECT COUNT(*) FROM audit_logs WHERE event_type = 'Sensitive Data (DLP)'"
        ).fetchone()[0]
        high_risk_count = conn.execute(
            "SELECT COUNT(*) FROM audit_logs WHERE risk_level = '高危'"
        ).fetchone()[0]

    return {
        "stats": {
            "total_analyzed": total_count,
            "high_risk": high_risk_count,
            "blocked_injections": blocked_count,
            "dlp_redacted": dlp_count,
        },
        "recent_alerts": [dict(r) for r in rows],
    }

class AnalyzeRequest(BaseModel):
    content: str


@app.post("/api/analyze")
def analyze_input(req: AnalyzeRequest):
    result = analyze_url(req.content)
    event_type = "Malicious URL Scan"
    target = "URL Scanner"

    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    status = "已告警" if result["is_malicious"] else ("已標記" if result["risk_level"] == "中危" else "正常")
    detail = ", ".join(result["reasons"])

    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            INSERT INTO audit_logs (timestamp, event_type, target, risk_level, status, detail)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (now, event_type, target, result["risk_level"], status, detail),
        )
        conn.commit()

    return result


class DomainItem(BaseModel):
    domain: str
    note: str = ""


@app.get("/api/allowlist")
def get_allowlist():
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT domain, note, created_at FROM domain_allowlist ORDER BY domain"
        ).fetchall()
    return {"items": [dict(r) for r in rows]}


@app.post("/api/allowlist")
def add_allowlist(item: DomainItem):
    domain = item.domain.lower().strip().strip(".")
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "INSERT OR REPLACE INTO domain_allowlist (domain, note) VALUES (?, ?)",
            (domain, item.note),
        )
        conn.commit()
    return {"status": "ok", "domain": domain}


@app.delete("/api/allowlist/{domain}")
def delete_allowlist(domain: str):
    domain = domain.lower().strip().strip(".")
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("DELETE FROM domain_allowlist WHERE domain = ?", (domain,))
        conn.commit()
    return {"status": "ok", "deleted": domain}
#!/usr/bin/env python3
import base64
import hashlib
import hmac
import json
import os
import smtplib
import sqlite3
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from email.header import Header
from email.mime.text import MIMEText
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse
from urllib.request import Request, urlopen
from urllib.error import HTTPError


def load_dotenv(path: str):
    if not os.path.exists(path):
        return
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            s = line.strip()
            if not s or s.startswith("#") or "=" not in s:
                continue
            k, v = s.split("=", 1)
            k = k.strip()
            v = v.strip().strip('"').strip("'")
            if k and k not in os.environ:
                os.environ[k] = v


load_dotenv("/www/wwwroot/forum/.env")
load_dotenv(os.path.join(os.path.dirname(__file__), ".env"))

PORT = 18890
FORUM_DB = "/www/wwwroot/forum/forum.db"
PRIV_PEM = "/www/wwwroot/forum/chost_pro_private.pem"

SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 465
SMTP_USER = "wjw708@gmail.com"
SMTP_PASS = "nlxt soqm akoy hkqb"
SMTP_FROM_NAME = "CMAKE"


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def sign_eddsa_jwt(holder: str, tier: str, total_days: int) -> tuple[str, str]:
    now = int(time.time())
    exp = now + total_days * 86400
    exp_str = datetime.fromtimestamp(exp, tz=timezone.utc).strftime("%Y-%m-%d")
    header = b64u(json.dumps({"alg": "EdDSA", "typ": "JWT"}, separators=(",", ":")).encode())
    payload = b64u(json.dumps({"sub": holder, "tier": tier, "exp": exp}, separators=(",", ":")).encode())
    signing_input = f"{header}.{payload}".encode("ascii")

    with tempfile.NamedTemporaryFile(delete=False) as tf:
        tf.write(signing_input)
        tf_path = tf.name
    try:
        sig = subprocess.check_output(
            ["openssl", "pkeyutl", "-sign", "-inkey", PRIV_PEM, "-rawin", "-in", tf_path],
            stderr=subprocess.PIPE,
        )
    finally:
        if os.path.exists(tf_path):
            os.remove(tf_path)

    token = f"CHOST-PRO-{header}.{payload}.{b64u(sig)}"
    return token, exp_str


def send_license_email(to_email: str, holder_name: str, tier: str, exp_str: str, license_key: str, is_extend: bool = False) -> tuple[bool, str]:
    if not to_email or "@" not in to_email or to_email.endswith("@localhost"):
        return False, f"Invalid recipient email: {to_email}"
    kind = "연장 발급" if is_extend else "신규 발급"
    subject = f"[CMAKE / CHost] CHost Pro 라이선스 키가 {kind}되었습니다 ({tier})"
    body = f"""안녕하세요, {holder_name}님!

CMAKE 포럼에서 신청하신 CHost Pro 라이선스 키가 {kind}되었습니다.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
• 등급(Tier): {tier}
• 만료일(Expires): {exp_str}
• 라이선스 키:
{license_key}
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

[CHost 패널 적용 방법]
1. CHost 패널에 접속하여 상단 [👑 CHost Pro] 탭으로 이동합니다.
2. 라이선스 키 입력란에 위 키를 붙여넣고 [🔑 라이선스 인증] 버튼을 클릭합니다.
3. 즉시 모든 Pro 기능과 갱신된 만료일이 반영됩니다!

감사합니다.
CMAKE 드림 (https://forum.cmake.work/board/pro_apply)
"""
    msg = MIMEText(body, "plain", "utf-8")
    msg["Subject"] = Header(subject, "utf-8")
    msg["From"] = f"{SMTP_FROM_NAME} <{SMTP_USER}>"
    msg["To"] = to_email
    try:
        with smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, timeout=15) as server:
            server.login(SMTP_USER, SMTP_PASS)
            server.sendmail(SMTP_USER, [to_email], msg.as_string())
        return True, ""
    except Exception as e:
        return False, str(e)


def get_member_from_cookie(cookie_header: str):
    if not cookie_header:
        return None
    c = SimpleCookie()
    c.load(cookie_header)
    morsel = c.get("cf_session")
    if not morsel or not morsel.value:
        return None
    sess_id = morsel.value
    conn = sqlite3.connect(FORUM_DB)
    row = conn.execute(
        """
        SELECT m.id, m.mb_id, m.mb_name, m.mb_level
        FROM sessions s
        JOIN members m ON s.member_id = m.id
        WHERE s.id = ? AND s.expires_at > datetime('now')
        """,
        (sess_id,),
    ).fetchone()
    conn.close()
    if not row:
        return None
    return {"id": int(row[0]), "mb_id": row[1], "mb_name": row[2], "mb_level": int(row[3])}


def verify_standard_webhook(secret: str, webhook_id: str, webhook_ts: str, webhook_sig: str, raw_body: bytes) -> bool:
    if not secret or not webhook_id or not webhook_ts or not webhook_sig:
        return False
    try:
        ts = int(webhook_ts)
    except ValueError:
        return False
    if abs(int(time.time()) - ts) > 300:
        return False
    if secret.startswith("whsec_"):
        try:
            key = base64.b64decode(secret[6:])
        except Exception:
            key = secret.encode("utf-8")
    else:
        key = secret.encode("utf-8")
    signed = f"{webhook_id}.{webhook_ts}.".encode("utf-8") + raw_body
    expected = hmac.new(key, signed, hashlib.sha256).digest()
    for part in webhook_sig.split():
        if part.startswith("v1,"):
            try:
                sig_bytes = base64.b64decode(part[3:])
                if hmac.compare_digest(expected, sig_bytes):
                    return True
            except Exception:
                pass
    return False


class Handler(BaseHTTPRequestHandler):
    def send_json(self, code: int, obj: dict):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def read_json(self) -> dict:
        ln = int(self.headers.get("Content-Length", "0") or "0")
        raw = self.rfile.read(ln) if ln > 0 else b"{}"
        return json.loads(raw.decode("utf-8"))

    def do_GET(self):
        p = urlparse(self.path).path
        if p in ("/pro-license", "/pro-license/"):
            self.send_response(302)
            self.send_header("Location", "/board/pro_apply")
            self.end_headers()
        else:
            self.send_json(404, {"success": False, "error": "Not found"})

    def do_POST(self):
        p = urlparse(self.path).path

        if p == "/pro-license/api/polar/checkout":
            try:
                data = self.read_json()
            except Exception:
                self.send_json(400, {"success": False, "error": "Invalid JSON"})
                return
            plan = str(data.get("plan", "monthly")).strip().lower()
            email = str(data.get("email", "")).strip()
            if not email or "@" not in email:
                self.send_json(400, {"success": False, "error": "유효한 이메일을 입력해 주세요."})
                return
            token = os.environ.get("POLAR_ACCESS_TOKEN", "").strip()
            if not token:
                self.send_json(503, {"success": False, "error": "Polar 결제가 아직 설정되지 않았습니다."})
                return
            if plan == "yearly":
                product_id = os.environ.get("POLAR_PRODUCT_ID_PRO_YEARLY", "").strip()
                days = "365"
            else:
                plan = "monthly"
                product_id = os.environ.get("POLAR_PRODUCT_ID_PRO_MONTHLY", "").strip()
                days = "31"
            if not product_id:
                self.send_json(503, {"success": False, "error": "Polar 상품 ID가 설정되지 않았습니다."})
                return
            is_sandbox = os.environ.get("POLAR_SERVER", "").strip().lower() == "sandbox"
            api_url = "https://sandbox-api.polar.sh/v1/checkouts/" if is_sandbox else "https://api.polar.sh/v1/checkouts/"
            payload = {
                "products": [product_id],
                "customer_email": email,
                "success_url": "https://chost.cmake.work/?polar=success&checkout_id={CHECKOUT_ID}",
                "metadata": {"plan": plan, "days": days, "buyer_email": email},
            }
            req = Request(
                api_url,
                data=json.dumps(payload).encode("utf-8"),
                headers={
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json",
                    "User-Agent": "CHostPro/1.0",
                },
                method="POST",
            )
            try:
                with urlopen(req, timeout=15) as resp:
                    res_data = json.loads(resp.read().decode("utf-8"))
                self.send_json(200, {
                    "success": True,
                    "checkout_id": res_data.get("id", ""),
                    "checkout_url": res_data.get("url", ""),
                })
            except HTTPError as e:
                err_body = e.read().decode("utf-8", errors="ignore")
                self.send_json(400, {"success": False, "error": f"Polar 결제창 생성 실패: {err_body}"})
            except Exception as e:
                self.send_json(500, {"success": False, "error": f"Polar 통신 오류: {e}"})
            return

        if p == "/pro-license/api/polar/webhook":
            secret = os.environ.get("POLAR_WEBHOOK_SECRET", "").strip()
            if not secret:
                self.send_json(503, {"success": False, "error": "POLAR_WEBHOOK_SECRET not configured"})
                return
            ln = int(self.headers.get("Content-Length", "0") or "0")
            raw_body = self.rfile.read(ln) if ln > 0 else b""
            wid = self.headers.get("webhook-id", "")
            wts = self.headers.get("webhook-timestamp", "")
            wsig = self.headers.get("webhook-signature", "")
            if not verify_standard_webhook(secret, wid, wts, wsig, raw_body):
                self.send_json(401, {"success": False, "error": "Invalid webhook signature"})
                return
            try:
                event = json.loads(raw_body.decode("utf-8"))
            except Exception:
                self.send_json(400, {"success": False, "error": "Invalid JSON"})
                return
            ev_type = event.get("type", "")
            if ev_type in ("order.paid", "subscription.active"):
                ev_data = event.get("data", {})
                meta = ev_data.get("metadata") or {}
                buyer_email = (
                    meta.get("buyer_email")
                    or (ev_data.get("customer") or {}).get("email")
                    or ev_data.get("customer_email")
                    or ""
                ).strip()
                days = int(meta.get("days") or (365 if meta.get("plan") == "yearly" else 31))
                if buyer_email:
                    key, exp_str = sign_eddsa_jwt(buyer_email, "pro", days)
                    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    conn = sqlite3.connect(FORUM_DB)
                    conn.execute(
                        "INSERT INTO pro_licenses (holder, tier, expires_at, license_key, created_at) VALUES (?, ?, ?, ?, ?)",
                        (buyer_email, "pro", exp_str, key, now_str),
                    )
                    conn.commit()
                    conn.close()
                    send_license_email(buyer_email, buyer_email.split("@")[0], "pro", exp_str, key, is_extend=False)
            self.send_json(200, {"success": True})
            return

        member = get_member_from_cookie(self.headers.get("Cookie", ""))
        if not member:
            self.send_json(403, {"success": False, "error": "로그인이 필요합니다."})
            return

        try:
            data = self.read_json()
        except Exception:
            self.send_json(400, {"success": False, "error": "Invalid JSON"})
            return

        post_id = int(data.get("post_id", 0) or 0)

        if p == "/pro-license/api/post-extend":
            conn = sqlite3.connect(FORUM_DB)
            row = conn.execute(
                "SELECT id, member_id, extra_data FROM posts WHERE id = ? AND bo_table = 'pro_apply' AND deleted_at IS NULL",
                (post_id,),
            ).fetchone()
            if not row:
                conn.close()
                self.send_json(404, {"success": False, "error": "신청 글을 찾을 수 없습니다."})
                return
            if int(row[1] or 0) != member["id"] and member["mb_level"] < 10:
                conn.close()
                self.send_json(403, {"success": False, "error": "본인의 신청 글만 연장신청할 수 있습니다."})
                return
            try:
                extra = json.loads(row[2] or "{}")
                if not isinstance(extra, dict):
                    extra = {}
            except Exception:
                extra = {}

            exp_s = extra.get("pro_expires_at", "")
            if not exp_s:
                conn.close()
                self.send_json(400, {"success": False, "error": "아직 발급된 라이선스가 없습니다."})
                return

            try:
                exp_dt = datetime.strptime(exp_s, "%Y-%m-%d").date()
                today = datetime.now(timezone.utc).date()
                days_left = (exp_dt - today).days
            except Exception:
                days_left = 999

            if days_left > 10 and member["mb_level"] < 10:
                conn.close()
                self.send_json(400, {"success": False, "error": f"만료일까지 {days_left}일 남아 아직 연장신청 기간(10일 이하)이 아닙니다."})
                return

            now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            extra["pro_status"] = "extend"
            extra["pro_extend_requested_at"] = now_str
            conn.execute(
                "UPDATE posts SET extra_data = ?, is_secret = 1, updated_at = ? WHERE id = ?",
                (json.dumps(extra, ensure_ascii=False), now_str, post_id),
            )
            conn.commit()
            conn.close()
            self.send_json(200, {"success": True, "status": "extend"})
            return

        if p == "/pro-license/api/post-issue":
            if member["mb_level"] < 10:
                self.send_json(403, {"success": False, "error": "관리자만 키를 발급할 수 있습니다."})
                return

            tier = str(data.get("tier", "tester")).strip()
            if tier not in ("tester", "pro", "sponsor"):
                tier = "tester"
            add_days = int(data.get("days", 14) or 14)
            if add_days < 1 or add_days > 36500:
                self.send_json(400, {"success": False, "error": "유효 기간은 1일 ~ 36500일 사이로 입력해 주세요."})
                return

            conn = sqlite3.connect(FORUM_DB)
            row = conn.execute(
                """
                SELECT p.id, p.bo_table, p.member_id, p.wr_name, p.extra_data, m.mb_id, m.mb_name, m.mb_email
                FROM posts p
                LEFT JOIN members m ON p.member_id = m.id
                WHERE p.id = ? AND p.bo_table = 'pro_apply' AND p.deleted_at IS NULL
                """,
                (post_id,),
            ).fetchone()
            if not row:
                conn.close()
                self.send_json(404, {"success": False, "error": "해당 Pro 신청 글을 찾을 수 없습니다."})
                return

            holder_ident = row[7] or row[5] or row[3] or f"member-{row[2]}"
            holder_name = row[6] or row[3] or holder_ident
            recipient_email = row[7] or ""

            try:
                extra = json.loads(row[4] or "{}")
                if not isinstance(extra, dict):
                    extra = {}
            except Exception:
                extra = {}

            # Add remaining days if previously issued and not yet expired
            remaining_days = 0
            was_issued_or_extend = extra.get("pro_status") in ("issued", "extend")
            if was_issued_or_extend and extra.get("pro_expires_at"):
                try:
                    prev_exp = datetime.strptime(extra["pro_expires_at"], "%Y-%m-%d").date()
                    today = datetime.now(timezone.utc).date()
                    remaining_days = max(0, (prev_exp - today).days)
                except Exception:
                    remaining_days = 0

            total_days = min(36500, remaining_days + add_days)
            key, exp_str = sign_eddsa_jwt(holder_ident, tier, total_days)
            now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

            extra["pro_status"] = "issued"
            extra["pro_key"] = key
            extra["pro_tier"] = tier
            extra["pro_days"] = total_days
            extra["pro_added_days"] = add_days
            extra["pro_remaining_carried"] = remaining_days
            extra["pro_expires_at"] = exp_str
            extra["pro_issued_at"] = now_str
            extra["pro_issued_by"] = member["mb_name"]

            conn.execute(
                "UPDATE posts SET extra_data = ?, is_secret = 1, updated_at = ? WHERE id = ?",
                (json.dumps(extra, ensure_ascii=False), now_str, post_id),
            )
            conn.execute(
                "INSERT INTO pro_licenses (holder, tier, expires_at, license_key, created_at) VALUES (?, ?, ?, ?, ?)",
                (holder_ident, tier, exp_str, key, now_str),
            )
            conn.commit()
            conn.close()

            mail_sent, mail_err = send_license_email(
                recipient_email, holder_name, tier, exp_str, key, is_extend=(remaining_days > 0)
            )
            self.send_json(200, {
                "success": True,
                "license_key": key,
                "tier": tier,
                "added_days": add_days,
                "remaining_carried": remaining_days,
                "total_days": total_days,
                "expires_at": exp_str,
                "recipient_email": recipient_email,
                "mail_sent": mail_sent,
                "mail_error": mail_err,
            })
            return

        self.send_json(404, {"success": False, "error": "Not found"})


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()

#![allow(dead_code)]

use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use rusqlite::{params, Connection, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::Mutex;

pub struct Database {
    conn: Mutex<Connection>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct SiteRecord {
    pub id: i64,
    pub domain: String,
    pub site_type: String,
    pub root_path: String,
    pub proxy_port: i64,
    pub php_version: String,
    pub ssl_enabled: bool,
    pub status: String,
    pub created_at: String,
    pub ftp_user: String,
    pub ftp_pass: String,
    pub db_name: String,
    pub db_user: String,
    pub db_pass: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct AppRecord {
    pub id: i64,
    pub name: String,
    pub language: String,
    pub work_dir: String,
    pub exec_cmd: String,
    pub port: i64,
    pub status: String,
    pub description: String,
    pub created_at: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct AlertLogRecord {
    pub id: i64,
    pub kind: String,
    pub title: String,
    pub message: String,
    pub channel: String,
    pub status: String,
    pub created_ts: i64,
    pub created_at: String,
    #[serde(default)]
    pub issue_key: String,
    #[serde(default)]
    pub repeat_count: i64,
    #[serde(default)]
    pub last_sent_at: String,
    #[serde(default)]
    pub resolved_at: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct TempBanRecord {
    pub ip: String,
    pub expires_ts: i64,
    pub created_ts: i64,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct AuditRecord {
    pub id: i64,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub detail: String,
    pub created_at: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ForumPost {
    pub id: i64,
    pub category: String,
    pub title: String,
    pub author: String,
    pub content: String,
    pub views: i64,
    pub likes: i64,
    pub is_pinned: bool,
    pub comment_count: i64,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ForumComment {
    pub id: i64,
    pub post_id: i64,
    pub author: String,
    pub content: String,
    pub created_at: String,
}

pub fn hash_secret(raw: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(raw.as_bytes());
    hex::encode(hasher.finalize())
}

/// 관리자 비밀번호를 Argon2id(솔트 포함) 해시로 만든다.
pub fn hash_password(raw: &str) -> String {
    use argon2::{
        password_hash::{rand_core::OsRng, PasswordHasher, SaltString},
        Argon2,
    };
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(raw.as_bytes(), &salt)
        .expect("argon2 password hashing failed")
        .to_string()
}

/// Argon2 해시 또는 (구버전) SHA-256 해시를 모두 검증한다.
pub fn verify_password(stored: &str, raw: &str) -> bool {
    use argon2::{
        password_hash::{PasswordHash, PasswordVerifier},
        Argon2,
    };
    if stored.starts_with("$argon2") {
        PasswordHash::new(stored)
            .map(|p| Argon2::default().verify_password(raw.as_bytes(), &p).is_ok())
            .unwrap_or(false)
    } else {
        let calc = hash_secret(raw);
        let a = calc.as_bytes();
        let b = stored.as_bytes();
        a.len() == b.len() && a.iter().zip(b.iter()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
    }
}

impl Database {
    pub fn open(path: &str) -> Result<Self> {
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sites (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT NOT NULL UNIQUE,
                site_type TEXT NOT NULL,
                root_path TEXT NOT NULL,
                proxy_port INTEGER NOT NULL DEFAULT 0,
                php_version TEXT NOT NULL DEFAULT '',
                ssl_enabled INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'active',
                created_at TEXT NOT NULL,
                ftp_user TEXT NOT NULL DEFAULT '',
                ftp_pass TEXT NOT NULL DEFAULT '',
                db_name TEXT NOT NULL DEFAULT '',
                db_user TEXT NOT NULL DEFAULT '',
                db_pass TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS apps (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                language TEXT NOT NULL,
                work_dir TEXT NOT NULL,
                exec_cmd TEXT NOT NULL,
                port INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'stopped',
                description TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT NOT NULL,
                detail TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS alert_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                kind TEXT NOT NULL,
                title TEXT NOT NULL,
                message TEXT NOT NULL,
                channel TEXT NOT NULL,
                status TEXT NOT NULL,
                created_ts INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                issue_key TEXT NOT NULL DEFAULT '',
                repeat_count INTEGER NOT NULL DEFAULT 1,
                last_sent_at TEXT NOT NULL DEFAULT '',
                resolved_at TEXT NOT NULL DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_alert_logs_ts ON alert_logs(created_ts);
            CREATE TABLE IF NOT EXISTS forum_posts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                category TEXT NOT NULL,
                title TEXT NOT NULL,
                author TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                content TEXT NOT NULL,
                views INTEGER NOT NULL DEFAULT 0,
                likes INTEGER NOT NULL DEFAULT 0,
                is_pinned INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS forum_comments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                post_id INTEGER NOT NULL,
                author TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                content TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY(post_id) REFERENCES forum_posts(id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS login_guards (
                ip TEXT PRIMARY KEY,
                fails INTEGER NOT NULL DEFAULT 0,
                window_start INTEGER NOT NULL DEFAULT 0,
                locked_until INTEGER NOT NULL DEFAULT 0
            );
            ",
        )?;
        for col in ["ftp_user", "ftp_pass", "db_name", "db_user", "db_pass"] {
            let _ = conn.execute(
                &format!("ALTER TABLE sites ADD COLUMN {} TEXT NOT NULL DEFAULT ''", col),
                [],
            );
        }
        let _ = conn.execute(
            "ALTER TABLE apps ADD COLUMN description TEXT NOT NULL DEFAULT ''",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE alert_logs ADD COLUMN issue_key TEXT NOT NULL DEFAULT ''",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE alert_logs ADD COLUMN repeat_count INTEGER NOT NULL DEFAULT 1",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE alert_logs ADD COLUMN last_sent_at TEXT NOT NULL DEFAULT ''",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE alert_logs ADD COLUMN resolved_at TEXT NOT NULL DEFAULT ''",
            [],
        );
        let _ = conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_alert_logs_issue ON alert_logs(issue_key, resolved_at)",
            [],
        );
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub fn get_setting(&self, key: &str, default: &str) -> String {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT value FROM settings WHERE key = ?1",
            params![key],
            |r| r.get(0),
        )
        .unwrap_or_else(|_| default.to_string())
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn log_audit(&self, actor: &str, action: &str, target: &str, detail: &str) {
        let conn = self.conn.lock().unwrap();
        let now = OffsetDateTime::now_utc().format(&Rfc3339).unwrap_or_default();
        let _ = conn.execute(
            "INSERT INTO audit_logs (actor, action, target, detail, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![actor, action, target, detail, now],
        );
    }

    pub fn get_alert_retention_days(&self) -> i64 {
        let v: i64 = self.get_setting("alert_retention_days", "3").parse().unwrap_or(3);
        v.clamp(1, 90)
    }

    pub fn set_alert_retention_days(&self, days: i64) {
        let d = days.clamp(1, 90);
        let _ = self.set_setting("alert_retention_days", &d.to_string());
    }

    pub fn log_alert(&self, kind: &str, title: &str, message: &str, channel: &str, status: &str) {
        let days = self.get_alert_retention_days();
        let conn = self.conn.lock().unwrap();
        let dt = OffsetDateTime::now_utc();
        let ts = dt.unix_timestamp();
        let now = dt.format(&Rfc3339).unwrap_or_default();
        let _ = conn.execute(
            "INSERT INTO alert_logs (kind, title, message, channel, status, created_ts, created_at, issue_key, repeat_count, last_sent_at, resolved_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, '', 1, ?7, ?7)",
            params![kind, title, message, channel, status, ts, now],
        );
        let cutoff = ts.saturating_sub(days * 86400);
        let _ = conn.execute("DELETE FROM alert_logs WHERE created_ts < ?1 AND resolved_at != ''", params![cutoff]);
    }

    pub fn upsert_repeating_alert(
        &self,
        issue_key: &str,
        kind: &str,
        title: &str,
        message: &str,
        channel: &str,
        status: &str,
    ) -> i64 {
        let days = self.get_alert_retention_days();
        let conn = self.conn.lock().unwrap();
        let dt = OffsetDateTime::now_utc();
        let ts = dt.unix_timestamp();
        let now = dt.format(&Rfc3339).unwrap_or_default();
        let existing: Option<(i64, i64)> = conn
            .query_row(
                "SELECT id, repeat_count FROM alert_logs WHERE issue_key = ?1 AND resolved_at = '' ORDER BY id DESC LIMIT 1",
                params![issue_key],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .ok();
        if let Some((id, cnt)) = existing {
            let next = cnt + 1;
            let _ = conn.execute(
                "UPDATE alert_logs SET title = ?1, message = ?2, channel = ?3, status = ?4, repeat_count = ?5, last_sent_at = ?6 WHERE id = ?7",
                params![title, message, channel, status, next, now, id],
            );
            return next;
        }
        let _ = conn.execute(
            "INSERT INTO alert_logs (kind, title, message, channel, status, created_ts, created_at, issue_key, repeat_count, last_sent_at, resolved_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1, ?7, '')",
            params![kind, title, message, channel, status, ts, now, issue_key],
        );
        let cutoff = ts.saturating_sub(days * 86400);
        let _ = conn.execute("DELETE FROM alert_logs WHERE created_ts < ?1 AND resolved_at != ''", params![cutoff]);
        1
    }

    pub fn resolve_active_alert(&self, issue_key: &str) -> bool {
        let conn = self.conn.lock().unwrap();
        let now = OffsetDateTime::now_utc().format(&Rfc3339).unwrap_or_default();
        conn.execute(
            "UPDATE alert_logs SET resolved_at = ?1 WHERE issue_key = ?2 AND resolved_at = ''",
            params![now, issue_key],
        )
        .unwrap_or(0)
            > 0
    }

    pub fn load_active_alert_cooldowns(&self) -> Vec<(String, i64, i64)> {
        let conn = self.conn.lock().unwrap();
        let Ok(mut stmt) = conn.prepare(
            "SELECT issue_key, repeat_count, last_sent_at, created_ts FROM alert_logs WHERE resolved_at = '' AND issue_key != ''",
        ) else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map([], |r| {
            let key: String = r.get(0)?;
            let cnt: i64 = r.get(1)?;
            let last_str: String = r.get(2)?;
            let cts: i64 = r.get(3)?;
            let last_ts = OffsetDateTime::parse(&last_str, &Rfc3339)
                .map(|d| d.unix_timestamp())
                .unwrap_or(cts);
            Ok((key, cnt, last_ts))
        }) else {
            return Vec::new();
        };
        rows.flatten().collect()
    }

    pub fn list_alert_logs(&self, limit: i64) -> Result<Vec<AlertLogRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, kind, title, message, channel, status, created_ts, created_at, issue_key, repeat_count, last_sent_at, resolved_at FROM alert_logs ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit.clamp(1, 500)], |r| {
            Ok(AlertLogRecord {
                id: r.get(0)?,
                kind: r.get(1)?,
                title: r.get(2)?,
                message: r.get(3)?,
                channel: r.get(4)?,
                status: r.get(5)?,
                created_ts: r.get(6)?,
                created_at: r.get(7)?,
                issue_key: r.get(8).unwrap_or_default(),
                repeat_count: r.get(9).unwrap_or(1),
                last_sent_at: r.get(10).unwrap_or_default(),
                resolved_at: r.get(11).unwrap_or_default(),
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn purge_alert_logs_before_ts(&self, cutoff_ts: i64) -> usize {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM alert_logs WHERE created_ts < ?1", params![cutoff_ts]).unwrap_or(0)
    }

    pub fn list_audits(&self, limit: i64, offset: i64) -> Result<Vec<AuditRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, actor, action, target, detail, created_at FROM audit_logs ORDER BY id DESC LIMIT ?1 OFFSET ?2",
        )?;
        let rows = stmt.query_map(params![limit, offset], |r| {
            Ok(AuditRecord {
                id: r.get(0)?,
                actor: r.get(1)?,
                action: r.get(2)?,
                target: r.get(3)?,
                detail: r.get(4)?,
                created_at: r.get(5)?,
            })
        })?;
        rows.collect()
    }

    pub fn count_audits(&self) -> Result<i64> {
        let conn = self.conn.lock().unwrap();
        conn.query_row("SELECT COUNT(*) FROM audit_logs", [], |r| r.get(0))
    }

    pub fn list_sites(&self) -> Result<Vec<SiteRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, domain, site_type, root_path, proxy_port, php_version, ssl_enabled, status, created_at,
                    ftp_user, ftp_pass, db_name, db_user, db_pass
             FROM sites ORDER BY id DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(SiteRecord {
                id: r.get(0)?,
                domain: r.get(1)?,
                site_type: r.get(2)?,
                root_path: r.get(3)?,
                proxy_port: r.get(4)?,
                php_version: r.get(5)?,
                ssl_enabled: r.get::<_, i64>(6)? != 0,
                status: r.get(7)?,
                created_at: r.get(8)?,
                ftp_user: r.get(9)?,
                ftp_pass: r.get(10)?,
                db_name: r.get(11)?,
                db_user: r.get(12)?,
                db_pass: r.get(13)?,
            })
        })?;
        rows.collect()
    }

    pub fn get_site(&self, id: i64) -> Result<Option<SiteRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, domain, site_type, root_path, proxy_port, php_version, ssl_enabled, status, created_at,
                    ftp_user, ftp_pass, db_name, db_user, db_pass
             FROM sites WHERE id = ?1",
        )?;
        let mut rows = stmt.query_map(params![id], |r| {
            Ok(SiteRecord {
                id: r.get(0)?,
                domain: r.get(1)?,
                site_type: r.get(2)?,
                root_path: r.get(3)?,
                proxy_port: r.get(4)?,
                php_version: r.get(5)?,
                ssl_enabled: r.get::<_, i64>(6)? != 0,
                status: r.get(7)?,
                created_at: r.get(8)?,
                ftp_user: r.get(9)?,
                ftp_pass: r.get(10)?,
                db_name: r.get(11)?,
                db_user: r.get(12)?,
                db_pass: r.get(13)?,
            })
        })?;
        match rows.next() {
            Some(Ok(site)) => Ok(Some(site)),
            Some(Err(e)) => Err(e),
            None => Ok(None),
        }
    }

    pub fn update_site_credentials(
        &self,
        id: i64,
        ftp_user: &str,
        ftp_pass: &str,
        db_name: &str,
        db_user: &str,
        db_pass: &str,
    ) -> Result<usize> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE sites SET ftp_user = ?1, ftp_pass = ?2, db_name = ?3, db_user = ?4, db_pass = ?5 WHERE id = ?6",
            params![ftp_user, ftp_pass, db_name, db_user, db_pass, id],
        )
    }

    pub fn create_site(
        &self,
        domain: &str,
        site_type: &str,
        root_path: &str,
        proxy_port: i64,
        php_version: &str,
    ) -> Result<i64> {
        let conn = self.conn.lock().unwrap();
        let now = OffsetDateTime::now_utc().format(&Rfc3339).unwrap_or_default();
        conn.execute(
            "INSERT INTO sites (domain, site_type, root_path, proxy_port, php_version, ssl_enabled, status, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 0, 'active', ?6)",
            params![domain, site_type, root_path, proxy_port, php_version, now],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn update_db_pass_for_user(&self, db_user: &str, db_pass: &str) -> Result<usize> {
        let conn = self.conn.lock().unwrap();
        conn.execute("UPDATE sites SET db_pass = ?2 WHERE db_user = ?1", params![db_user, db_pass])
    }

    /// 실행 중에도 일관된 사본을 만든다 (백업용)
    pub fn vacuum_into(&self, path: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("VACUUM INTO ?1", params![path])?;
        Ok(())
    }

    pub fn update_site_php(&self, id: i64, php_version: &str) -> Result<usize> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE sites SET php_version = ?1 WHERE id = ?2",
            params![php_version, id],
        )
    }

    pub fn update_site_ssl(&self, id: i64, enabled: bool) -> Result<usize> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE sites SET ssl_enabled = ?1 WHERE id = ?2",
            params![if enabled { 1 } else { 0 }, id],
        )
    }

    pub fn delete_site(&self, id: i64) -> Result<usize> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM sites WHERE id = ?1", params![id])
    }

    pub fn list_apps(&self) -> Result<Vec<AppRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, name, language, work_dir, exec_cmd, port, status, description, created_at FROM apps ORDER BY id DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(AppRecord {
                id: r.get(0)?,
                name: r.get(1)?,
                language: r.get(2)?,
                work_dir: r.get(3)?,
                exec_cmd: r.get(4)?,
                port: r.get(5)?,
                status: r.get(6)?,
                description: r.get(7)?,
                created_at: r.get(8)?,
            })
        })?;
        rows.collect()
    }

    pub fn create_app(
        &self,
        name: &str,
        language: &str,
        work_dir: &str,
        exec_cmd: &str,
        port: i64,
        description: &str,
    ) -> Result<i64> {
        let conn = self.conn.lock().unwrap();
        let now = OffsetDateTime::now_utc().format(&Rfc3339).unwrap_or_default();
        conn.execute(
            "INSERT INTO apps (name, language, work_dir, exec_cmd, port, status, description, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 'stopped', ?6, ?7)",
            params![name, language, work_dir, exec_cmd, port, description, now],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn update_app_status(&self, id: i64, status: &str) -> Result<usize> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE apps SET status = ?1 WHERE id = ?2",
            params![status, id],
        )
    }

    pub fn delete_app(&self, id: i64) -> Result<usize> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM apps WHERE id = ?1", params![id])
    }

    pub fn seed_forum_if_empty(&self) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM forum_posts", [], |r| r.get(0))?;
        if count > 0 {
            return Ok(());
        }
        let now = OffsetDateTime::now_utc().format(&Rfc3339).unwrap_or_default();
        let admin_hash = hash_password(&uuid::Uuid::new_v4().to_string());
        conn.execute(
            "INSERT INTO forum_posts (category, title, author, password_hash, content, views, likes, is_pinned, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 42, 7, 1, ?6, ?6)",
            params![
                "notice",
                "CHost v0.1.0 공개 및 공식 포럼 오픈 안내",
                "CHost Team",
                admin_hash,
                "CHost는 Rust 단일 바이너리로 동작하는 초경량 한국형 서버 관리 패널입니다.\n\n주요 기능:\n1. 실시간 CPU/RAM/디스크 모니터링 및 80% 초과 경고\n2. /www/wwwroot 기반 도메인 추가 및 Nginx/SSL 자동화\n3. PHP 다중 버전(7.4~8.4) 원클릭 설치 및 사이트별 스위칭\n4. Rust/Python/Node.js/PHP 언어 프리셋 앱 프로세스 관리\n5. phpMyAdmin 없는 내장 멀티 DB 스튜디오 (SQLite / MariaDB)\n6. 안전한 로그 로테이션(copytruncate) 및 저장 공간 정리\n\n버그 제보나 기능 제안은 아래 포럼에 자유롭게 남겨주세요.",
                now
            ],
        )?;
        conn.execute(
            "INSERT INTO forum_posts (category, title, author, password_hash, content, views, likes, is_pinned, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 19, 3, 0, ?6, ?6)",
            params![
                "tip",
                "Ubuntu 22.04 / 24.04 환경에서 1줄 설치 후 초기 비밀번호 확인 방법",
                "1clickmake",
                admin_hash,
                "install.sh 스크립트 실행이 완료되면 /var/lib/chost/init_password.txt 파일에 초기 비밀번호가 자동 생성됩니다.\n\n로그인 후 보안 탭에서 2FA 및 접속 IP 제한을 설정하시는 것을 권장합니다.",
                now
            ],
        )?;
        Ok(())
    }

    pub fn list_forum_posts(&self, category: &str, query: &str) -> Result<Vec<ForumPost>> {
        let conn = self.conn.lock().unwrap();
        let mut sql = String::from(
            "SELECT p.id, p.category, p.title, p.author, p.content, p.views, p.likes, p.is_pinned,
                    (SELECT COUNT(*) FROM forum_comments c WHERE c.post_id = p.id) as comment_count,
                    p.created_at, p.updated_at
             FROM forum_posts p WHERE 1=1",
        );
        if !category.is_empty() && category != "all" {
            sql.push_str(" AND p.category = ?1");
        }
        if !query.is_empty() {
            if !category.is_empty() && category != "all" {
                sql.push_str(" AND (p.title LIKE ?2 OR p.content LIKE ?2)");
            } else {
                sql.push_str(" AND (p.title LIKE ?1 OR p.content LIKE ?1)");
            }
        }
        sql.push_str(" ORDER BY p.is_pinned DESC, p.id DESC");

        let mut stmt = conn.prepare(&sql)?;
        let like_q = format!("%{}%", query);
        let mapper = |r: &rusqlite::Row| {
            Ok(ForumPost {
                id: r.get(0)?,
                category: r.get(1)?,
                title: r.get(2)?,
                author: r.get(3)?,
                content: r.get(4)?,
                views: r.get(5)?,
                likes: r.get(6)?,
                is_pinned: r.get::<_, i64>(7)? != 0,
                comment_count: r.get(8)?,
                created_at: r.get(9)?,
                updated_at: r.get(10)?,
            })
        };

        if !category.is_empty() && category != "all" && !query.is_empty() {
            stmt.query_map(params![category, like_q], mapper)?.collect()
        } else if !category.is_empty() && category != "all" {
            stmt.query_map(params![category], mapper)?.collect()
        } else if !query.is_empty() {
            stmt.query_map(params![like_q], mapper)?.collect()
        } else {
            stmt.query_map([], mapper)?.collect()
        }
    }

    pub fn get_forum_post(&self, id: i64) -> Result<Option<(ForumPost, Vec<ForumComment>)>> {
        let conn = self.conn.lock().unwrap();
        let _ = conn.execute("UPDATE forum_posts SET views = views + 1 WHERE id = ?1", params![id]);
        let post_res = conn.query_row(
            "SELECT p.id, p.category, p.title, p.author, p.content, p.views, p.likes, p.is_pinned,
                    (SELECT COUNT(*) FROM forum_comments c WHERE c.post_id = p.id) as comment_count,
                    p.created_at, p.updated_at
             FROM forum_posts p WHERE p.id = ?1",
            params![id],
            |r| {
                Ok(ForumPost {
                    id: r.get(0)?,
                    category: r.get(1)?,
                    title: r.get(2)?,
                    author: r.get(3)?,
                    content: r.get(4)?,
                    views: r.get(5)?,
                    likes: r.get(6)?,
                    is_pinned: r.get::<_, i64>(7)? != 0,
                    comment_count: r.get(8)?,
                    created_at: r.get(9)?,
                    updated_at: r.get(10)?,
                })
            },
        );
        let post = match post_res {
            Ok(p) => p,
            Err(_) => return Ok(None),
        };
        let mut cstmt = conn.prepare(
            "SELECT id, post_id, author, content, created_at FROM forum_comments WHERE post_id = ?1 ORDER BY id ASC",
        )?;
        let comments = cstmt
            .query_map(params![id], |r| {
                Ok(ForumComment {
                    id: r.get(0)?,
                    post_id: r.get(1)?,
                    author: r.get(2)?,
                    content: r.get(3)?,
                    created_at: r.get(4)?,
                })
            })?
            .collect::<Result<Vec<_>>>()?;
        Ok(Some((post, comments)))
    }

    pub fn create_forum_post(
        &self,
        category: &str,
        title: &str,
        author: &str,
        password: &str,
        content: &str,
        is_pinned: bool,
    ) -> Result<i64> {
        let conn = self.conn.lock().unwrap();
        let now = OffsetDateTime::now_utc().format(&Rfc3339).unwrap_or_default();
        let pw_hash = hash_password(password);
        conn.execute(
            "INSERT INTO forum_posts (category, title, author, password_hash, content, views, likes, is_pinned, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 0, 0, ?6, ?7, ?7)",
            params![category, title, author, pw_hash, content, if is_pinned { 1 } else { 0 }, now],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn like_forum_post(&self, id: i64) -> Result<i64> {
        let conn = self.conn.lock().unwrap();
        conn.execute("UPDATE forum_posts SET likes = likes + 1 WHERE id = ?1", params![id])?;
        conn.query_row("SELECT likes FROM forum_posts WHERE id = ?1", params![id], |r| r.get(0))
    }

    pub fn delete_forum_post(&self, id: i64, password: &str, admin_pw: &str) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let stored: String = conn.query_row(
            "SELECT password_hash FROM forum_posts WHERE id = ?1",
            params![id],
            |r| r.get(0),
        )?;
        let admin_ok = !admin_pw.is_empty()
            && admin_pw.len() == password.len()
            && admin_pw.as_bytes().iter().zip(password.as_bytes()).fold(0u8, |a, (x, y)| a | (x ^ y)) == 0;
        if admin_ok || verify_password(&stored, password) {
            conn.execute("DELETE FROM forum_comments WHERE post_id = ?1", params![id])?;
            conn.execute("DELETE FROM forum_posts WHERE id = ?1", params![id])?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub fn create_forum_comment(
        &self,
        post_id: i64,
        author: &str,
        password: &str,
        content: &str,
    ) -> Result<i64> {
        let conn = self.conn.lock().unwrap();
        let now = OffsetDateTime::now_utc().format(&Rfc3339).unwrap_or_default();
        let pw_hash = hash_password(password);
        conn.execute(
            "INSERT INTO forum_comments (post_id, author, password_hash, content, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![post_id, author, pw_hash, content, now],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn get_login_guard(&self, ip: &str) -> (u32, i64, i64) {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT fails, window_start, locked_until FROM login_guards WHERE ip = ?1",
            params![ip],
            |r| Ok((r.get::<_, i64>(0)? as u32, r.get(1)?, r.get(2)?)),
        )
        .unwrap_or((0, 0, 0))
    }

    pub fn set_login_guard(&self, ip: &str, fails: u32, window_start: i64, locked_until: i64) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO login_guards (ip, fails, window_start, locked_until) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(ip) DO UPDATE SET fails = excluded.fails, window_start = excluded.window_start, locked_until = excluded.locked_until",
            params![ip, fails as i64, window_start, locked_until],
        )?;
        Ok(())
    }

    pub fn clear_login_guard(&self, ip: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM login_guards WHERE ip = ?1", params![ip])?;
        Ok(())
    }

    pub fn clear_all_login_guards(&self) -> Result<usize> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM login_guards", [])
    }

    pub fn recent_login_attack_summary(&self, now_ts: i64, exclude_ip: &str) -> (u32, Option<String>) {
        let conn = self.conn.lock().unwrap();
        let cutoff = now_ts.saturating_sub(3600);
        let Ok(mut stmt) = conn.prepare(
            "SELECT ip, fails FROM login_guards WHERE window_start >= ?1 AND fails > 0 ORDER BY fails DESC",
        ) else {
            return (0, None);
        };
        let Ok(rows) = stmt.query_map(params![cutoff], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?.max(0) as u32))
        }) else {
            return (0, None);
        };
        let mut total: u32 = 0;
        let mut top_ip: Option<String> = None;
        for (ip, f) in rows.flatten() {
            total = total.saturating_add(f);
            if top_ip.is_none() && ip != exclude_ip && !ip.is_empty() && ip != "127.0.0.1" && ip != "::1" {
                top_ip = Some(ip);
            }
        }
        (total, top_ip)
    }

    pub fn list_temp_bans(&self) -> Vec<TempBanRecord> {
        let raw = self.get_setting("security_temp_bans", "[]");
        serde_json::from_str(&raw).unwrap_or_default()
    }

    pub fn is_ip_temp_banned(&self, ip: &str, now_ts: i64) -> Option<i64> {
        self.list_temp_bans()
            .into_iter()
            .find(|b| b.ip == ip && b.expires_ts > now_ts)
            .map(|b| b.expires_ts - now_ts)
    }

    pub fn add_temp_ban(&self, ip: &str, now_ts: i64, duration_secs: i64) -> i64 {
        let mut list = self.list_temp_bans();
        list.retain(|b| b.ip != ip && b.expires_ts > now_ts);
        let exp = now_ts.saturating_add(duration_secs);
        list.push(TempBanRecord {
            ip: ip.to_string(),
            expires_ts: exp,
            created_ts: now_ts,
        });
        if let Ok(s) = serde_json::to_string(&list) {
            let _ = self.set_setting("security_temp_bans", &s);
        }
        exp
    }

    pub fn take_expired_temp_bans(&self, now_ts: i64) -> Vec<String> {
        let list = self.list_temp_bans();
        let mut expired = Vec::new();
        let mut active = Vec::new();
        for b in list {
            if b.expires_ts <= now_ts {
                expired.push(b.ip);
            } else {
                active.push(b);
            }
        }
        if !expired.is_empty() {
            if let Ok(s) = serde_json::to_string(&active) {
                let _ = self.set_setting("security_temp_bans", &s);
            }
        }
        expired
    }
}

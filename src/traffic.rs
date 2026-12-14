use axum::{
    extract::{ConnectInfo, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
    Json,
};
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, VecDeque},
    fs,
    net::SocketAddr,
    path::Path as FsPath,
    process::Command,
    sync::Arc,
};
use sysinfo::{Disks, System};
use time::OffsetDateTime;
use walkdir::WalkDir;

use crate::{db::Database, engine, ops, pro, AppState};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tier {
    Red = 1,
    Orange = 2,
    Yellow = 3,
    Blue = 4,
    Green = 5,
}

impl Tier {
    #[allow(dead_code)]
    pub fn as_str(self) -> &'static str {
        match self {
            Tier::Green => "green",
            Tier::Blue => "blue",
            Tier::Yellow => "yellow",
            Tier::Orange => "orange",
            Tier::Red => "red",
        }
    }

    pub fn from_total_score(score: i32) -> Self {
        if score >= 90 {
            Tier::Green
        } else if score >= 80 {
            Tier::Blue
        } else if score >= 65 {
            Tier::Yellow
        } else if score >= 50 {
            Tier::Orange
        } else {
            Tier::Red
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct TrafficAction {
    pub kind: String,       // "api" | "tab" | "inline_push" | "inline_update"
    pub action_id: String,  // e.g. "enable_ufw", "clean_logs", "renew_ssl", ...
    pub label_key: String,  // i18n key
    pub label_fallback: String,
    #[serde(default)]
    pub target: String,     // domain / app / ip / tab id
    #[serde(default)]
    pub extra: String,      // human size or sub-target
}

#[derive(Debug, Clone, Serialize)]
pub struct TrafficItem {
    pub id: String,
    pub name_key: String,
    pub name_fallback: String,
    pub score: i32,
    pub max_score: i32,
    pub tier: Tier,
    pub is_dynamic_issue: bool,
    pub reason_key: String,
    pub reason_fallback: String,
    #[serde(default)]
    pub reason_param: String,
    pub action: Option<TrafficAction>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TrafficEval {
    pub score: i32,
    pub score_tier: Tier,
    pub worst_item_tier: Tier,
    pub final_tier: Tier,
    pub alerts_all_off: bool,
    pub has_dynamic_issue: bool,
    pub snooze_until: i64,
    pub snooze_remaining_sec: i64,
    pub items: Vec<TrafficItem>,
}

#[derive(Debug, Clone)]
pub struct SiteProbeSnapshot {
    pub name: String,
    pub kind: String, // "site" | "app" | "core"
    pub streak_fails: u32,
    pub service_down: bool,
    pub recently_restarted: bool,
    pub diagnose_hint: String,
}

#[derive(Debug, Clone)]
pub struct TrafficInputs {
    pub targets: Vec<SiteProbeSnapshot>,
    pub disk_pct: f64,
    pub cleanable_log_bytes: u64,
    pub logs_cleaned_recently: bool,
    pub cpu_overload_5m: bool,
    pub cpu_critical_10m: bool,
    pub top_processes: Vec<(String, f32, u64)>, // (name, cpu%, mem_mb)
    pub min_ssl_domain: Option<(String, i64)>,  // None => no SSL sites (N/A)
    pub ssl_probe_failed_domains: Vec<String>,
    pub ufw_active: bool,
    pub has_2fa_or_whitelist: bool,
    pub login_fails_1h: u32,
    pub top_attacker_ip: Option<String>,
    pub backup_enabled: bool,
    pub backup_last_failed: bool,
    pub backup_last_error: String,
    pub alerts_any_on: bool,
    pub update_available: bool,
    pub latest_version: String,
    pub snooze_until: i64,
    pub now_ts: i64,
}

pub struct TrafficRuntime {
    pub cpu_ram_ring: VecDeque<(f32, f32)>,
    pub site_fail_streak: HashMap<String, u32>,
    pub ssl_cache: (i64, HashMap<String, Option<i64>>),
    pub ssl_probe_failed: HashMap<String, i64>,
    pub ufw_cache: (i64, bool),
    pub version_cache: (i64, String, bool),
    pub recent_restarts: HashMap<String, i64>,
    pub recent_log_clean_ts: i64,
    pub alert_cooldowns: HashMap<String, (Tier, i64, i64)>, // key -> (tier, last_sent_ts, repeat_count)
}

impl TrafficRuntime {
    pub fn new(db: &Database) -> Self {
        let mut alert_cooldowns = HashMap::new();
        for (k, cnt, last_ts) in db.load_active_alert_cooldowns() {
            alert_cooldowns.insert(k, (Tier::Orange, last_ts, cnt));
        }
        Self {
            cpu_ram_ring: VecDeque::with_capacity(10),
            site_fail_streak: HashMap::new(),
            ssl_cache: (0, HashMap::new()),
            ssl_probe_failed: HashMap::new(),
            ufw_cache: (0, false),
            version_cache: (0, env!("CARGO_PKG_VERSION").to_string(), false),
            recent_restarts: HashMap::new(),
            recent_log_clean_ts: 0,
            alert_cooldowns,
        }
    }
}

fn human_bytes(b: u64) -> String {
    if b >= 1_073_741_824 {
        format!("{:.1}GB", b as f64 / 1_073_741_824.0)
    } else if b >= 1_048_576 {
        format!("{:.0}MB", b as f64 / 1_048_576.0)
    } else if b >= 1024 {
        format!("{:.0}KB", b as f64 / 1024.0)
    } else {
        format!("{}B", b)
    }
}

/// 3자 회의(아사미야 · 하이디 · 아이) 확정 판정 공식
/// 합계: 20 + 15 + 10 + 15 + 12 + 10(5+5) + 8 + 7 + 3 = 100점
/// 최종 등급 = min(총점 구간 등급, 9개 항목 중 최악 등급)
pub fn evaluate_traffic_light(inp: &TrafficInputs) -> TrafficEval {
    let mut items = Vec::with_capacity(9);

    // 1. 사이트 & 핵심 서비스 생존 (20점)
    let total_t = inp.targets.len();
    let down_list: Vec<&SiteProbeSnapshot> = inp
        .targets
        .iter()
        .filter(|t| t.service_down || t.streak_fails >= 3)
        .collect();
    let warn_list: Vec<&SiteProbeSnapshot> = inp
        .targets
        .iter()
        .filter(|t| !t.service_down && (1..3).contains(&t.streak_fails))
        .collect();

    let item_sites = if !down_list.is_empty() {
        let first = down_list[0];
        let ratio = down_list.len() as f64 / (total_t.max(1) as f64);
        let sc = (10.0 - (ratio * 10.0).round() as i32 as f64).max(0.0) as i32;
        let (reason_key, reason_fb, action) = if first.recently_restarted && !first.diagnose_hint.is_empty() {
            (
                "tl_sites_crash_diag",
                format!("💡 '{}' 재시작 후 다시 멈춤: {}", first.name, first.diagnose_hint),
                TrafficAction {
                    kind: "tab".into(),
                    action_id: if first.kind == "app" { "open_apps".into() } else { "open_sites".into() },
                    label_key: "tl_btn_view_err".into(),
                    label_fallback: "📄 오류 부분 보기".into(),
                    target: if first.kind == "app" { "apps".into() } else { "sites".into() },
                    extra: first.name.clone(),
                },
            )
        } else {
            (
                "tl_sites_down",
                if down_list.len() > 1 {
                    format!("'{}' 외 {}개 서비스가 멈춰 있어요", first.name, down_list.len() - 1)
                } else {
                    format!("'{}' 서비스가 멈춰 있어요", first.name)
                },
                TrafficAction {
                    kind: "api".into(),
                    action_id: "restart_service".into(),
                    label_key: "tl_btn_restart_svc".into(),
                    label_fallback: "▶️ 다시 켜기".into(),
                    target: format!("{}:{}", first.kind, first.name),
                    extra: String::new(),
                },
            )
        };
        TrafficItem {
            id: "sites".into(),
            name_key: "tl_name_sites".into(),
            name_fallback: "사이트 · 서비스".into(),
            score: sc,
            max_score: 20,
            tier: Tier::Red,
            is_dynamic_issue: true,
            reason_key: reason_key.into(),
            reason_fallback: reason_fb,
            reason_param: first.name.clone(),
            action: Some(action),
        }
    } else if !warn_list.is_empty() {
        let first = warn_list[0];
        TrafficItem {
            id: "sites".into(),
            name_key: "tl_name_sites".into(),
            name_fallback: "사이트 · 서비스".into(),
            score: 10,
            max_score: 20,
            tier: Tier::Orange,
            is_dynamic_issue: true,
            reason_key: "tl_sites_slow".into(),
            reason_fallback: format!("'{}' 응답이 간헐적으로 지연·실패하고 있어요", first.name),
            reason_param: first.name.clone(),
            action: Some(TrafficAction {
                kind: "api".into(),
                action_id: "restart_service".into(),
                label_key: "tl_btn_restart_svc".into(),
                label_fallback: "▶️ 다시 켜기".into(),
                target: format!("{}:{}", first.kind, first.name),
                extra: String::new(),
            }),
        }
    } else {
        TrafficItem {
            id: "sites".into(),
            name_key: "tl_name_sites".into(),
            name_fallback: "사이트 · 서비스".into(),
            score: 20,
            max_score: 20,
            tier: Tier::Green,
            is_dynamic_issue: false,
            reason_key: "tl_sites_ok".into(),
            reason_fallback: "모든 사이트와 서비스가 정상 실행 중이에요".into(),
            reason_param: String::new(),
            action: None,
        }
    };
    items.push(item_sites);

    // 2. 디스크 여유 공간 (15점) — <75% 15(🟢), 75~79% 10(🔵), 80~89% 5(🟠), >=90% 0(🔴)
    let can_clean_logs = !inp.logs_cleaned_recently && inp.cleanable_log_bytes >= 5 * 1024 * 1024;
    let disk_action = if can_clean_logs {
        let h = human_bytes(inp.cleanable_log_bytes);
        TrafficAction {
            kind: "api".into(),
            action_id: "clean_logs".into(),
            label_key: "tl_btn_clean_logs".into(),
            label_fallback: format!("🧹 로그 비우기 ({} 확보)", h),
            target: String::new(),
            extra: h,
        }
    } else {
        TrafficAction {
            kind: "tab".into(),
            action_id: "open_storage".into(),
            label_key: "tl_btn_find_large".into(),
            label_fallback: "🔍 큰 파일 찾아 지우기".into(),
            target: "storage".into(),
            extra: String::new(),
        }
    };
    let item_disk = if inp.disk_pct >= 90.0 {
        TrafficItem {
            id: "disk".into(),
            name_key: "tl_name_disk".into(),
            name_fallback: "디스크 용량".into(),
            score: 0,
            max_score: 15,
            tier: Tier::Red,
            is_dynamic_issue: true,
            reason_key: "tl_disk_red".into(),
            reason_fallback: format!("디스크가 {:.1}% 차서 곧 서버 쓰기가 멈출 수 있어요", inp.disk_pct),
            reason_param: format!("{:.1}%", inp.disk_pct),
            action: Some(disk_action),
        }
    } else if inp.disk_pct >= 80.0 {
        TrafficItem {
            id: "disk".into(),
            name_key: "tl_name_disk".into(),
            name_fallback: "디스크 용량".into(),
            score: 5,
            max_score: 15,
            tier: Tier::Orange,
            is_dynamic_issue: true,
            reason_key: "tl_disk_orange".into(),
            reason_fallback: format!("디스크 {:.1}% 사용 중 — 미리 비워두면 안전해요", inp.disk_pct),
            reason_param: format!("{:.1}%", inp.disk_pct),
            action: Some(disk_action),
        }
    } else if inp.disk_pct >= 75.0 {
        TrafficItem {
            id: "disk".into(),
            name_key: "tl_name_disk".into(),
            name_fallback: "디스크 용량".into(),
            score: 10,
            max_score: 15,
            tier: Tier::Blue,
            is_dynamic_issue: false,
            reason_key: "tl_disk_blue".into(),
            reason_fallback: format!("디스크 {:.1}% 사용 중 (여유 양호)", inp.disk_pct),
            reason_param: format!("{:.1}%", inp.disk_pct),
            action: Some(disk_action),
        }
    } else {
        TrafficItem {
            id: "disk".into(),
            name_key: "tl_name_disk".into(),
            name_fallback: "디스크 용량".into(),
            score: 15,
            max_score: 15,
            tier: Tier::Green,
            is_dynamic_issue: false,
            reason_key: "tl_disk_ok".into(),
            reason_fallback: format!("디스크 {:.1}% 사용 중 (여유 충분)", inp.disk_pct),
            reason_param: format!("{:.1}%", inp.disk_pct),
            action: None,
        }
    };
    items.push(item_disk);

    // 3. CPU · RAM 지속 부하 (10점)
    let item_cpu = if inp.cpu_critical_10m || inp.cpu_overload_5m {
        let is_red = inp.cpu_critical_10m;
        let top_desc = if inp.top_processes.is_empty() {
            "시스템 전체 부하".to_string()
        } else {
            inp.top_processes
                .iter()
                .take(3)
                .map(|(n, c, m)| format!("{}({:.0}%/{}MB)", n, c, m))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let top_name = inp
            .top_processes
            .first()
            .map(|x| x.0.to_lowercase())
            .unwrap_or_default();
        let action = if top_name.contains("nginx") || top_name.contains("php-fpm") || top_name.contains("apache") {
            TrafficAction {
                kind: "api".into(),
                action_id: "reload_web".into(),
                label_key: "tl_btn_reload_web".into(),
                label_fallback: "🔄 웹·PHP 새로고침".into(),
                target: String::new(),
                extra: String::new(),
            }
        } else if top_name.contains("mysql") || top_name.contains("mariadb") || top_name.contains("postgres") {
            TrafficAction {
                kind: "tab".into(),
                action_id: "open_db".into(),
                label_key: "tl_btn_check_db".into(),
                label_fallback: "🗄️ DB 상태 확인".into(),
                target: "db".into(),
                extra: String::new(),
            }
        } else {
            TrafficAction {
                kind: "tab".into(),
                action_id: "open_apps".into(),
                label_key: "tl_btn_check_apps".into(),
                label_fallback: "⚙️ 앱 부하 확인".into(),
                target: "apps".into(),
                extra: String::new(),
            }
        };
        TrafficItem {
            id: "cpu_ram".into(),
            name_key: "tl_name_cpu".into(),
            name_fallback: "CPU · 메모리".into(),
            score: if is_red { 0 } else { 4 },
            max_score: 10,
            tier: if is_red { Tier::Red } else { Tier::Orange },
            is_dynamic_issue: true,
            reason_key: if is_red { "tl_cpu_red".into() } else { "tl_cpu_orange".into() },
            reason_fallback: format!("과부하 지속 중 — 주범: {}", top_desc),
            reason_param: top_desc,
            action: Some(action),
        }
    } else {
        TrafficItem {
            id: "cpu_ram".into(),
            name_key: "tl_name_cpu".into(),
            name_fallback: "CPU · 메모리".into(),
            score: 10,
            max_score: 10,
            tier: Tier::Green,
            is_dynamic_issue: false,
            reason_key: "tl_cpu_ok".into(),
            reason_fallback: "CPU·메모리 부하가 안정적이에요".into(),
            reason_param: String::new(),
            action: None,
        }
    };
    items.push(item_cpu);

    // 4. SSL 인증서 수명 (15점)
    let item_ssl = match &inp.min_ssl_domain {
        None => TrafficItem {
            id: "ssl".into(),
            name_key: "tl_name_ssl".into(),
            name_fallback: "SSL 보안인증서".into(),
            score: 15,
            max_score: 15,
            tier: Tier::Green,
            is_dynamic_issue: false,
            reason_key: "tl_ssl_na".into(),
            reason_fallback: "활성 SSL 도메인 없음 (해당 없음)".into(),
            reason_param: String::new(),
            action: None,
        },
        Some((dom, days)) => {
            let probe_failed = inp.ssl_probe_failed_domains.iter().any(|d| d == dom);
            let renew_action = if probe_failed {
                TrafficAction {
                    kind: "tab".into(),
                    action_id: "open_sites".into(),
                    label_key: "tl_btn_check_dns".into(),
                    label_fallback: "🌐 도메인 연결 확인".into(),
                    target: "sites".into(),
                    extra: dom.clone(),
                }
            } else {
                TrafficAction {
                    kind: "api".into(),
                    action_id: "renew_ssl".into(),
                    label_key: "tl_btn_renew_ssl".into(),
                    label_fallback: "🔄 SSL 자동 연장".into(),
                    target: dom.clone(),
                    extra: String::new(),
                }
            };
            if *days <= 3 {
                let fb = if probe_failed {
                    format!("{} 인증서 만료 임박({}일) — 도메인이 아직 이 서버와 연결되지 않았어요", dom, days)
                } else {
                    format!("{} 보안인증서가 {}일 내 만료돼요 — 지금 연장하세요", dom, days.max(&0))
                };
                TrafficItem {
                    id: "ssl".into(),
                    name_key: "tl_name_ssl".into(),
                    name_fallback: "SSL 보안인증서".into(),
                    score: 0,
                    max_score: 15,
                    tier: Tier::Red,
                    is_dynamic_issue: true,
                    reason_key: if probe_failed { "tl_ssl_dns_fail".into() } else { "tl_ssl_red".into() },
                    reason_fallback: fb,
                    reason_param: format!("{} ({}d)", dom, days),
                    action: Some(renew_action),
                }
            } else if *days <= 14 {
                let fb = if probe_failed {
                    format!("{} 만료 {}일 전 — 도메인이 아직 이 서버와 연결되지 않았어요", dom, days)
                } else {
                    format!("{} 보안인증서 만료가 {}일 남았어요", dom, days)
                };
                TrafficItem {
                    id: "ssl".into(),
                    name_key: "tl_name_ssl".into(),
                    name_fallback: "SSL 보안인증서".into(),
                    score: 5,
                    max_score: 15,
                    tier: Tier::Orange,
                    is_dynamic_issue: true,
                    reason_key: if probe_failed { "tl_ssl_dns_fail".into() } else { "tl_ssl_orange".into() },
                    reason_fallback: fb,
                    reason_param: format!("{} ({}d)", dom, days),
                    action: Some(renew_action),
                }
            } else if *days <= 30 {
                TrafficItem {
                    id: "ssl".into(),
                    name_key: "tl_name_ssl".into(),
                    name_fallback: "SSL 보안인증서".into(),
                    score: 11,
                    max_score: 15,
                    tier: Tier::Blue,
                    is_dynamic_issue: false,
                    reason_key: "tl_ssl_blue".into(),
                    reason_fallback: format!("{} 인증서 만료 {}일 남음 (자동 갱신 대기)", dom, days),
                    reason_param: format!("{} ({}d)", dom, days),
                    action: Some(renew_action),
                }
            } else {
                TrafficItem {
                    id: "ssl".into(),
                    name_key: "tl_name_ssl".into(),
                    name_fallback: "SSL 보안인증서".into(),
                    score: 15,
                    max_score: 15,
                    tier: Tier::Green,
                    is_dynamic_issue: false,
                    reason_key: "tl_ssl_ok".into(),
                    reason_fallback: format!("모든 SSL 인증서 유효 ({}일 남음)", days),
                    reason_param: format!("{}d", days),
                    action: None,
                }
            }
        }
    };
    items.push(item_ssl);

    // 5. 방화벽 UFW (12점)
    let item_ufw = if inp.ufw_active {
        TrafficItem {
            id: "ufw".into(),
            name_key: "tl_name_ufw".into(),
            name_fallback: "방화벽 (UFW)".into(),
            score: 12,
            max_score: 12,
            tier: Tier::Green,
            is_dynamic_issue: false,
            reason_key: "tl_ufw_ok".into(),
            reason_fallback: "필수 포트만 열리고 방화벽이 켜져 있어요".into(),
            reason_param: String::new(),
            action: None,
        }
    } else {
        TrafficItem {
            id: "ufw".into(),
            name_key: "tl_name_ufw".into(),
            name_fallback: "방화벽 (UFW)".into(),
            score: 0,
            max_score: 12,
            tier: Tier::Yellow,
            is_dynamic_issue: false,
            reason_key: "tl_ufw_off".into(),
            reason_fallback: "방화벽이 꺼져 있어 외부 포트 공격에 노출돼 있어요".into(),
            reason_param: String::new(),
            action: Some(TrafficAction {
                kind: "api".into(),
                action_id: "enable_ufw".into(),
                label_key: "tl_btn_enable_ufw".into(),
                label_fallback: "🛡️ 방화벽 켜기".into(),
                target: String::new(),
                extra: String::new(),
            }),
        }
    };
    items.push(item_ufw);

    // 6. 관리자 보호 & 로그인 방어 (10점 = 정적 5점 + 동적 5점)
    let static_pts = if inp.has_2fa_or_whitelist { 5 } else { 0 };
    let (dyn_pts, dyn_tier, is_dyn_attack) = if inp.login_fails_1h >= 10 {
        (0, Tier::Red, true)
    } else if inp.login_fails_1h >= 5 {
        (2, Tier::Orange, true)
    } else {
        (5, Tier::Green, false)
    };
    let auth_tier = if is_dyn_attack {
        dyn_tier
    } else if static_pts == 0 {
        Tier::Blue
    } else {
        Tier::Green
    };
    // 동적 공격 조치 버튼 > 정적 2FA 설정 버튼 우선순위 + UFW OFF 자동 분기 + 내 IP 제외
    let (auth_reason_key, auth_reason_fb, auth_action) = if is_dyn_attack {
        if let Some(att_ip) = &inp.top_attacker_ip {
            let act = if !inp.ufw_active {
                TrafficAction {
                    kind: "api".into(),
                    action_id: "enable_ufw_and_ban_ip".into(),
                    label_key: "tl_btn_ufw_and_ban".into(),
                    label_fallback: "🛡️ 방화벽 켜고 IP 차단".into(),
                    target: att_ip.clone(),
                    extra: String::new(),
                }
            } else {
                TrafficAction {
                    kind: "api".into(),
                    action_id: "ban_attacker_ip".into(),
                    label_key: "tl_btn_ban_ip".into(),
                    label_fallback: "🚫 공격 IP 24시간 차단".into(),
                    target: att_ip.clone(),
                    extra: String::new(),
                }
            };
            (
                "tl_auth_attack_ip",
                format!("최근 1시간 로그인 실패 {}회 감지 (공격 의심 IP: {})", inp.login_fails_1h, att_ip),
                Some(act),
            )
        } else {
            (
                "tl_auth_attack_self",
                format!("최근 1시간 내 본인 IP에서 로그인 실패 {}회가 있었어요", inp.login_fails_1h),
                if static_pts == 0 {
                    Some(TrafficAction {
                        kind: "tab".into(),
                        action_id: "open_2fa".into(),
                        label_key: "tl_btn_open_2fa".into(),
                        label_fallback: "🔐 2FA 설정".into(),
                        target: "settings:tfa-state".into(),
                        extra: String::new(),
                    })
                } else {
                    None
                },
            )
        }
    } else if static_pts == 0 {
        (
            "tl_auth_no_2fa",
            "2FA(OTP) 또는 IP 화이트리스트를 켜면 계정이 훨씬 안전해져요".to_string(),
            Some(TrafficAction {
                kind: "tab".into(),
                action_id: "open_2fa".into(),
                label_key: "tl_btn_open_2fa".into(),
                label_fallback: "🔐 2FA 설정".into(),
                target: "settings:tfa-state".into(),
                extra: String::new(),
            }),
        )
    } else {
        (
            "tl_auth_ok",
            "추가 인증 보호가 켜져 있고 로그인 공격도 없어요".to_string(),
            None,
        )
    };
    items.push(TrafficItem {
        id: "auth_defense".into(),
        name_key: "tl_name_auth".into(),
        name_fallback: "관리자 로그인 보호".into(),
        score: static_pts + dyn_pts,
        max_score: 10,
        tier: auth_tier,
        is_dynamic_issue: is_dyn_attack,
        reason_key: auth_reason_key.into(),
        reason_fallback: auth_reason_fb,
        reason_param: inp.top_attacker_ip.clone().unwrap_or_default(),
        action: auth_action,
    });

    // 7. 예약 백업 (8점) — 동적 실패(🔴) > 정적 OFF(🟡) + 디스크 85% 가드
    let disk_too_full_for_bk = inp.disk_pct >= 85.0
        || inp.backup_last_error.to_lowercase().contains("no space")
        || inp.backup_last_error.to_lowercase().contains("enospc");
    let item_backup = if inp.backup_last_failed {
        let act = if disk_too_full_for_bk {
            TrafficAction {
                kind: "api".into(),
                action_id: "clean_logs".into(),
                label_key: "tl_btn_clean_first".into(),
                label_fallback: "🧹 용량 먼저 비우기".into(),
                target: String::new(),
                extra: String::new(),
            }
        } else {
            TrafficAction {
                kind: "api".into(),
                action_id: "retry_backup".into(),
                label_key: "tl_btn_retry_backup".into(),
                label_fallback: "🔁 백업 다시 실행".into(),
                target: String::new(),
                extra: String::new(),
            }
        };
        TrafficItem {
            id: "backup".into(),
            name_key: "tl_name_backup".into(),
            name_fallback: "예약 자동 백업".into(),
            score: 0,
            max_score: 8,
            tier: Tier::Red,
            is_dynamic_issue: true,
            reason_key: if disk_too_full_for_bk { "tl_bk_fail_space".into() } else { "tl_bk_fail".into() },
            reason_fallback: if disk_too_full_for_bk {
                "디스크 공간이 부족해 최근 백업이 실패했어요".into()
            } else {
                "최근 예약 백업 실행 중 오류가 발생했어요".into()
            },
            reason_param: String::new(),
            action: Some(act),
        }
    } else if !inp.backup_enabled {
        let act = if inp.disk_pct >= 85.0 {
            TrafficAction {
                kind: "api".into(),
                action_id: "clean_logs".into(),
                label_key: "tl_btn_clean_first".into(),
                label_fallback: "🧹 용량 먼저 비우기".into(),
                target: String::new(),
                extra: String::new(),
            }
        } else {
            TrafficAction {
                kind: "api".into(),
                action_id: "enable_default_backup".into(),
                label_key: "tl_btn_enable_bk".into(),
                label_fallback: "💾 기본 자동 백업 켜기".into(),
                target: String::new(),
                extra: String::new(),
            }
        };
        TrafficItem {
            id: "backup".into(),
            name_key: "tl_name_backup".into(),
            name_fallback: "예약 자동 백업".into(),
            score: 0,
            max_score: 8,
            tier: Tier::Yellow,
            is_dynamic_issue: false,
            reason_key: if inp.disk_pct >= 85.0 { "tl_bk_off_space".into() } else { "tl_bk_off".into() },
            reason_fallback: if inp.disk_pct >= 85.0 {
                "자동 백업 꺼짐 — 디스크 85% 이상이라 용량 정리가 먼저 필요해요".into()
            } else {
                "예약 백업이 꺼져 있어 데이터 유실 시 복구가 어려워요".into()
            },
            reason_param: String::new(),
            action: Some(act),
        }
    } else {
        TrafficItem {
            id: "backup".into(),
            name_key: "tl_name_backup".into(),
            name_fallback: "예약 자동 백업".into(),
            score: 8,
            max_score: 8,
            tier: Tier::Green,
            is_dynamic_issue: false,
            reason_key: "tl_bk_ok".into(),
            reason_fallback: "매일 자동 백업이 정상 작동 중이에요".into(),
            reason_param: String::new(),
            action: None,
        }
    };
    items.push(item_backup);

    // 8. 외부 알림 채널 (7점)
    let item_alerts = if inp.alerts_any_on {
        TrafficItem {
            id: "alerts".into(),
            name_key: "tl_name_alerts".into(),
            name_fallback: "외부 알림 채널".into(),
            score: 7,
            max_score: 7,
            tier: Tier::Green,
            is_dynamic_issue: false,
            reason_key: "tl_alerts_ok".into(),
            reason_fallback: "장애 알림 수신 채널이 연결되어 있어요".into(),
            reason_param: String::new(),
            action: None,
        }
    } else {
        TrafficItem {
            id: "alerts".into(),
            name_key: "tl_name_alerts".into(),
            name_fallback: "외부 알림 채널".into(),
            score: 0,
            max_score: 7,
            tier: Tier::Yellow,
            is_dynamic_issue: false,
            reason_key: "tl_alerts_off".into(),
            reason_fallback: "알림이 꺼져 있어 서버에 문제가 생겨도 밖에서 알 수 없어요".into(),
            reason_param: String::new(),
            action: Some(TrafficAction {
                kind: "inline_push".into(), // 프론트에서 HTTPS면 푸시 1클릭 켜기, HTTP면 알림센터 이동으로 자동 분기
                action_id: "enable_alert_channel".into(),
                label_key: "tl_btn_enable_push".into(),
                label_fallback: "📲 푸시 1클릭 켜기".into(),
                target: "alerts".into(),
                extra: String::new(),
            }),
        }
    };
    items.push(item_alerts);

    // 9. 패널 최신 버전 (3점)
    let item_ver = if inp.update_available {
        TrafficItem {
            id: "version".into(),
            name_key: "tl_name_version".into(),
            name_fallback: "패널 최신 버전".into(),
            score: 0,
            max_score: 3,
            tier: Tier::Blue,
            is_dynamic_issue: false,
            reason_key: "tl_ver_old".into(),
            reason_fallback: format!("새 버전(v{})이 출시되었어요", inp.latest_version),
            reason_param: inp.latest_version.clone(),
            action: Some(TrafficAction {
                kind: "inline_update".into(),
                action_id: "update_panel".into(),
                label_key: "tl_btn_update_panel".into(),
                label_fallback: "⬆️ 원클릭 업데이트".into(),
                target: String::new(),
                extra: inp.latest_version.clone(),
            }),
        }
    } else {
        TrafficItem {
            id: "version".into(),
            name_key: "tl_name_version".into(),
            name_fallback: "패널 최신 버전".into(),
            score: 3,
            max_score: 3,
            tier: Tier::Green,
            is_dynamic_issue: false,
            reason_key: "tl_ver_ok".into(),
            reason_fallback: "최신 버전을 사용 중이에요".into(),
            reason_param: String::new(),
            action: None,
        }
    };
    items.push(item_ver);

    let total_score: i32 = items.iter().map(|i| i.score).sum();
    let score_tier = Tier::from_total_score(total_score);
    let worst_item_tier = items.iter().map(|i| i.tier).min().unwrap_or(Tier::Green);
    let final_tier = score_tier.min(worst_item_tier);
    let has_dynamic_issue = items.iter().any(|i| i.is_dynamic_issue);
    let snooze_rem = (inp.snooze_until - inp.now_ts).max(0);

    TrafficEval {
        score: total_score,
        score_tier,
        worst_item_tier,
        final_tier,
        alerts_all_off: !inp.alerts_any_on,
        has_dynamic_issue,
        snooze_until: if snooze_rem > 0 { inp.snooze_until } else { 0 },
        snooze_remaining_sec: snooze_rem,
        items,
    }
}

fn estimate_cleanable_logs_bytes(days: u64) -> u64 {
    if !cfg!(unix) {
        return 0;
    }
    let cutoff = std::time::SystemTime::now()
        .checked_sub(std::time::Duration::from_secs(days * 86400))
        .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
    let mut bytes = 0u64;
    for root in ["/var/log", "/www/wwwlogs", "/tmp"] {
        if !FsPath::new(root).exists() {
            continue;
        }
        for entry in WalkDir::new(root).max_depth(3).into_iter().flatten() {
            if !entry.file_type().is_file() {
                continue;
            }
            let p = entry.path();
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if !(name.ends_with(".log") || name.ends_with(".gz") || name.ends_with(".tmp")) {
                continue;
            }
            if let Ok(meta) = entry.metadata() {
                let sz = meta.len();
                if sz >= 10 * 1024 * 1024 {
                    bytes = bytes.saturating_add(sz);
                } else if let Ok(m) = meta.modified() {
                    if m < cutoff {
                        bytes = bytes.saturating_add(sz);
                    }
                }
            }
        }
    }
    bytes
}

fn copytruncate_large_logs() -> u64 {
    if !cfg!(unix) {
        return 0;
    }
    let mut freed = 0u64;
    for root in ["/www/wwwlogs", "/var/log"] {
        if !FsPath::new(root).exists() {
            continue;
        }
        for entry in WalkDir::new(root).max_depth(2).into_iter().flatten() {
            if !entry.file_type().is_file() {
                continue;
            }
            let p = entry.path();
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if !name.ends_with(".log") {
                continue;
            }
            if let Ok(meta) = entry.metadata() {
                let sz = meta.len();
                if sz >= 10 * 1024 * 1024 {
                    if fs::OpenOptions::new().write(true).truncate(true).open(p).is_ok() {
                        freed = freed.saturating_add(sz);
                    }
                }
            }
        }
    }
    freed
}

fn read_service_tail_diagnose(svc_name: &str, lang: &str) -> String {
    if !cfg!(unix) {
        return String::new();
    }
    let logs = Command::new("journalctl")
        .args(["-u", svc_name, "-n", "35", "--no-pager"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();
    let diag = pro::rule_diagnose(&logs, "", lang);
    if let Some(first) = diag["findings"].as_array().and_then(|a| a.first()) {
        if let Some(c) = first["cause"].as_str() {
            return c.to_string();
        }
    }
    "서비스 로그에서 설정 또는 포트 오류를 확인해 주세요.".to_string()
}

fn find_existing_app_unit(candidates: &[String]) -> Option<String> {
    if !cfg!(unix) {
        return None;
    }
    for raw in candidates {
        let unit = if raw.ends_with(".service") {
            raw.clone()
        } else {
            format!("{}.service", raw)
        };
        if FsPath::new(&format!("/etc/systemd/system/{}", unit)).exists()
            || FsPath::new(&format!("/lib/systemd/system/{}", unit)).exists()
            || FsPath::new(&format!("/usr/lib/systemd/system/{}", unit)).exists()
        {
            return Some(unit);
        }
    }
    None
}

fn is_systemd_unit_down(unit: &str) -> bool {
    if !cfg!(unix) {
        return false;
    }
    Command::new("systemctl")
        .args(["is-active", unit])
        .output()
        .map(|o| {
            let st = String::from_utf8_lossy(&o.stdout);
            let s = st.trim();
            s != "active" && s != "activating"
        })
        .unwrap_or(false)
}

pub fn collect_live_inputs(
    state: &AppState,
    admin_ip: &str,
    probe_http_live: bool,
) -> TrafficInputs {
    let now_ts = OffsetDateTime::now_utc().unix_timestamp();

    // 디스크 & CPU/RAM/Top3 프로세스
    let disks = Disks::new_with_refreshed_list();
    let mut d_total = 0u64;
    let mut d_avail = 0u64;
    for d in disks.list() {
        let mp = d.mount_point().to_string_lossy();
        if mp == "/" || mp.starts_with("C:") {
            d_total = d.total_space();
            d_avail = d.available_space();
            break;
        }
    }
    if d_total == 0 {
        if let Some(d) = disks.list().first() {
            d_total = d.total_space();
            d_avail = d.available_space();
        }
    }
    let disk_pct = if d_total > 0 {
        ((d_total.saturating_sub(d_avail)) as f64 / d_total as f64) * 100.0
    } else {
        0.0
    };

    let mut sys = System::new();
    sys.refresh_memory();
    sys.refresh_cpu_all();
    let (cpu_overload_5m, cpu_critical_10m, top_processes) = {
        let rt = state.traffic_rt.lock().unwrap();
        let over5 = rt.cpu_ram_ring.len() >= 5
            && rt
                .cpu_ram_ring
                .iter()
                .rev()
                .take(5)
                .all(|(c, m)| *c >= 90.0 || *m >= 90.0);
        let crit10 = rt.cpu_ram_ring.len() >= 10
            && rt.cpu_ram_ring.iter().all(|(c, m)| *c >= 95.0 || *m >= 95.0);
        let mut procs = Vec::new();
        if over5 || crit10 {
            sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
            let mut list: Vec<(String, f32, u64)> = sys
                .processes()
                .values()
                .map(|p| {
                    (
                        p.name().to_string_lossy().to_string(),
                        p.cpu_usage(),
                        p.memory() / 1_048_576,
                    )
                })
                .collect();
            list.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
            procs = list.into_iter().take(3).collect();
        }
        (over5, crit10, procs)
    };

    // UFW 캐시 (20초)
    let ufw_active = {
        let cached = {
            let rt = state.traffic_rt.lock().unwrap();
            if now_ts - rt.ufw_cache.0 < 20 {
                Some(rt.ufw_cache.1)
            } else {
                None
            }
        };
        if let Some(a) = cached {
            a
        } else {
            let st = ops::ufw_status();
            let a = st["active"].as_bool().unwrap_or(false);
            let mut rt = state.traffic_rt.lock().unwrap();
            rt.ufw_cache = (now_ts, a);
            a
        }
    };

    // 사이트 & 앱 상태
    let sites = state.db.list_sites().unwrap_or_default();
    let apps = state.db.list_apps().unwrap_or_default();
    let mut targets = Vec::new();

    for s in &sites {
        let key = format!("site:{}", s.domain);
        let unit_opt = if s.site_type == "proxy" {
            find_existing_app_unit(&[crate::app_service_name(&s.domain)])
        } else {
            None
        };
        let svc_down = unit_opt.as_deref().map(is_systemd_unit_down).unwrap_or(false);
        let streak = if probe_http_live && cfg!(unix) {
            let port = if s.site_type == "proxy" { s.proxy_port } else { 80 };
            let ok_http = matches!(engine::probe_http(port, &s.domain), Some(c) if c < 500);
            let mut rt = state.traffic_rt.lock().unwrap();
            let e = rt.site_fail_streak.entry(key.clone()).or_insert(0);
            if ok_http && !svc_down {
                *e = 0;
            } else {
                *e = e.saturating_add(1);
            }
            *e
        } else {
            let rt = state.traffic_rt.lock().unwrap();
            *rt.site_fail_streak.get(&key).unwrap_or(&0)
        };
        let recently_restarted = {
            let rt = state.traffic_rt.lock().unwrap();
            rt.recent_restarts
                .get(&format!("site:{}", s.domain))
                .map(|ts| now_ts - *ts < 60)
                .unwrap_or(false)
        };
        let diagnose_hint = if (svc_down || streak >= 3) && recently_restarted {
            unit_opt
                .as_deref()
                .map(|u| read_service_tail_diagnose(u, "rust"))
                .unwrap_or_default()
        } else {
            String::new()
        };
        targets.push(SiteProbeSnapshot {
            name: s.domain.clone(),
            kind: "site".into(),
            streak_fails: streak,
            service_down: svc_down,
            recently_restarted,
            diagnose_hint,
        });
    }

    for a in &apps {
        if a.status != "running" {
            continue;
        }
        let Some(svc) = find_existing_app_unit(&[
            format!("chost-app-{}.service", a.name),
            crate::app_service_name(&a.name),
        ]) else {
            // DB 전용 샘플/메타 레코드(실제 systemd 유닛 없음)는 허위 장애로 판정하지 않음
            continue;
        };
        let svc_down = is_systemd_unit_down(&svc);
        let recently_restarted = {
            let rt = state.traffic_rt.lock().unwrap();
            rt.recent_restarts
                .get(&format!("app:{}", a.name))
                .map(|ts| now_ts - *ts < 60)
                .unwrap_or(false)
        };
        let diagnose_hint = if svc_down && recently_restarted {
            read_service_tail_diagnose(&svc, &a.language)
        } else {
            String::new()
        };
        targets.push(SiteProbeSnapshot {
            name: a.name.clone(),
            kind: "app".into(),
            streak_fails: if svc_down { 3 } else { 0 },
            service_down: svc_down,
            recently_restarted,
            diagnose_hint,
        });
    }

    // SSL 최소 남은 일수 (30분 캐시)
    let ssl_sites: Vec<String> = sites
        .iter()
        .filter(|s| s.ssl_enabled)
        .map(|s| s.domain.clone())
        .collect();
    let min_ssl_domain = if ssl_sites.is_empty() {
        None
    } else {
        let need_refresh = {
            let rt = state.traffic_rt.lock().unwrap();
            now_ts - rt.ssl_cache.0 > 1800 || ssl_sites.iter().any(|d| !rt.ssl_cache.1.contains_key(d))
        };
        if need_refresh {
            let mut map = HashMap::new();
            for d in &ssl_sites {
                map.insert(d.clone(), ops::cert_days_left(d));
            }
            let mut rt = state.traffic_rt.lock().unwrap();
            rt.ssl_cache = (now_ts, map);
        }
        let rt = state.traffic_rt.lock().unwrap();
        let mut min_pair: Option<(String, i64)> = None;
        for d in &ssl_sites {
            if let Some(Some(days)) = rt.ssl_cache.1.get(d) {
                if min_pair.as_ref().map(|(_, m)| *days < *m).unwrap_or(true) {
                    min_pair = Some((d.clone(), *days));
                }
            }
        }
        min_pair.or_else(|| Some((ssl_sites[0].clone(), 90)))
    };

    let (ssl_probe_failed_domains, logs_cleaned_recently, update_available, latest_version) = {
        let rt = state.traffic_rt.lock().unwrap();
        let failed: Vec<String> = rt
            .ssl_probe_failed
            .iter()
            .filter(|(_, ts)| now_ts - **ts < 600)
            .map(|(d, _)| d.clone())
            .collect();
        (
            failed,
            now_ts - rt.recent_log_clean_ts < 300,
            rt.version_cache.2,
            rt.version_cache.1.clone(),
        )
    };

    let cleanable_log_bytes = if disk_pct >= 75.0 {
        let days: u64 = state.db.get_setting("log_policy_days", "30").parse().unwrap_or(30);
        estimate_cleanable_logs_bytes(days)
    } else {
        0
    };

    let has_2fa_or_whitelist = state.db.get_setting("totp_enabled", "0") == "1"
        || !state.db.get_setting("ip_whitelist", "").trim().is_empty();
    let (login_fails_1h, top_attacker_ip) = state.db.recent_login_attack_summary(now_ts, admin_ip);

    let backup_enabled = state.db.get_setting("backup_enabled", "0") == "1";
    let last_bk: Value = serde_json::from_str(&state.db.get_setting("backup_last_result", "null")).unwrap_or(Value::Null);
    let backup_last_failed = last_bk.is_object() && last_bk.get("ok") == Some(&Value::Bool(false));
    let backup_last_error = last_bk
        .get("errors")
        .map(|v| v.to_string())
        .or_else(|| last_bk.get("error").and_then(|v| v.as_str()).map(|s| s.to_string()))
        .unwrap_or_default();

    let alert_en = state.db.get_setting("alert_enabled", "0") == "1";
    let has_tg = !state.db.get_setting("alert_tg_token", "").trim().is_empty()
        || !state.db.get_setting("mcp_tg_token", "").trim().is_empty();
    let has_wh = !state.db.get_setting("alert_webhook_url", "").trim().is_empty();
    let has_push = !state.db.get_setting("pwa_push_subs", "[]").trim().eq("[]")
        && !state.db.get_setting("pwa_push_subs", "").trim().is_empty();
    let alerts_any_on = (alert_en && (has_tg || has_wh)) || has_push;

    let snooze_until: i64 = state
        .db
        .get_setting("alert_snooze_until", "0")
        .parse()
        .unwrap_or(0);

    TrafficInputs {
        targets,
        disk_pct,
        cleanable_log_bytes,
        logs_cleaned_recently,
        cpu_overload_5m,
        cpu_critical_10m,
        top_processes,
        min_ssl_domain,
        ssl_probe_failed_domains,
        ufw_active,
        has_2fa_or_whitelist,
        login_fails_1h,
        top_attacker_ip,
        backup_enabled,
        backup_last_failed,
        backup_last_error,
        alerts_any_on,
        update_available,
        latest_version,
        snooze_until,
        now_ts,
    }
}

pub async fn handle_traffic_get(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if !crate::is_authed(&state, &headers) {
        return crate::unauthorized();
    }
    let ip = crate::client_ip(&addr, &headers);
    let st = state.clone();
    let eval = tokio::task::spawn_blocking(move || {
        let inp = collect_live_inputs(&st, &ip, false);
        evaluate_traffic_light(&inp)
    })
    .await
    .unwrap_or_else(|_| TrafficEval {
        score: 100,
        score_tier: Tier::Green,
        worst_item_tier: Tier::Green,
        final_tier: Tier::Green,
        alerts_all_off: false,
        has_dynamic_issue: false,
        snooze_until: 0,
        snooze_remaining_sec: 0,
        items: Vec::new(),
    });
    Json(json!({ "success": true, "traffic": eval })).into_response()
}

#[derive(Deserialize)]
pub struct SnoozeReq {
    pub enable: bool,
}

pub async fn handle_traffic_snooze(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<SnoozeReq>,
) -> Response {
    if !crate::is_authed(&state, &headers) {
        return crate::unauthorized();
    }
    let now_ts = OffsetDateTime::now_utc().unix_timestamp();
    let until = if req.enable { now_ts + 3600 } else { 0 };
    let _ = state.db.set_setting("alert_snooze_until", &until.to_string());
    state.db.log_audit(
        "admin",
        if req.enable { "ALERT_SNOOZE_1H" } else { "ALERT_SNOOZE_CLEAR" },
        "traffic-light",
        &format!("until={}", until),
    );
    Json(json!({
        "success": true,
        "snooze_until": until,
        "snooze_remaining_sec": (until - now_ts).max(0)
    }))
    .into_response()
}

#[derive(Deserialize)]
pub struct TrafficFixReq {
    pub action_id: String,
    #[serde(default)]
    pub target: String,
}

/// SSL 연장 전 16바이트 랜덤 토큰 `/.well-known/acme-challenge/` 본문 일치 검증 (Cloudflare 프록시 통과 + 타 서버 SPA 200 오탐 차단)
async fn verify_ssl_self_probe(db: &Database, domain: &str) -> Result<(), String> {
    let sites = db.list_sites().unwrap_or_default();
    let Some(site) = sites.into_iter().find(|s| s.domain == domain) else {
        return Err("사이트 정보를 찾을 수 없어요.".into());
    };
    let root = if site.root_path.trim().is_empty() {
        format!("/www/wwwroot/{}", domain)
    } else {
        site.root_path
    };
    let chall_dir = FsPath::new(&root).join(".well-known").join("acme-challenge");
    let _ = fs::create_dir_all(&chall_dir);
    let rand_bytes: [u8; 16] = rand::thread_rng().gen();
    let token = hex::encode(rand_bytes);
    let fname = format!("chost-probe-{}", &token[..12]);
    let fpath = chall_dir.join(&fname);
    fs::write(&fpath, &token).map_err(|_| "인증 확인용 임시 파일을 생성할 수 없어요.".to_string())?;

    let url = format!("http://{}/.well-known/acme-challenge/{}", domain, fname);
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());
    let res = client.get(&url).send().await;
    let _ = fs::remove_file(&fpath);

    match res {
        Ok(resp) if resp.status().is_success() => {
            let body = resp.text().await.unwrap_or_default();
            if body.trim() == token {
                Ok(())
            } else {
                Err("도메인이 아직 이 서버와 연결되지 않았어요 (다른 서버가 응답 중).".into())
            }
        }
        _ => Err("도메인이 아직 이 서버와 연결되지 않았어요 (DNS 연결을 확인해 주세요).".into()),
    }
}

pub async fn handle_traffic_fix(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<TrafficFixReq>,
) -> Response {
    if !crate::is_authed(&state, &headers) {
        return crate::unauthorized();
    }
    let admin_ip = crate::client_ip(&addr, &headers);
    let now_ts = OffsetDateTime::now_utc().unix_timestamp();

    let before = {
        let st = state.clone();
        let ip2 = admin_ip.clone();
        tokio::task::spawn_blocking(move || evaluate_traffic_light(&collect_live_inputs(&st, &ip2, false)))
            .await
            .ok()
    };
    let old_score = before.as_ref().map(|b| b.score).unwrap_or(0);
    let old_tier = before.as_ref().map(|b| b.final_tier).unwrap_or(Tier::Yellow);

    let panel_port: u16 = std::env::var("CHOST_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(8800);

    let (act_ok, msg): (bool, String) = match req.action_id.as_str() {
        "enable_ufw" => {
            let r = tokio::task::spawn_blocking(move || ops::ufw_enable(panel_port))
                .await
                .unwrap_or_else(|e| Err(e.to_string()));
            match r {
                Ok(detail) => {
                    state.traffic_rt.lock().unwrap().ufw_cache = (now_ts, true);
                    state.db.log_audit("admin", "TL_UFW_ENABLE", "firewall", &detail);
                    (true, "안전 방화벽이 켜졌습니다!".into())
                }
                Err(e) => (false, format!("방화벽 활성화 실패: {}", e)),
            }
        }
        "enable_default_backup" => {
            let _ = state.db.set_setting("backup_enabled", "1");
            let _ = state.db.set_setting("backup_hour", "3");
            let _ = state.db.set_setting("backup_keep", "7");
            state.db.log_audit("admin", "TL_BACKUP_DEFAULT_ON", "backup", "hour=3 keep=7");
            (true, "매일 새벽 3시 자동 백업(7일 보관)이 켜졌습니다!".into())
        }
        "retry_backup" => {
            let started = crate::start_backup(state.clone(), "admin");
            if started {
                // 이전 실패 플래그를 초기화해 실행 중 상태를 반영
                let _ = state.db.set_setting("backup_last_result", "{\"ok\":true}");
                (true, "백업을 다시 시작했습니다!".into())
            } else {
                (false, "이미 백업이 실행 중입니다.".into())
            }
        }
        "clean_logs" => {
            let days: u64 = state.db.get_setting("log_policy_days", "30").parse().unwrap_or(30);
            let freed_mb = tokio::task::spawn_blocking(move || {
                let (_, b1) = crate::run_storage_clean(days, true);
                let b2 = copytruncate_large_logs();
                let _ = Command::new("journalctl").args(["--vacuum-size=50M"]).output();
                (b1 + b2) as f64 / 1_048_576.0
            })
            .await
            .unwrap_or(0.0);
            state.traffic_rt.lock().unwrap().recent_log_clean_ts = now_ts;
            state.db.log_audit("admin", "TL_CLEAN_LOGS", "storage", &format!("freed_mb={:.1}", freed_mb));
            (true, format!("안전 로그 정리를 완료했어요 ({:.1}MB 확보)", freed_mb))
        }
        "renew_ssl" => {
            let dom = req.target.trim().to_string();
            if dom.is_empty() {
                (false, "대상 도메인이 비어 있어요.".into())
            } else {
                match verify_ssl_self_probe(&state.db, &dom).await {
                    Err(reason) => {
                        state.traffic_rt.lock().unwrap().ssl_probe_failed.insert(dom, now_ts);
                        (false, reason)
                    }
                    Ok(()) => {
                        let d2 = dom.clone();
                        let ok = tokio::task::spawn_blocking(move || {
                            let s = Command::new("certbot")
                                .args(["renew", "--cert-name", &d2, "--non-interactive"])
                                .status()
                                .map(|st| st.success())
                                .unwrap_or(false);
                            let _ = Command::new("systemctl").args(["reload", "nginx"]).status();
                            s
                        })
                        .await
                        .unwrap_or(false);
                        state.traffic_rt.lock().unwrap().ssl_cache.0 = 0;
                        if ok {
                            state.traffic_rt.lock().unwrap().ssl_probe_failed.remove(&dom);
                            (true, format!("{} SSL 인증서를 연장했습니다!", dom))
                        } else {
                            state.traffic_rt.lock().unwrap().ssl_probe_failed.insert(dom, now_ts);
                            (false, "인증서 연장에 실패했어요. 도메인 설정을 확인해 주세요.".into())
                        }
                    }
                }
            }
        }
        "restart_service" => {
            let tgt = req.target.trim().to_string();
            let (kind, name) = tgt.split_once(':').unwrap_or(("site", &tgt));
            let svc = if kind == "app" {
                find_existing_app_unit(&[
                    format!("chost-app-{}.service", name),
                    crate::app_service_name(name),
                ])
                .unwrap_or_else(|| crate::app_service_name(name))
            } else {
                crate::app_service_name(name)
            };
            state.traffic_rt.lock().unwrap().recent_restarts.insert(tgt.clone(), now_ts);
            let svc_c = svc.clone();
            let alive = tokio::task::spawn_blocking(move || {
                let _ = Command::new("systemctl").args(["restart", &svc_c]).status();
                let _ = Command::new("systemctl").args(["reload", "nginx"]).status();
                std::thread::sleep(std::time::Duration::from_secs(2));
                Command::new("systemctl")
                    .args(["is-active", &svc_c])
                    .output()
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "active")
                    .unwrap_or(false)
            })
            .await
            .unwrap_or(false);
            if alive {
                state
                    .traffic_rt
                    .lock()
                    .unwrap()
                    .site_fail_streak
                    .insert(format!("site:{}", name), 0);
                (true, format!("'{}' 서비스를 다시 켰습니다!", name))
            } else {
                let hint = read_service_tail_diagnose(&svc, "rust");
                (false, format!("다시 켰지만 곧바로 중지되었어요 — {}", hint))
            }
        }
        "reload_web" => {
            let _ = tokio::task::spawn_blocking(|| {
                let _ = Command::new("systemctl").args(["reload", "nginx"]).status();
                for v in ["8.4", "8.3", "8.2", "8.1", "8.0", "7.4"] {
                    let _ = Command::new("systemctl")
                        .args(["reload", &format!("php{}-fpm", v)])
                        .status();
                }
            })
            .await;
            (true, "웹 서버와 PHP 워커를 무중단 새로고침했습니다!".into())
        }
        "ban_attacker_ip" | "enable_ufw_and_ban_ip" => {
            let att_ip = req.target.trim().to_string();
            if att_ip.is_empty() || att_ip == admin_ip {
                (false, "현재 접속 중인 관리자 IP는 차단할 수 없어요.".into())
            } else {
                let also_ufw = req.action_id == "enable_ufw_and_ban_ip";
                let exp = state.db.add_temp_ban(&att_ip, now_ts, 86400);
                let _ = state.db.clear_login_guard(&att_ip);
                let ip_c = att_ip.clone();
                let ufw_res = tokio::task::spawn_blocking(move || -> Result<(), String> {
                    if also_ufw {
                        ops::ufw_enable(panel_port)?;
                    }
                    ops::ufw_prepend_temp_ban(&ip_c, exp)?;
                    Ok(())
                })
                .await
                .unwrap_or_else(|e| Err(e.to_string()));
                if also_ufw && ufw_res.is_ok() {
                    state.traffic_rt.lock().unwrap().ufw_cache = (now_ts, true);
                }
                state.db.log_audit("admin", "TL_TEMP_BAN_24H", &att_ip, &format!("ufw_also={}", also_ufw));
                (
                    true,
                    if also_ufw {
                        format!("방화벽을 켜고 공격 IP({})를 24시간 차단했습니다!", att_ip)
                    } else {
                        format!("공격 IP({})를 24시간 차단했습니다!", att_ip)
                    },
                )
            }
        }
        _ => (false, "지원하지 않는 조치 항목입니다.".into()),
    };

    let st2 = state.clone();
    let ip3 = admin_ip.clone();
    let after = tokio::task::spawn_blocking(move || evaluate_traffic_light(&collect_live_inputs(&st2, &ip3, false)))
        .await
        .ok();
    let new_score = after.as_ref().map(|a| a.score).unwrap_or(old_score);
    let new_tier = after.as_ref().map(|a| a.final_tier).unwrap_or(old_tier);

    Json(json!({
        "success": act_ok,
        "message": msg,
        "old_score": old_score,
        "new_score": new_score,
        "delta_score": new_score - old_score,
        "old_tier": old_tier,
        "new_tier": new_tier,
        "traffic": after
    }))
    .into_response()
}

fn cooldown_secs_for(item_id: &str, tier: Tier) -> i64 {
    match (item_id, tier) {
        ("sites", Tier::Red) => 900,         // 15m
        ("sites", Tier::Orange) => 3600,     // 1h
        ("disk", Tier::Red) => 900,          // 15m
        ("disk", Tier::Orange) => 7200,      // 2h
        ("cpu_ram", Tier::Red) => 900,       // 15m
        ("cpu_ram", Tier::Orange) => 3600,   // 1h
        ("ssl", Tier::Red) => 3600,          // 1h
        ("ssl", Tier::Orange) => 86400,      // 1d
        ("auth_defense", Tier::Red) => 1800, // 30m
        ("auth_defense", Tier::Orange) => 3600, // 1h
        ("backup", Tier::Red) => 3600,       // 1h
        _ => 3600,
    }
}

pub fn spawn_traffic_monitor(state: Arc<AppState>) {
    tokio::spawn(async move {
        let mut sys = System::new();
        let mut tick: u64 = 0;
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            tick += 1;
            let now_ts = OffsetDateTime::now_utc().unix_timestamp();

            // 1. 1분 주기 인메모리 CPU·RAM 샘플링 (DB 쓰기 0)
            sys.refresh_cpu_all();
            sys.refresh_memory();
            let cpu = sys.global_cpu_usage();
            let tot = sys.total_memory();
            let used = sys.used_memory();
            let ram = if tot > 0 { (used as f32 / tot as f32) * 100.0 } else { 0.0 };
            {
                let mut rt = state.traffic_rt.lock().unwrap();
                if rt.cpu_ram_ring.len() >= 10 {
                    rt.cpu_ram_ring.pop_front();
                }
                rt.cpu_ram_ring.push_back((cpu, ram));
            }

            // 2. 만료된 24시간 임시 차단 해제 (DB + UFW 교차 정리)
            let expired_ips = state.db.take_expired_temp_bans(now_ts);
            if !expired_ips.is_empty() || tick % 30 == 1 {
                tokio::task::spawn_blocking(move || {
                    for ip in expired_ips {
                        ops::ufw_delete_ban(&ip);
                    }
                    ops::ufw_cleanup_expired_comments(now_ts);
                });
            }

            // 3. 6시간 주기 패널 최신 버전 백그라운드 캐시 갱신
            let need_ver = {
                let rt = state.traffic_rt.lock().unwrap();
                now_ts - rt.version_cache.0 > 21600
            };
            if need_ver {
                let st_v = state.clone();
                tokio::spawn(async move {
                    let cur = env!("CARGO_PKG_VERSION").to_string();
                    if let Ok(resp) = reqwest::Client::builder()
                        .timeout(std::time::Duration::from_secs(5))
                        .user_agent("CHost-Panel")
                        .build()
                        .unwrap_or_else(|_| reqwest::Client::new())
                        .get("https://api.github.com/repos/1clickmake/CHost/releases/latest")
                        .send()
                        .await
                    {
                        if let Ok(v) = resp.json::<Value>().await {
                            if let Some(tag) = v.get("tag_name").and_then(|x| x.as_str()) {
                                let lat = tag.trim_start_matches('v').to_string();
                                let avail = crate::parse_ver_tuple(&lat) > crate::parse_ver_tuple(&cur);
                                st_v.traffic_rt.lock().unwrap().version_cache = (now_ts, lat, avail);
                            }
                        }
                    }
                });
            }

            // 4. 5분 주기로만 사이트 응답 probe + 동적 이상 반복 알림/복구 판정 (외부 부하 최소화)
            let do_probe = tick % 5 == 1;
            if !do_probe && tick % 2 != 0 {
                continue;
            }
            let st_e = state.clone();
            let eval = match tokio::task::spawn_blocking(move || {
                let inp = collect_live_inputs(&st_e, "", do_probe);
                evaluate_traffic_light(&inp)
            })
            .await
            {
                Ok(e) => e,
                Err(_) => continue,
            };

            let snoozed = eval.snooze_until > now_ts;
            let host = System::host_name().unwrap_or_else(|| "server".into());
            let (w, t, c) = (
                state.db.get_setting("alert_webhook_url", ""),
                {
                    let a = state.db.get_setting("alert_tg_token", "");
                    if a.is_empty() { state.db.get_setting("mcp_tg_token", "") } else { a }
                },
                {
                    let a = state.db.get_setting("alert_tg_chat", "");
                    if a.is_empty() { state.db.get_setting("mcp_tg_chat_id", "") } else { a }
                },
            );
            let alert_en = state.db.get_setting("alert_enabled", "0") == "1";

            for item in &eval.items {
                let issue_key = format!("tl:{}", item.id);
                if item.is_dynamic_issue && (item.tier == Tier::Orange || item.tier == Tier::Red) {
                    let cd = cooldown_secs_for(&item.id, item.tier);
                    let should_send = {
                        let rt = state.traffic_rt.lock().unwrap();
                        match rt.alert_cooldowns.get(&issue_key) {
                            None => true,
                            Some((prev_tier, last_ts, _)) => {
                                // 주황 -> 빨강 악화 시 쿨다운 무시하고 즉시 발송!
                                (*prev_tier > item.tier) || (now_ts - *last_ts >= cd)
                            }
                        }
                    };
                    if should_send && !snoozed && eval.alerts_all_off == false {
                        let icon = if item.tier == Tier::Red { "🔴" } else { "🟠" };
                        let act_lbl = item
                            .action
                            .as_ref()
                            .map(|a| format!(" → 대시보드에서 [{}]", a.label_fallback))
                            .unwrap_or_default();
                        let text = format!(
                            "{} [CHost:{} · {}점] {}: {}{}",
                            icon, host, eval.score, item.name_fallback, item.reason_fallback, act_lbl
                        );
                        let mut res = if alert_en {
                            let (w2, t2, c2, txt2) = (w.clone(), t.clone(), c.clone(), text.clone());
                            tokio::task::spawn_blocking(move || ops::send_alert(&w2, &t2, &c2, &txt2))
                                .await
                                .unwrap_or_default()
                        } else {
                            Vec::new()
                        };
                        let title = format!("{} CHost {}", icon, item.name_fallback);
                        let (ps, pf) = crate::send_web_push_all(&state.db, &title, &text, "/").await;
                        if ps + pf > 0 {
                            res.push(format!("webpush:sent={}:failed={}", ps, pf));
                        }
                        let sent_ok = res.iter().any(|r| r.ends_with(":ok")) || ps > 0;
                        let ch = if res.is_empty() { "none".into() } else { res.join(", ") };
                        let cnt = state.db.upsert_repeating_alert(
                            &issue_key,
                            &item.id,
                            &title,
                            &text,
                            &ch,
                            if sent_ok { "sent" } else { "failed" },
                        );
                        state
                            .traffic_rt
                            .lock()
                            .unwrap()
                            .alert_cooldowns
                            .insert(issue_key, (item.tier, now_ts, cnt));
                    }
                } else {
                    // 회복 판정: 기존 미해결 알림이 있었으면 마감 + (로그인 공격 제외) 해결됨 알림 1회 발송
                    let was_active = state
                        .traffic_rt
                        .lock()
                        .unwrap()
                        .alert_cooldowns
                        .remove(&issue_key)
                        .is_some();
                    let closed_db = state.db.resolve_active_alert(&issue_key);
                    if (was_active || closed_db) && item.id != "auth_defense" && !eval.alerts_all_off {
                        let text = format!(
                            "🟢 [CHost:{} · {}점] {} 정상 복구: {}",
                            host, eval.score, item.name_fallback, item.reason_fallback
                        );
                        let mut res = if alert_en {
                            let (w2, t2, c2, txt2) = (w.clone(), t.clone(), c.clone(), text.clone());
                            tokio::task::spawn_blocking(move || ops::send_alert(&w2, &t2, &c2, &txt2))
                                .await
                                .unwrap_or_default()
                        } else {
                            Vec::new()
                        };
                        let title = format!("🟢 CHost {} 해결됨", item.name_fallback);
                        let (ps, pf) = crate::send_web_push_all(&state.db, &title, &text, "/").await;
                        if ps + pf > 0 {
                            res.push(format!("webpush:sent={}:failed={}", ps, pf));
                        }
                        let sent_ok = res.iter().any(|r| r.ends_with(":ok")) || ps > 0;
                        let ch = if res.is_empty() { "none".into() } else { res.join(", ") };
                        state.db.log_alert(&item.id, &title, &text, &ch, if sent_ok { "sent" } else { "failed" });
                    }
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clean_inputs() -> TrafficInputs {
        TrafficInputs {
            targets: vec![SiteProbeSnapshot {
                name: "example.com".into(),
                kind: "site".into(),
                streak_fails: 0,
                service_down: false,
                recently_restarted: false,
                diagnose_hint: String::new(),
            }],
            disk_pct: 32.0,
            cleanable_log_bytes: 0,
            logs_cleaned_recently: false,
            cpu_overload_5m: false,
            cpu_critical_10m: false,
            top_processes: vec![],
            min_ssl_domain: Some(("example.com".into(), 65)),
            ssl_probe_failed_domains: vec![],
            ufw_active: true,
            has_2fa_or_whitelist: true,
            login_fails_1h: 0,
            top_attacker_ip: None,
            backup_enabled: true,
            backup_last_failed: false,
            backup_last_error: String::new(),
            alerts_any_on: true,
            update_available: false,
            latest_version: "0.1.64".into(),
            snooze_until: 0,
            now_ts: 1_700_000_000,
        }
    }

    #[test]
    fn traffic_light_simulations_match_3ai_consensus() {
        // 1. 전부 충족 = 100점 🟢 초록
        let all_ok = evaluate_traffic_light(&clean_inputs());
        assert_eq!(all_ok.score, 100);
        assert_eq!(all_ok.final_tier, Tier::Green);

        // 2. 초기 설치 (UFW·백업·알림·2FA 전부 OFF) = 68점 🟡 노랑 + 📵 배지
        let mut fresh = clean_inputs();
        fresh.ufw_active = false;
        fresh.backup_enabled = false;
        fresh.alerts_any_on = false;
        fresh.has_2fa_or_whitelist = false;
        let ev_fresh = evaluate_traffic_light(&fresh);
        assert_eq!(ev_fresh.score, 68);
        assert_eq!(ev_fresh.final_tier, Tier::Yellow);
        assert!(ev_fresh.alerts_all_off);
        assert!(!ev_fresh.has_dynamic_issue);

        // 3. 핵심만 켜고 2FA/IP만 OFF = 95점이지만 최악 항목 🔵이라 대표 등급 🔵 파랑
        let mut no_2fa = clean_inputs();
        no_2fa.has_2fa_or_whitelist = false;
        let ev_blue = evaluate_traffic_light(&no_2fa);
        assert_eq!(ev_blue.score, 95);
        assert_eq!(ev_blue.score_tier, Tier::Green);
        assert_eq!(ev_blue.final_tier, Tier::Blue);

        // 4. UFW만 OFF = 88점이지만 최악 항목 🟡라 대표 등급 🟡 노랑
        let mut no_ufw = clean_inputs();
        no_ufw.ufw_active = false;
        let ev_ufw = evaluate_traffic_light(&no_ufw);
        assert_eq!(ev_ufw.score, 88);
        assert_eq!(ev_ufw.final_tier, Tier::Yellow);

        // 5. 사이트 10개 중 1개 다운 = 항목 9점, 총점 89점이지만 Hard Cap으로 🔴 빨강!
        let mut multi = clean_inputs();
        multi.targets = (0..10)
            .map(|i| SiteProbeSnapshot {
                name: format!("s{}.com", i),
                kind: "site".into(),
                streak_fails: if i == 0 { 3 } else { 0 },
                service_down: i == 0,
                recently_restarted: false,
                diagnose_hint: String::new(),
            })
            .collect();
        let ev_down = evaluate_traffic_light(&multi);
        assert_eq!(ev_down.score, 89);
        assert_eq!(ev_down.final_tier, Tier::Red);
        assert!(ev_down.has_dynamic_issue);
    }

    #[test]
    fn auth_defense_monotonic_5_plus_5_and_ufw_off_branch() {
        // 보호 ON + 실패 7회 = 7점(🟠), 보호 OFF + 실패 7회 = 2점(🟠) (동점·역전 없음)
        let mut a = clean_inputs();
        a.login_fails_1h = 7;
        a.top_attacker_ip = Some("198.51.100.77".into());
        let ev_a = evaluate_traffic_light(&a);
        let it_a = ev_a.items.iter().find(|i| i.id == "auth_defense").unwrap();
        assert_eq!(it_a.score, 7);
        assert_eq!(it_a.tier, Tier::Orange);
        assert_eq!(it_a.action.as_ref().unwrap().action_id, "ban_attacker_ip");

        let mut b = a.clone();
        b.has_2fa_or_whitelist = false;
        b.ufw_active = false; // UFW OFF 상태에서 공격 시 [방화벽 켜고 IP 차단]으로 자동 분기!
        let ev_b = evaluate_traffic_light(&b);
        let it_b = ev_b.items.iter().find(|i| i.id == "auth_defense").unwrap();
        assert_eq!(it_b.score, 2);
        assert_eq!(it_b.tier, Tier::Orange);
        assert_eq!(it_b.action.as_ref().unwrap().action_id, "enable_ufw_and_ban_ip");
    }

    #[test]
    fn repeating_alert_updates_in_place_without_db_bloat() {
        let tmp = std::env::temp_dir().join(format!("chost_tl_rep_{}.db", std::process::id()));
        let _ = fs::remove_file(&tmp);
        let db = Database::open(&tmp.to_string_lossy()).unwrap();

        let c1 = db.upsert_repeating_alert("tl:disk", "disk", "디스크 경고", "84% 사용", "webpush", "sent");
        let c2 = db.upsert_repeating_alert("tl:disk", "disk", "디스크 경고", "85% 사용", "webpush", "sent");
        let c3 = db.upsert_repeating_alert("tl:disk", "disk", "디스크 경고", "86% 사용", "webpush", "sent");
        assert_eq!((c1, c2, c3), (1, 2, 3));

        let logs = db.list_alert_logs(10).unwrap();
        assert_eq!(logs.len(), 1); // 행이 1개만 유지되어 DB 비대화 0바이트!
        assert_eq!(logs[0].repeat_count, 3);
        assert_eq!(logs[0].resolved_at, "");

        assert_eq!(db.load_active_alert_cooldowns().len(), 1);
        assert!(db.resolve_active_alert("tl:disk"));
        assert_eq!(db.load_active_alert_cooldowns().len(), 0);
        let _ = fs::remove_file(&tmp);
    }
}

//! 上游加密通道 `dx150-edge-v1`（官网 `static/web/js/edge-api-crypto.js` 的 Rust 实现）。
//!
//! 站点把业务接口收敛到 4 个作用域端点，全部走 ECDH P-256 握手 + AES-256-GCM 加密：
//!
//! * `user`     → `/api/user/request`     账号、互动（点赞 / 收藏 / 评论 / 关注）
//! * `playback` → `/api/playback/request` 播放地址
//! * `public`   → `/api/public/request`   列表、分类、排行、帖子列表
//! * `dynamic`  → `/api/dynamic/request`  详情、搜索、帖子详情
//!
//! 旧的 `/api/edge/request` 已被上游停用（503「接口已停用」），不要再走。
//!
//! 握手：`{v:1,type:"hello",client_pub}` → `{kid,sid,site,server_pub,salt,server_time,expires_at}`；
//! 用 ECDH 共享密钥 + HKDF-SHA256 派生 req/res 两把密钥，之后每次调用递增 `seq`。
//! 会话按 `(线路 origin, scope)` 缓存，过期（默认 10 分钟）或 `seq` 用尽后重新握手。

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use hkdf::Hkdf;
use once_cell::sync::Lazy;
use p256::ecdh::EphemeralSecret;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::PublicKey;
use rand_core::OsRng;
use serde_json::{json, Value};
use sha2::Sha256;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

const PROTOCOL: &str = "dx150-edge-v1";
const MAX_SEQUENCE: u32 = 16384;
const KEY_LEN: usize = 32;
const SALT_LEN: usize = 32;

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// 一次加密会话的派生状态。密钥与 `seq` 只在内存里，不落盘。
#[derive(Clone)]
struct Session {
    kid: String,
    sid: String,
    /// HKDF info 前缀：`protocol\nscope\nsite\nkid\nsid`
    info: String,
    clock_offset: i64,
    expires_at: i64,
    sequence: u32,
    request_key: Vec<u8>,
    response_key: Vec<u8>,
}

type SessionSlot = Arc<Mutex<Session>>;
static SESSIONS: Lazy<Mutex<HashMap<String, SessionSlot>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));

/// 线路切换后旧会话全部作废（站点与密钥都变了）。
pub fn clear_sessions() {
    if let Ok(mut map) = SESSIONS.lock() {
        map.clear();
    }
}

fn session_key(origin: &str, scope: &str) -> String {
    format!("{origin}|{scope}")
}

/// 向作用域端点 POST 一段 JSON，返回 `(状态码, 正文)`。
async fn post(origin: &str, scope: &str, body: &Value) -> Result<(u16, String), String> {
    let base = origin.trim_end_matches('/');
    let url = format!("{base}/api/{scope}/request");
    let referer = format!("{base}/");
    let (target, http) = crate::net::client_for(&url).await?;
    let resp = http
        .post(target)
        .header("Accept", "application/json")
        .header("Referer", referer)
        .json(body)
        .send()
        .await
        .map_err(|e| crate::net::err_text(&e))?;
    let status = resp.status().as_u16();
    let text = resp.text().await.map_err(|e| crate::net::err_text(&e))?;
    Ok((status, text))
}

fn expand(hk: &Hkdf<Sha256>, info: &str) -> Result<Vec<u8>, String> {
    let mut okm = vec![0u8; KEY_LEN];
    hk.expand(info.as_bytes(), &mut okm)
        .map_err(|_| "加密密钥派生失败".to_string())?;
    Ok(okm)
}

/// 握手并派生会话密钥。失败直接返回错误，由调用方决定是否重试。
async fn handshake(origin: &str, scope: &str) -> Result<Session, String> {
    let secret = EphemeralSecret::random(&mut OsRng);
    let public = PublicKey::from(&secret);
    let client_pub = URL_SAFE_NO_PAD.encode(public.to_encoded_point(false).as_bytes());
    let started = std::time::Instant::now();
    let (status, text) = post(
        origin,
        scope,
        &json!({ "v": 1, "type": "hello", "client_pub": client_pub }),
    )
    .await?;
    crate::playback_log::record(
        "crypto.handshake",
        json!({
            "scope": scope,
            "status": status,
            "elapsed_ms": started.elapsed().as_millis() as u64,
        }),
    );
    if status != 200 {
        return Err(format!(
            "加密握手失败 (HTTP {status}): {}",
            text.chars().take(120).collect::<String>()
        ));
    }
    let hello: Value = serde_json::from_str(&text)
        .map_err(|e| format!("加密握手响应解析失败: {e}"))?;
    let field = |name: &str| {
        hello
            .get(name)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    if hello.get("v").and_then(Value::as_i64) != Some(1)
        || hello.get("type").and_then(Value::as_str) != Some("hello")
    {
        return Err("加密握手响应无效".into());
    }
    let kid = field("kid").ok_or("加密握手缺少 kid")?;
    let sid = field("sid").ok_or("加密握手缺少 sid")?;
    let site = field("site").ok_or("加密握手缺少 site")?;
    let server_time = hello
        .get("server_time")
        .and_then(Value::as_i64)
        .ok_or("加密握手缺少 server_time")?;
    let expires_at = hello
        .get("expires_at")
        .and_then(Value::as_i64)
        .ok_or("加密握手缺少 expires_at")?;
    if expires_at <= server_time {
        return Err("加密握手有效期无效".into());
    }
    let server_pub = URL_SAFE_NO_PAD
        .decode(field("server_pub").ok_or("加密握手缺少 server_pub")?)
        .map_err(|_| "加密握手 server_pub 编码无效")?;
    let salt = URL_SAFE_NO_PAD
        .decode(field("salt").ok_or("加密握手缺少 salt")?)
        .map_err(|_| "加密握手 salt 编码无效")?;
    if salt.len() != SALT_LEN {
        return Err("加密握手 salt 长度无效".into());
    }
    let server_public =
        PublicKey::from_sec1_bytes(&server_pub).map_err(|_| "加密握手 server_pub 无效")?;
    let shared = secret.diffie_hellman(&server_public);
    let hk = Hkdf::<Sha256>::new(Some(&salt), shared.raw_secret_bytes());
    let info = format!("{PROTOCOL}\n{scope}\n{site}\n{kid}\n{sid}");
    let request_key = expand(&hk, &format!("{info}\nreq"))?;
    let response_key = expand(&hk, &format!("{info}\nres"))?;
    Ok(Session {
        kid,
        sid,
        info,
        clock_offset: server_time - now_secs(),
        expires_at,
        sequence: 0,
        request_key,
        response_key,
    })
}

/// 取当前 scope 的可用会话：未过期且 seq 没用完就复用，否则重新握手。
async fn session(origin: &str, scope: &str) -> Result<SessionSlot, String> {
    let key = session_key(origin, scope);
    {
        let map = SESSIONS.lock().map_err(|_| "会话锁失败")?;
        if let Some(slot) = map.get(&key) {
            let s = slot.lock().map_err(|_| "会话锁失败")?;
            if s.expires_at > now_secs() + 5 && s.sequence < MAX_SEQUENCE {
                return Ok(slot.clone());
            }
        }
    }
    let fresh = handshake(origin, scope).await?;
    let slot = Arc::new(Mutex::new(fresh));
    let mut map = SESSIONS.lock().map_err(|_| "会话锁失败")?;
    map.insert(key, slot.clone());
    Ok(slot)
}

/// 12 字节 IV：前 8 字节为 0，后 4 字节是 `seq` 的大端表示（与官网 `nonce()` 一致）。
fn nonce(seq: u32) -> [u8; 12] {
    let mut iv = [0u8; 12];
    iv[8..].copy_from_slice(&seq.to_be_bytes());
    iv
}

fn aad(info: &str, direction: &str, seq: u32, ts: i64) -> String {
    format!("{info}\n{direction}\n{seq}\n{ts}")
}

/// 走加密通道发一次业务请求，返回解密后的业务响应体（已解析为 JSON）。
///
/// `packet` 是业务信封 `{method, path, body, content_type}`；`token` 会作为
/// `authorization: Bearer …` 放进加密载荷（与官网一致，外层看不到）。
pub async fn encrypted_call(
    origin: &str,
    scope: &str,
    packet: &Value,
    token: Option<&str>,
) -> Result<Value, String> {
    let slot = session(origin, scope).await?;
    let (kid, sid, info, seq, ts, request_key) = {
        let mut s = slot.lock().map_err(|_| "会话锁失败")?;
        s.sequence += 1;
        if s.sequence > MAX_SEQUENCE {
            return Err("加密会话已到期".into());
        }
        (
            s.kid.clone(),
            s.sid.clone(),
            s.info.clone(),
            s.sequence,
            now_secs() + s.clock_offset,
            s.request_key.clone(),
        )
    };
    let iv = nonce(seq);
    let mut payload = json!({ "request": packet });
    if let Some(t) = token {
        if !t.is_empty() {
            payload["authorization"] = json!(format!("Bearer {t}"));
        }
    }
    let plaintext = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
    let cipher = Aes256Gcm::new_from_slice(&request_key).map_err(|_| "加密密钥无效".to_string())?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&iv),
            Payload {
                msg: plaintext.as_slice(),
                aad: aad(&info, "req", seq, ts).as_bytes(),
            },
        )
        .map_err(|_| "请求加密失败".to_string())?;
    let body = json!({
        "v": 1, "type": "call", "kid": kid, "sid": sid,
        "seq": seq, "ts": ts, "ciphertext": URL_SAFE_NO_PAD.encode(&ciphertext),
    });
    let started = std::time::Instant::now();
    let (status, text) = post(origin, scope, &body).await?;
    crate::playback_log::record(
        "crypto.call",
        json!({
            "scope": scope,
            "seq": seq,
            "status": status,
            "elapsed_ms": started.elapsed().as_millis() as u64,
        }),
    );
    if status != 200 {
        // 服务端会话过期：删掉本地会话，下次（或重试）重新握手。
        if let Ok(failure) = serde_json::from_str::<Value>(&text) {
            if failure.get("error").and_then(Value::as_str) == Some("session_expired") {
                if let Ok(mut map) = SESSIONS.lock() {
                    map.remove(&session_key(origin, scope));
                }
            }
        }
        return Err(format!(
            "HTTP {status}: {}",
            text.chars().take(160).collect::<String>()
        ));
    }
    let result: Value =
        serde_json::from_str(&text).map_err(|e| format!("加密响应解析失败: {e}"))?;
    if result.get("v").and_then(Value::as_i64) != Some(1)
        || result.get("type").and_then(Value::as_str) != Some("result")
        || result.get("sid").and_then(Value::as_str) != Some(sid.as_str())
        || result.get("kid").and_then(Value::as_str) != Some(kid.as_str())
        || result.get("seq").and_then(Value::as_i64) != Some(seq as i64)
        || result.get("ts").and_then(Value::as_i64) != Some(ts)
    {
        return Err("加密响应不匹配".into());
    }
    let response_key = slot.lock().map_err(|_| "会话锁失败")?.response_key.clone();
    let ciphertext = URL_SAFE_NO_PAD
        .decode(result.get("ciphertext").and_then(Value::as_str).ok_or("加密响应缺少 ciphertext")?)
        .map_err(|_| "加密响应编码无效")?;
    let cipher = Aes256Gcm::new_from_slice(&response_key).map_err(|_| "解密密钥无效".to_string())?;
    let plain = cipher
        .decrypt(
            Nonce::from_slice(&iv),
            Payload {
                msg: ciphertext.as_slice(),
                aad: aad(&info, "res", seq, ts).as_bytes(),
            },
        )
        .map_err(|_| "加密响应解密失败".to_string())?;
    let inner: Value =
        serde_json::from_slice(&plain).map_err(|e| format!("加密响应格式无效: {e}"))?;
    let inner_status = inner
        .get("status")
        .and_then(Value::as_i64)
        .ok_or("加密响应缺少 status")?;
    let raw = STANDARD
        .decode(inner.get("body").and_then(Value::as_str).unwrap_or(""))
        .map_err(|_| "加密响应正文编码无效".to_string())?;
    let body_text = String::from_utf8_lossy(&raw).to_string();
    // 业务层的 401/403 与传输层保持同一套错误语义，前端和重试逻辑不用改。
    if inner_status == 401 || inner_status == 403 {
        return Err("401".into());
    }
    if inner_status < 200 || inner_status >= 300 {
        return Err(format!(
            "HTTP {inner_status}: {}",
            body_text.chars().take(160).collect::<String>()
        ));
    }
    if raw.is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_slice::<Value>(&raw)
        .map_err(|e| format!("{e}: {}", body_text.chars().take(160).collect::<String>()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonce_is_big_endian_sequence_in_last_four_bytes() {
        assert_eq!(nonce(0), [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(nonce(1), [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(
            nonce(0x01020304),
            [0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4]
        );
    }

    #[test]
    fn aad_matches_the_website_layout() {
        assert_eq!(aad("info", "req", 7, 123), "info\nreq\n7\n123");
        assert_eq!(aad("info", "res", 7, 123), "info\nres\n7\n123");
    }

    /// 手动跑：验证 `user` 作用域 + 带 body 的 POST 能走到业务层（用假账号，不会真登录）。
    #[tokio::test]
    #[ignore = "联网测试：请求上游登录接口，手动用 --ignored 运行"]
    async fn user_login_reaches_business_layer() {
        let body = json!({"username": "hghub-test-nonexistent", "password": "wrong-password"});
        let result =
            crate::net::edge(crate::net::DEFAULT_BASE, "POST", "/api/account/loginByPassword", Some(body), None)
                .await;
        let err = result.err().expect("假账号应当被业务层拒绝");
        println!("business error: {err}");
        assert!(
            !err.starts_with("加密") && !err.starts_with("HTTP"),
            "错误应来自业务层: {err}"
        );
    }

    /// 手动跑：`cargo test --lib -- --ignored edge_crypto::tests::roundtrip -- --nocapture`
    /// 需要联网；验证握手 + 加密调用 + 解密全链路（公开列表，不需要账号）。
    #[tokio::test]
    #[ignore = "联网测试：请求上游验证加密通道，手动用 --ignored 运行"]
    async fn roundtrip() {
        let origin = crate::net::DEFAULT_BASE;
        let packet = json!({
            "method": "GET",
            "path": "/api/videos?page=1&size=1",
            "body": "",
            "content_type": "",
        });
        let value = encrypted_call(origin, "public", &packet, None)
            .await
            .expect("加密通道往返");
        println!("{}", serde_json::to_string_pretty(&value).unwrap());
        assert_eq!(value.get("status").and_then(Value::as_i64), Some(1));
        assert!(value.get("data").is_some());
    }
}

//! Alert notification delivery: posts signed JSON webhooks on `monitor.alert` events,
//! tracks delivery status and exposes a test-delivery helper for the UI/RPC.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use hmac::digest::KeyInit as _;
use hmac::{Hmac, Mac};
use parking_lot::RwLock;
use serde_json::json;
use sha2::Sha256;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::{broadcast, watch};
use trihelm_core::BusEvent;
use trihelm_protocol::{
    AlertEvent, EmailStatus, EmailTestResult, NotifyStatusResponse, NotifyTestResponse,
    WebhookStatus, WebhookTestResult, now_ms,
};

use crate::config::{EmailConfig, NotificationSettings};

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone)]
struct Webhook {
    url: String,
    host: String,
    secret: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EmailSecurity {
    StartTls,
    Tls,
    None,
}

impl EmailSecurity {
    fn as_str(self) -> &'static str {
        match self {
            EmailSecurity::StartTls => "starttls",
            EmailSecurity::Tls => "tls",
            EmailSecurity::None => "none",
        }
    }
}

#[derive(Clone)]
struct EmailTarget {
    host: String,
    port: u16,
    security: EmailSecurity,
    username: String,
    password: String,
    from: String,
    to: Vec<String>,
    subject_prefix: String,
    timeout_s: u64,
}

#[derive(Default, Clone)]
struct DeliveryState {
    last_attempt_ms: Option<u64>,
    last_ok: Option<bool>,
    last_error: Option<String>,
    delivered: u64,
    failed: u64,
}

pub struct AlertNotifier {
    client: reqwest::Client,
    server_name: String,
    webhooks: Vec<Webhook>,
    state: RwLock<Vec<DeliveryState>>,
    email: Option<EmailTarget>,
    email_state: RwLock<DeliveryState>,
}

fn is_loopback(url: &reqwest::Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    host.eq_ignore_ascii_case("localhost")
        || host
            .trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false)
}

/// Validate and normalize a webhook URL. HTTPS is required except for loopback HTTP
/// (local relays/tests); embedded credentials and fragments are rejected.
fn parse_webhook_url(raw: &str) -> Result<(String, String), String> {
    let url = reqwest::Url::parse(raw.trim()).map_err(|e| format!("некорректный URL: {e}"))?;
    match url.scheme() {
        "https" => {}
        "http" if is_loopback(&url) => {}
        _ => {
            return Err(
                "webhook URL должен быть https:// (http допустим только для loopback)".into(),
            );
        }
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("webhook URL не должен содержать логин/пароль".into());
    }
    if url.host_str().is_none() {
        return Err("webhook URL без хоста".into());
    }
    let mut host = url.host_str().unwrap_or_default().to_string();
    if let Some(port) = url.port() {
        host.push_str(&format!(":{port}"));
    }
    Ok((url.to_string(), host))
}

fn sign(secret: &str, body: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key");
    mac.update(body);
    hex::encode(mac.finalize().into_bytes())
}

fn email_security_none_allowed(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false)
}

fn valid_email_address(raw: &str) -> bool {
    let addr = raw.trim();
    if addr.is_empty()
        || addr.len() > 254
        || addr.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return false;
    }
    let Some((local, domain)) = addr.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && !domain.contains('@')
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
}

fn parse_email_target(settings: &NotificationSettings) -> Result<Option<EmailTarget>, String> {
    let cfg: &EmailConfig = &settings.email;
    let host = cfg.smtp_host.trim().to_string();
    if host.is_empty() || cfg.to.is_empty() {
        return Ok(None);
    }
    if host.len() > 253
        || host
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '/' | '@'))
    {
        return Err("некорректный smtp_host для email-уведомлений".into());
    }
    if cfg.smtp_port == 0 {
        return Err("smtp_port должен быть больше нуля".into());
    }
    let security = match cfg.security.trim().to_ascii_lowercase().as_str() {
        "" | "starttls" => EmailSecurity::StartTls,
        "tls" => EmailSecurity::Tls,
        "none" => EmailSecurity::None,
        other => {
            return Err(format!(
                "некорректный security для email: {other} (нужно starttls, tls или none)"
            ));
        }
    };
    if security == EmailSecurity::None && !email_security_none_allowed(&host) {
        return Err(
            "email security=none допустим только для loopback SMTP (localhost/127.0.0.1/::1)"
                .into(),
        );
    }
    let from = cfg.from.trim().to_string();
    if !valid_email_address(&from) {
        return Err("некорректный адрес отправителя email (from)".into());
    }
    if cfg.to.len() > 20 {
        return Err("слишком много получателей email (лимит 20)".into());
    }
    let mut to: Vec<String> = Vec::new();
    for raw in &cfg.to {
        let addr = raw.trim();
        if !valid_email_address(addr) {
            return Err(format!("некорректный адрес получателя email: {raw}"));
        }
        if !to.iter().any(|existing| existing == addr) {
            to.push(addr.to_string());
        }
    }
    if to.is_empty() {
        return Ok(None);
    }
    let prefix: String = cfg
        .subject_prefix
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect();
    let timeout_s = settings.timeout_s.unwrap_or(8).clamp(1, 30);
    Ok(Some(EmailTarget {
        host,
        port: cfg.smtp_port,
        security,
        username: cfg.username.clone(),
        password: cfg.password.clone(),
        from,
        to,
        subject_prefix: prefix,
        timeout_s,
    }))
}

impl AlertNotifier {
    pub fn new(settings: &NotificationSettings, server_name: String) -> anyhow::Result<Arc<Self>> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut webhooks = Vec::new();
        for hook in &settings.webhooks {
            if hook.url.trim().is_empty() {
                continue;
            }
            let (url, host) = parse_webhook_url(&hook.url).map_err(|e| anyhow::anyhow!(e))?;
            webhooks.push(Webhook {
                url,
                host,
                secret: hook.secret.trim().to_string(),
            });
        }
        let timeout_s = settings.timeout_s.unwrap_or(8).clamp(1, 30);
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(timeout_s))
            .connect_timeout(Duration::from_secs(5).min(Duration::from_secs(timeout_s)))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(format!("trihelm-agent/{}", trihelm_protocol::VERSION))
            .build()?;
        let count = webhooks.len();
        let email = parse_email_target(settings).map_err(|e| anyhow::anyhow!(e))?;
        Ok(Arc::new(Self {
            client,
            server_name,
            webhooks,
            state: RwLock::new(vec![DeliveryState::default(); count]),
            email,
            email_state: RwLock::new(DeliveryState::default()),
        }))
    }

    pub fn has_webhooks(&self) -> bool {
        !self.webhooks.is_empty()
    }

    pub fn has_targets(&self) -> bool {
        !self.webhooks.is_empty() || self.email.is_some()
    }

    fn record_email(&self, attempt_ms: u64, result: &Result<usize, String>, count: bool) {
        let mut st = self.email_state.write();
        st.last_attempt_ms = Some(attempt_ms);
        match result {
            Ok(_) => {
                st.last_ok = Some(true);
                st.last_error = None;
                if count {
                    st.delivered = st.delivered.saturating_add(1);
                }
            }
            Err(e) => {
                st.last_ok = Some(false);
                st.last_error = Some(e.clone());
                if count {
                    st.failed = st.failed.saturating_add(1);
                }
            }
        }
    }

    fn record(&self, index: usize, attempt_ms: u64, result: &Result<u16, String>, count: bool) {
        let mut states = self.state.write();
        if let Some(st) = states.get_mut(index) {
            st.last_attempt_ms = Some(attempt_ms);
            match result {
                Ok(_) => {
                    st.last_ok = Some(true);
                    st.last_error = None;
                    if count {
                        st.delivered = st.delivered.saturating_add(1);
                    }
                }
                Err(e) => {
                    st.last_ok = Some(false);
                    st.last_error = Some(e.clone());
                    if count {
                        st.failed = st.failed.saturating_add(1);
                    }
                }
            }
        }
    }

    async fn send_one(&self, webhook: &Webhook, body: String, event: &str) -> Result<u16, String> {
        let mut last_err = String::new();
        for attempt in 0..3u32 {
            let mut req = self
                .client
                .post(&webhook.url)
                .header("content-type", "application/json")
                .header("x-trihelm-event", event)
                .header("x-trihelm-timestamp", (now_ms() / 1000).to_string())
                .body(body.clone());
            if !webhook.secret.is_empty() {
                req = req.header(
                    "x-trihelm-signature",
                    format!("sha256={}", sign(&webhook.secret, body.as_bytes())),
                );
            }
            match req.send().await {
                Ok(resp) if resp.status().is_success() => {
                    return Ok(resp.status().as_u16());
                }
                Ok(resp) => {
                    last_err = format!("HTTP {}", resp.status().as_u16());
                }
                Err(e) => {
                    last_err = e.to_string();
                }
            }
            if attempt < 2 {
                tokio::time::sleep(Duration::from_millis(100 * u64::from(attempt + 1))).await;
            }
        }
        Err(last_err)
    }

    /// Queue delivery of one alert transition to every webhook without blocking the caller.
    pub fn dispatch_alert(self: &Arc<Self>, alert: AlertEvent) {
        if self.webhooks.is_empty() && self.email.is_none() {
            return;
        }
        let sent_at_ms = now_ms();
        let body = serde_json::to_string(&json!({
            "source": "trihelm",
            "server": self.server_name,
            "event": "alert",
            "sent_at_ms": sent_at_ms,
            "alert": alert,
        }))
        .unwrap_or_default();
        for (index, webhook) in self.webhooks.iter().enumerate() {
            let notifier = self.clone();
            let webhook = webhook.clone();
            let body = body.clone();
            tokio::spawn(async move {
                let result = notifier.send_one(&webhook, body, "alert").await;
                notifier.record(index, now_ms(), &result, true);
                match result {
                    Ok(status) => {
                        tracing::info!(host = %webhook.host, status, "alert webhook delivered")
                    }
                    Err(e) => {
                        tracing::warn!(host = %webhook.host, error = %e, "alert webhook failed")
                    }
                }
            });
        }
        if let Some(target) = self.email.clone() {
            let notifier = self.clone();
            let alert_for_mail = alert.clone();
            let server_name = self.server_name.clone();
            tokio::spawn(async move {
                let (subject, body) = alert_email(&target, &server_name, &alert_for_mail);
                let result = send_email(&target, &subject, &body).await;
                notifier.record_email(now_ms(), &result, true);
                match result {
                    Ok(_) => tracing::info!(
                        host = %target.host,
                        recipients = target.to.len(),
                        "alert email delivered"
                    ),
                    Err(e) => {
                        tracing::warn!(host = %target.host, error = %e, "alert email failed")
                    }
                }
            });
        }
    }

    /// Deliver a synthetic test event to every webhook and report per-webhook results.
    pub async fn send_test(&self) -> NotifyTestResponse {
        let sent_at_ms = now_ms();
        let body = serde_json::to_string(&json!({
            "source": "trihelm",
            "server": self.server_name,
            "event": "test",
            "sent_at_ms": sent_at_ms,
            "message": "Trihelm webhook test",
        }))
        .unwrap_or_default();
        let mut results = Vec::with_capacity(self.webhooks.len());
        for (index, webhook) in self.webhooks.iter().enumerate() {
            let result = self.send_one(webhook, body.clone(), "test").await;
            self.record(index, now_ms(), &result, false);
            results.push(match result {
                Ok(status) => WebhookTestResult {
                    index,
                    host: webhook.host.clone(),
                    ok: true,
                    status: Some(status),
                    error: None,
                },
                Err(error) => WebhookTestResult {
                    index,
                    host: webhook.host.clone(),
                    ok: false,
                    status: None,
                    error: Some(error),
                },
            });
        }
        let email = if let Some(target) = &self.email {
            let (subject, body) = test_email(target, &self.server_name);
            let result = send_email(target, &subject, &body).await;
            self.record_email(now_ms(), &result, false);
            Some(match result {
                Ok(recipients) => EmailTestResult {
                    ok: true,
                    recipients,
                    error: None,
                },
                Err(error) => EmailTestResult {
                    ok: false,
                    recipients: target.to.len(),
                    error: Some(error),
                },
            })
        } else {
            None
        };
        NotifyTestResponse { results, email }
    }

    pub fn status(&self) -> NotifyStatusResponse {
        let states = self.state.read();
        let email = self.email.as_ref().map(|target| {
            let st = self.email_state.read().clone();
            EmailStatus {
                configured: true,
                host: target.host.clone(),
                port: target.port,
                security: target.security.as_str().into(),
                recipients: target.to.len(),
                last_attempt_ms: st.last_attempt_ms,
                last_ok: st.last_ok,
                last_error: st.last_error,
                delivered: st.delivered,
                failed: st.failed,
            }
        });
        NotifyStatusResponse {
            configured: self.has_targets(),
            email,
            webhooks: self
                .webhooks
                .iter()
                .enumerate()
                .map(|(index, webhook)| {
                    let st = states.get(index).cloned().unwrap_or_default();
                    WebhookStatus {
                        index,
                        host: webhook.host.clone(),
                        signed: !webhook.secret.is_empty(),
                        last_attempt_ms: st.last_attempt_ms,
                        last_ok: st.last_ok,
                        last_error: st.last_error,
                        delivered: st.delivered,
                        failed: st.failed,
                    }
                })
                .collect(),
        }
    }

    /// Event bus loop: deliver every `monitor.alert` transition (trigger and resolve).
    pub async fn run(
        self: Arc<Self>,
        rx: &mut broadcast::Receiver<BusEvent>,
        shutdown: &mut watch::Receiver<bool>,
    ) {
        loop {
            tokio::select! {
                ev = rx.recv() => match ev {
                    Ok(ev) => {
                        if ev.method == "monitor.alert"
                            && let Ok(alert) = serde_json::from_value::<AlertEvent>(ev.payload)
                        {
                            self.dispatch_alert(alert);
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                },
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() { break; }
                }
            }
        }
    }
}

fn encode_subject(subject: &str) -> String {
    format!(
        "=?UTF-8?B?{}?=",
        base64::engine::general_purpose::STANDARD.encode(subject.as_bytes())
    )
}

fn dot_stuff(body: &str) -> String {
    let normalized = body.replace("\r\n", "\n").replace('\r', "\n");
    normalized
        .split('\n')
        .map(|line| {
            if line.starts_with('.') {
                format!(".{line}")
            } else {
                line.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\r\n")
}

fn build_message(target: &EmailTarget, subject: &str, body: &str) -> String {
    format!(
        "From: {}\r\nTo: {}\r\nSubject: {}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n{}",
        target.from,
        target.to.join(", "),
        encode_subject(subject),
        dot_stuff(body)
    )
}

fn alert_email(target: &EmailTarget, server_name: &str, alert: &AlertEvent) -> (String, String) {
    let state = if alert.active { "ALERT" } else { "RESOLVED" };
    let subject = format!(
        "{} {}: {} [{}]",
        target.subject_prefix.trim(),
        state,
        alert.title,
        server_name
    );
    let body = format!(
        "Сервер: {server_name}\nСобытие: {state}\nПравило: {}\nВажность: {}\nЗаголовок: {}\nСообщение: {}\nЗначение: {:.2}\nПорог: {:.2}\nС {}\n",
        alert.rule,
        alert.severity,
        alert.title,
        alert.message,
        alert.value,
        alert.threshold,
        alert.since_ms
    );
    (subject, body)
}

fn test_email(target: &EmailTarget, server_name: &str) -> (String, String) {
    let subject = format!(
        "{} test: Trihelm email delivery [{}]",
        target.subject_prefix.trim(),
        server_name
    );
    let body = format!(
        "Это тестовое письмо Trihelm с сервера {server_name}. Email-уведомления о срабатывании и снятии алертов настроены.\n"
    );
    (subject, body)
}

async fn smtp_read_reply<S: AsyncRead + Unpin>(
    reader: &mut BufReader<S>,
    timeout_s: u64,
) -> Result<(u16, String), String> {
    let mut text = String::new();
    for _ in 0..100 {
        let mut line = String::new();
        let read =
            tokio::time::timeout(Duration::from_secs(timeout_s), reader.read_line(&mut line))
                .await
                .map_err(|_| "SMTP: таймаут чтения ответа".to_string())?
                .map_err(|e| format!("SMTP: ошибка чтения: {e}"))?;
        if read == 0 {
            return Err("SMTP: соединение закрыто сервером".into());
        }
        if line.len() > 4096 {
            return Err("SMTP: слишком длинная строка ответа".into());
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.len() < 3 {
            return Err(format!("SMTP: некорректный ответ: {trimmed}"));
        }
        let parsed = trimmed[..3]
            .parse::<u16>()
            .map_err(|_| format!("SMTP: некорректный код ответа: {trimmed}"))?;
        let more = trimmed.as_bytes().get(3) == Some(&b'-');
        let rest = trimmed.get(3..).unwrap_or("").trim_start();
        if !text.is_empty() {
            text.push(' ');
        }
        text.push_str(rest);
        if !more {
            return Ok((parsed, text));
        }
    }
    Err("SMTP: слишком много строк в ответе".into())
}

async fn smtp_cmd<S: AsyncRead + AsyncWrite + Unpin>(
    reader: &mut BufReader<S>,
    timeout_s: u64,
    command: &str,
    expected: &[u16],
) -> Result<String, String> {
    let stream = reader.get_mut();
    let write = async {
        stream
            .write_all(command.as_bytes())
            .await
            .map_err(|e| format!("SMTP: ошибка записи: {e}"))?;
        stream
            .write_all(b"\r\n")
            .await
            .map_err(|e| format!("SMTP: ошибка записи: {e}"))?;
        stream
            .flush()
            .await
            .map_err(|e| format!("SMTP: ошибка записи: {e}"))
    };
    tokio::time::timeout(Duration::from_secs(timeout_s), write)
        .await
        .map_err(|_| "SMTP: таймаут записи".to_string())??;
    let (code, text) = smtp_read_reply(reader, timeout_s).await?;
    if !expected.contains(&code) {
        return Err(format!("SMTP {code}: {text}"));
    }
    Ok(text)
}

async fn smtp_body<S: AsyncRead + AsyncWrite + Unpin>(
    reader: &mut BufReader<S>,
    target: &EmailTarget,
    message: &str,
) -> Result<(), String> {
    let timeout_s = target.timeout_s;
    if !target.username.is_empty() {
        let auth_plain = base64::engine::general_purpose::STANDARD
            .encode(format!("\0{}\0{}", target.username, target.password));
        let plain_cmd = format!("AUTH PLAIN {auth_plain}");
        match smtp_cmd(reader, timeout_s, &plain_cmd, &[235]).await {
            Ok(_) => {}
            Err(err)
                if err.starts_with("SMTP 500")
                    || err.starts_with("SMTP 502")
                    || err.starts_with("SMTP 504") =>
            {
                let user =
                    base64::engine::general_purpose::STANDARD.encode(target.username.as_bytes());
                let pass =
                    base64::engine::general_purpose::STANDARD.encode(target.password.as_bytes());
                smtp_cmd(reader, timeout_s, &format!("AUTH LOGIN {user}"), &[334]).await?;
                smtp_cmd(reader, timeout_s, &pass, &[235]).await?;
            }
            Err(err) => return Err(err),
        }
    }
    smtp_cmd(
        reader,
        timeout_s,
        &format!("MAIL FROM:<{}>", target.from),
        &[250],
    )
    .await?;
    for recipient in &target.to {
        smtp_cmd(
            reader,
            timeout_s,
            &format!("RCPT TO:<{recipient}>"),
            &[250, 251],
        )
        .await?;
    }
    smtp_cmd(reader, timeout_s, "DATA", &[354]).await?;
    let _ = smtp_cmd(reader, timeout_s, &format!("{message}\r\n."), &[250]).await?;
    let _ = smtp_cmd(reader, timeout_s, "QUIT", &[221, 250]).await;
    Ok(())
}

fn tls_config() -> Result<rustls::ClientConfig, String> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut roots = rustls::RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    let added = roots.add_parsable_certificates(native.certs).0;
    if added == 0 {
        return Err("SMTP TLS: не загружены корневые сертификаты системы".into());
    }
    Ok(rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth())
}

async fn smtp_tls(
    tcp: TcpStream,
    host: &str,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
    let config = Arc::new(tls_config()?);
    let connector = tokio_rustls::TlsConnector::from(config);
    let server_name = host
        .trim_matches(['[', ']'])
        .to_string()
        .try_into()
        .map_err(|e| format!("SMTP TLS: некорректное имя сервера {host}: {e}"))?;
    connector
        .connect(server_name, tcp)
        .await
        .map_err(|e| format!("SMTP TLS: {e}"))
}

async fn smtp_exchange(target: &EmailTarget, subject: &str, body: &str) -> Result<(), String> {
    let timeout_s = target.timeout_s;
    let connect = TcpStream::connect((target.host.as_str(), target.port));
    let tcp = tokio::time::timeout(Duration::from_secs(timeout_s), connect)
        .await
        .map_err(|_| "SMTP: таймаут подключения".to_string())?
        .map_err(|e| format!("SMTP: подключение к {}:{}: {e}", target.host, target.port))?;
    let message = build_message(target, subject, body);
    match target.security {
        EmailSecurity::Tls => {
            let tls = smtp_tls(tcp, &target.host).await?;
            let mut reader = BufReader::new(tls);
            let (code, text) = smtp_read_reply(&mut reader, timeout_s).await?;
            if code != 220 {
                return Err(format!("SMTP {code}: {text}"));
            }
            smtp_cmd(&mut reader, timeout_s, "EHLO trihelm-agent", &[250]).await?;
            smtp_body(&mut reader, target, &message).await
        }
        EmailSecurity::StartTls => {
            let mut reader = BufReader::new(tcp);
            let (code, text) = smtp_read_reply(&mut reader, timeout_s).await?;
            if code != 220 {
                return Err(format!("SMTP {code}: {text}"));
            }
            smtp_cmd(&mut reader, timeout_s, "EHLO trihelm-agent", &[250]).await?;
            smtp_cmd(&mut reader, timeout_s, "STARTTLS", &[220]).await?;
            let tcp = reader.into_inner();
            let tls = smtp_tls(tcp, &target.host).await?;
            let mut reader = BufReader::new(tls);
            smtp_cmd(&mut reader, timeout_s, "EHLO trihelm-agent", &[250]).await?;
            smtp_body(&mut reader, target, &message).await
        }
        EmailSecurity::None => {
            let mut reader = BufReader::new(tcp);
            let (code, text) = smtp_read_reply(&mut reader, timeout_s).await?;
            if code != 220 {
                return Err(format!("SMTP {code}: {text}"));
            }
            smtp_cmd(&mut reader, timeout_s, "EHLO trihelm-agent", &[250]).await?;
            smtp_body(&mut reader, target, &message).await
        }
    }
}

async fn send_email(target: &EmailTarget, subject: &str, body: &str) -> Result<usize, String> {
    let total = Duration::from_secs(target.timeout_s.saturating_mul(4).max(5));
    tokio::time::timeout(total, smtp_exchange(target, subject, body))
        .await
        .map_err(|_| "SMTP: общий таймаут отправки".to_string())??;
    Ok(target.to.len())
}

/// Parse and validate a webhook config for tests/diagnostics.
pub fn validate_webhook_url(url: &str) -> Result<String, String> {
    parse_webhook_url(url).map(|(_, host)| host)
}

/// Build the signing header value for a payload (used by tests and docs).
pub fn signature_header(secret: &str, body: &[u8]) -> String {
    format!("sha256={}", sign(secret, body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webhook_url_validation_and_host_masking() {
        let (_, host) =
            parse_webhook_url("https://hooks.example.com/services/secret-path").unwrap();
        assert_eq!(host, "hooks.example.com");
        let (_, host) = parse_webhook_url("http://127.0.0.1:9000/hook").unwrap();
        assert_eq!(host, "127.0.0.1:9000");
        assert!(parse_webhook_url("http://hooks.example.com/hook").is_err());
        assert!(parse_webhook_url("ftp://example.com/hook").is_err());
        assert!(parse_webhook_url("https://user:pass@example.com/hook").is_err());
        assert!(parse_webhook_url("not a url").is_err());
    }

    #[test]
    fn email_config_validation_rejects_injection_and_insecure_remote() {
        let mut cfg = NotificationSettings::default();
        cfg.email.smtp_host = "smtp.example.com".into();
        cfg.email.from = "trihelm@example.test".into();
        cfg.email.to = vec!["ops@example.test".into()];
        cfg.email.security = "none".into();
        assert!(AlertNotifier::new(&cfg, "srv".into()).is_err());
        cfg.email.security = "starttls".into();
        assert!(AlertNotifier::new(&cfg, "srv".into()).is_ok());
        cfg.email.security = "ssl".into();
        assert!(AlertNotifier::new(&cfg, "srv".into()).is_err());
        cfg.email.security = "starttls".into();
        cfg.email.to = vec!["ops@example.test\r\nBcc: evil@example.test".into()];
        assert!(AlertNotifier::new(&cfg, "srv".into()).is_err());
        cfg.email.to = vec!["not-an-address".into()];
        assert!(AlertNotifier::new(&cfg, "srv".into()).is_err());
        cfg.email.to = vec!["ops@example.test".into()];
        cfg.email.from = "bad\nsender@example.test".into();
        assert!(AlertNotifier::new(&cfg, "srv".into()).is_err());
        // Empty host/to disables email without failing construction.
        cfg.email.smtp_host.clear();
        assert!(AlertNotifier::new(&cfg, "srv".into()).is_ok());
        assert!(
            !AlertNotifier::new(&cfg, "srv".into())
                .unwrap()
                .has_targets()
        );
    }

    #[test]
    fn email_body_dot_stuffs_and_subject_is_encoded() {
        let cfg = NotificationSettings {
            email: EmailConfig {
                smtp_host: "127.0.0.1".into(),
                from: "trihelm@example.test".into(),
                to: vec!["ops@example.test".into()],
                subject_prefix: "[Test]".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        let target = parse_email_target(&cfg).unwrap().unwrap();
        let message = build_message(&target, "привет", "line1\n.dotline\nline3");
        assert!(message.contains("Subject: =?UTF-8?B?"));
        assert!(message.contains("\r\n..dotline\r\n"));
        assert!(message.contains("From: trihelm@example.test"));
        assert!(message.contains("To: ops@example.test"));
    }

    #[test]
    fn signature_is_deterministic_sha256_hmac() {
        let a = signature_header("secret", b"payload");
        let b = signature_header("secret", b"payload");
        let c = signature_header("secret", b"payload2");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert!(a.starts_with("sha256="));
        assert_eq!(a.len(), 7 + 64);
    }
}

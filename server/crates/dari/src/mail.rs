//! SMTP settings (env defaults, overridden by the admin page) and sending via lettre/rustls.
//! Mails are sent from `mail.send` jobs; bodies are stored encrypted in the job payload.

use std::time::Duration;

use anyhow::{Context, anyhow};
use lettre::message::header::ContentType;
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use serde_json::json;
use sqlx::{PgExecutor, PgPool};

use crate::config::Config;
use crate::crypto::{self, Keys};
use crate::jobs;
use crate::validate::single_line;

pub const SMTP_KEYS: [&str; 7] = [
    "smtp_host",
    "smtp_port",
    "smtp_user",
    "smtp_password",
    "smtp_security",
    "smtp_from",
    "smtp_subject_prefix",
];
pub const SMTP_SECURITY: [&str; 3] = ["ssl", "starttls", "none"];

const AAD_SMTP: &[u8] = b"dari:smtp_password";
const AAD_MAIL: &[u8] = b"dari:mail_body";
const ENC_PREFIX: &str = "enc:v1:";

#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct SmtpCfg {
    pub smtp_host: String,
    pub smtp_port: String,
    pub smtp_user: String,
    #[serde(skip)]
    pub smtp_password: String,
    pub smtp_security: String,
    pub smtp_from: String,
    pub smtp_subject_prefix: String,
}

impl SmtpCfg {
    pub fn set(&mut self, key: &str, value: String) {
        match key {
            "smtp_host" => self.smtp_host = value,
            "smtp_port" => self.smtp_port = value,
            "smtp_user" => self.smtp_user = value,
            "smtp_password" => self.smtp_password = value,
            "smtp_security" => self.smtp_security = value,
            "smtp_from" => self.smtp_from = value,
            "smtp_subject_prefix" => self.smtp_subject_prefix = value,
            _ => {}
        }
    }

    pub fn get(&self, key: &str) -> &str {
        match key {
            "smtp_host" => &self.smtp_host,
            "smtp_port" => &self.smtp_port,
            "smtp_user" => &self.smtp_user,
            "smtp_password" => &self.smtp_password,
            "smtp_security" => &self.smtp_security,
            "smtp_from" => &self.smtp_from,
            "smtp_subject_prefix" => &self.smtp_subject_prefix,
            _ => "",
        }
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        match self.smtp_port.parse::<u32>() {
            Ok(p) if (1..65536).contains(&p) => {}
            _ => return Err("invalid_port"),
        }
        if !SMTP_SECURITY.contains(&self.smtp_security.as_str()) {
            return Err("invalid_security");
        }
        Ok(())
    }
}

/// Env defaults overridden by settings rows (password stored encrypted).
pub async fn load_smtp<'e>(ex: impl PgExecutor<'e>, cfg: &Config, keys: &Keys) -> anyhow::Result<SmtpCfg> {
    let e = &cfg.email;
    let mut c = SmtpCfg {
        smtp_host: e.host.clone(),
        smtp_port: e.port.clone(),
        smtp_user: e.user.clone(),
        smtp_password: e.password.clone(),
        smtp_security: if e.use_ssl { "ssl".into() } else { "starttls".into() },
        smtp_from: e.from.clone(),
        smtp_subject_prefix: e.subject_prefix.clone(),
    };
    let rows: Vec<(String, String)> = sqlx::query_as("SELECT key, value FROM settings WHERE key = ANY($1)")
        .bind(SMTP_KEYS.as_slice())
        .fetch_all(ex)
        .await?;
    for (k, v) in rows {
        if k == "smtp_password" {
            let pw = match v.strip_prefix(ENC_PREFIX) {
                Some(enc) => crypto::open_str(&keys.secretbox, AAD_SMTP, enc).context("decrypting smtp password")?,
                None => v, // legacy plaintext value from Django
            };
            c.set(&k, pw);
        } else {
            c.set(&k, v);
        }
    }
    Ok(c)
}

pub fn encrypt_smtp_password(keys: &Keys, pw: &str) -> anyhow::Result<String> {
    if pw.is_empty() {
        return Ok(String::new());
    }
    Ok(format!("{ENC_PREFIX}{}", crypto::seal_str(&keys.secretbox, AAD_SMTP, pw)?))
}

pub async fn send(smtp: &SmtpCfg, to: &str, subject: &str, body: &str) -> anyhow::Result<()> {
    if smtp.smtp_host.is_empty() {
        anyhow::bail!("SMTP host not configured");
    }
    let port: u16 = smtp.smtp_port.parse().map_err(|_| anyhow!("invalid SMTP port"))?;
    let subject = single_line(subject);
    let full_subject = if smtp.smtp_subject_prefix.is_empty() {
        subject
    } else {
        format!("{} {}", single_line(&smtp.smtp_subject_prefix), subject)
    };
    let msg = Message::builder()
        .from(smtp.smtp_from.parse().map_err(|_| anyhow!("invalid From address"))?)
        .to(to.parse().map_err(|_| anyhow!("invalid recipient address"))?)
        .subject(full_subject)
        .header(ContentType::TEXT_PLAIN)
        .body(body.to_string())
        .context("building message")?;
    let builder = match smtp.smtp_security.as_str() {
        "ssl" => AsyncSmtpTransport::<Tokio1Executor>::relay(&smtp.smtp_host)?,
        "starttls" => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&smtp.smtp_host)?,
        _ => AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&smtp.smtp_host),
    };
    let mut builder = builder.port(port).timeout(Some(Duration::from_secs(15)));
    if !smtp.smtp_user.is_empty() {
        builder = builder.credentials(Credentials::new(smtp.smtp_user.clone(), smtp.smtp_password.clone()));
    }
    let transport = builder.build();
    transport.send(msg).await.context("SMTP send")?;
    Ok(())
}

/// Queue one mail (the body may contain a token: encrypted at rest).
pub async fn enqueue<'e>(ex: impl PgExecutor<'e>, keys: &Keys, to: &str, subject: &str, body: &str) -> anyhow::Result<()> {
    enqueue_with_prefix(ex, keys, to, subject, body, None).await
}

/// `prefix`: the subject prefix instead of the configured one (`Some("")`: none).
pub async fn enqueue_with_prefix<'e>(
    ex: impl PgExecutor<'e>,
    keys: &Keys,
    to: &str,
    subject: &str,
    body: &str,
    prefix: Option<&str>,
) -> anyhow::Result<()> {
    let body_enc = crypto::seal_str(&keys.secretbox, AAD_MAIL, body)?;
    let mut payload = json!({ "to": to, "subject": subject, "body_enc": body_enc });
    if let Some(p) = prefix {
        payload["subject_prefix"] = json!(p);
    }
    jobs::enqueue(ex, jobs::SERVE, jobs::MAIL_SEND, payload).await?;
    Ok(())
}

/// Handler for `mail.send`.
pub async fn run_job(pool: &PgPool, cfg: &Config, keys: &Keys, payload: &serde_json::Value) -> anyhow::Result<()> {
    let to = payload["to"].as_str().context("to")?;
    let subject = payload["subject"].as_str().unwrap_or_default();
    let body = crypto::open_str(&keys.secretbox, AAD_MAIL, payload["body_enc"].as_str().context("body")?)?;
    let mut smtp = load_smtp(pool, cfg, keys).await?;
    if let Some(p) = payload["subject_prefix"].as_str() {
        smtp.smtp_subject_prefix = p.to_string();
    }
    send(&smtp, to, subject, &body).await
}

pub fn lang_ko(lang: &str) -> bool {
    lang != "en"
}

pub fn verification_mail(public_url: &str, token: &str, lang: &str) -> (String, String) {
    let url = format!("{public_url}/verify-email?key={token}");
    if lang_ko(lang) {
        ("이메일 인증".into(), format!("아래 링크를 클릭하여 이메일 주소를 인증해 주세요:\n\n{url}"))
    } else {
        ("Email Verification".into(), format!("Please click the link below to verify your email address:\n\n{url}"))
    }
}

pub fn otp_setup_mail(public_url: &str, token: &str, lang: &str) -> (String, String) {
    let url = format!("{public_url}/otp-setup?key={token}");
    if lang_ko(lang) {
        (
            "OTP 설정".into(),
            format!("아래 링크에서 OTP를 설정해 주세요 (1시간 동안 유효):\n\n{url}\n\n이 요청을 하지 않았다면 이 이메일을 무시하세요. 기존 OTP는 새 OTP가 설정될 때까지 그대로 사용됩니다."),
        )
    } else {
        (
            "OTP Setup".into(),
            format!("Please set up your OTP at the link below (valid for 1 hour):\n\n{url}\n\nIf you did not request this, please ignore this email. Your current OTP keeps working until a new one is set up."),
        )
    }
}

pub fn reset_mail(public_url: &str, token: &str, lang: &str) -> (String, String) {
    let url = format!("{public_url}/reset-password?token={token}");
    if lang_ko(lang) {
        (
            "비밀번호 재설정".into(),
            format!("아래 링크를 클릭하여 비밀번호를 재설정해 주세요 (1시간 동안 유효):\n\n{url}\n\n이 요청을 하지 않았다면 이 이메일을 무시하세요."),
        )
    } else {
        (
            "Password Reset".into(),
            format!("Please click the link below to reset your password (valid for 1 hour):\n\n{url}\n\nIf you did not request this, please ignore this email."),
        )
    }
}

/// Verified affiliation from the identity plugin: number, department, position, status, active.
pub type Affiliation = (String, String, String, String, bool);

pub fn approval_mail(
    public_url: &str,
    username: &str,
    name: &str,
    email: &str,
    aff: Option<&Affiliation>,
    lang: &str,
) -> (String, String) {
    let url = format!("{public_url}/admin/users");
    let name = single_line(name);
    let ko = lang_ko(lang);
    let aff = aff
        .map(|(id, department, position, status, active)| {
            let status = match (status.is_empty(), *active, ko) {
                (false, _, _) => status.clone(),
                (true, true, true) => "재학/재직".to_string(),
                (true, false, true) => "재학/재직 아님".to_string(),
                (true, true, false) => "active".to_string(),
                (true, false, false) => "not active".to_string(),
            };
            if ko {
                format!("학번/교번: {id}\n학과: {department}\n직위: {position}\n재학 여부: {status}\n")
            } else {
                format!("ID number: {id}\nDepartment: {department}\nPosition: {position}\nStatus: {status}\n")
            }
        })
        .unwrap_or_default();
    if ko {
        (
            "새 사용자 승인 요청".into(),
            format!("새로운 사용자가 가입했습니다. 승인이 필요합니다.\n\n아이디: {username}\n이름: {name}\n이메일: {email}\n{aff}\n사용자 관리 페이지에서 승인할 수 있습니다:\n{url}"),
        )
    } else {
        (
            "New User Approval Required".into(),
            format!("A new user has registered and requires approval.\n\nUsername: {username}\nName: {name}\nEmail: {email}\n{aff}\nYou can approve the user from the admin panel:\n{url}"),
        )
    }
}

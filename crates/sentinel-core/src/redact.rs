use std::borrow::Cow;
use std::sync::OnceLock;

use regex::Regex;

/// Compiled secret-masking pattern rules (linear-time Rust `regex`).
struct RedactionPatterns {
    bearer: Regex,
    jwt: Regex,
    aws_key: Regex,
    kv_secret: Regex,
}

fn patterns() -> &'static RedactionPatterns {
    static PATS: OnceLock<RedactionPatterns> = OnceLock::new();
    PATS.get_or_init(|| RedactionPatterns {
        bearer: Regex::new(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}").expect("valid bearer regex"),
        jwt: Regex::new(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}")
            .expect("valid jwt regex"),
        aws_key: Regex::new(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b").expect("valid aws regex"),
        kv_secret: Regex::new(
            r#"(?i)\b(password|passwd|pwd|secret|client_secret|api_key|apikey|token|access_token|refresh_token)(\s*[:=]\s*)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s,;]+)"#,
        )
        .expect("valid kv regex"),
    })
}

/// Applies heuristic best-effort masking for common secret patterns in untrusted log text.
/// Returns `Cow::Borrowed` without heap allocation when no secret pattern matches.
pub fn mask_secrets(line: &str) -> Cow<'_, str> {
    if line.is_empty() {
        return Cow::Borrowed(line);
    }
    let pats = patterns();
    let has_match = pats.bearer.is_match(line)
        || pats.jwt.is_match(line)
        || pats.aws_key.is_match(line)
        || pats.kv_secret.is_match(line);
    if !has_match {
        return Cow::Borrowed(line);
    }

    let step1 = pats.bearer.replace_all(line, "Bearer [REDACTED]");
    let step2 = pats.jwt.replace_all(&step1, "[REDACTED_JWT]");
    let step3 = pats.aws_key.replace_all(&step2, "[REDACTED_AWS_KEY]");
    let step4 = pats.kv_secret.replace_all(&step3, "${1}${2}••••••••");
    Cow::Owned(step4.into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_common_secrets_and_preserves_plain_lines() {
        let plain = "2026-12-03 INFO listening on :8080";
        assert!(matches!(mask_secrets(plain), Cow::Borrowed(_)));
        assert_eq!(mask_secrets(plain), plain);

        let kv = "12:04:16 INFO auth ok user=svc password=supersecretvalue";
        let masked_kv = mask_secrets(kv);
        assert!(!masked_kv.contains("supersecretvalue"));
        assert!(masked_kv.contains("password=••••••••"));

        let bearer = "Authorization: Bearer abcdefghijklmnopqrstuvwxyz123";
        let masked_bearer = mask_secrets(bearer);
        assert!(masked_bearer.contains("Bearer [REDACTED]"));
        assert!(!masked_bearer.contains("abcdefghijklmnopqrstuvwxyz"));

        let jwt = "token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart99";
        let masked_jwt = mask_secrets(jwt);
        assert!(!masked_jwt.contains("eyJhbGciOiJIUzI1NiJ9"));
        assert!(!masked_jwt.is_empty());

        let aws = "env AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE";
        let masked_aws = mask_secrets(aws);
        assert!(!masked_aws.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(masked_aws.contains("[REDACTED_AWS_KEY]"));

        let empty_preserved = mask_secrets("api_key=xyz");
        assert_eq!(empty_preserved, "api_key=••••••••");
    }
}

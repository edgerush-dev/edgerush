//! What the tests share: a key set, and tokens its one key signed.

/// A key set, and tokens its one key signed: of `https://idp.example.com/`, expiring at
/// 1,800,003,600, for the audience `orders`, and for `mail`. Ed25519 signatures are
/// the same each time the same key signs, so these are fixed.
pub(crate) const JWKS: &str = r#"{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"test","x":"6kpsY-KcUgq-9VB7Ey7F-ZVHdq6-vnuSQh7qaRRG0iw"}]}"#;
pub(crate) const FOR_ORDERS: &str = "eyJhbGciOiJFZERTQSIsImtpZCI6InRlc3QifQ.eyJpc3MiOiJodHRwczovL2lkcC5leGFtcGxlLmNvbS8iLCJhdWQiOiJvcmRlcnMiLCJleHAiOjE4MDAwMDM2MDB9.DIcKjIrHkIoeUWM2ZQf5fnTMWj9iF3iTd1aU8abT8XTvg1a-Xi9hdvuIlMcLsxIPxYEcwTOaKZlVDqWSbbTaCQ";
/// For `orders` too, with a subject, `248289761001`, and a tenant, `acme`.
pub(crate) const WITH_SUBJECT: &str = "eyJhbGciOiJFZERTQSIsImtpZCI6InRlc3QifQ.eyJpc3MiOiJodHRwczovL2lkcC5leGFtcGxlLmNvbS8iLCJzdWIiOiIyNDgyODk3NjEwMDEiLCJhdWQiOiJvcmRlcnMiLCJ0ZW5hbnQiOiJhY21lIiwiZXhwIjoxODAwMDAzNjAwfQ.fEumc7XiCfZjK4XEOgC6xhc4ftDOZzgH2t2otEzdDkEDGtjpiaY3fb-xtZbj5Rx0P-Ei49JuLQB_H0hQu9euCg";
pub(crate) const FOR_MAIL: &str = "eyJhbGciOiJFZERTQSIsImtpZCI6InRlc3QifQ.eyJpc3MiOiJodHRwczovL2lkcC5leGFtcGxlLmNvbS8iLCJhdWQiOiJtYWlsIiwiZXhwIjoxODAwMDAzNjAwfQ.Kgx7uSqDtekGiE8sY9BBjO77Un-douz-bxlKpLVjg9FyFQYz0NIPLiLeBy1SCnOdcpAkiRliIv9HV9MYQxhJDQ";

use serde_json::Value;

const SENSITIVE_SUBSTRINGS: &[&str] = &[
    "password",
    "secret",
    "token",
    "private_key",
    "api_key",
    "vk_value",
    "totp",
    "credential",
    "authorization",
    "cookie",
];

/// Recursively redacts any sensitive fields before persisting Before/After audit snapshots.
pub fn redact_sensitive_json(input: &Value) -> Value {
    match input {
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                let is_sensitive = SENSITIVE_SUBSTRINGS.iter().any(|s| lower.contains(s))
                    && !lower.ends_with("_prefix")
                    && !lower.ends_with("_count")
                    && !lower.ends_with("_enabled")
                    && !lower.ends_with("_at");
                if is_sensitive {
                    out.insert(k.clone(), Value::String("[REDACTED]".into()));
                } else {
                    out.insert(k.clone(), redact_sensitive_json(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(redact_sensitive_json).collect()),
        other => other.clone(),
    }
}

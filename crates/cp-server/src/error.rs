use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use cp_domain::error::DomainError;

pub struct ApiError(pub DomainError);

impl From<DomainError> for ApiError {
    fn from(e: DomainError) -> Self {
        Self(e)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code, required_perm, retry_after) = match &self.0 {
            DomainError::Validation(_) => (StatusCode::BAD_REQUEST, "validation_error", None, None),
            DomainError::InvariantViolation(_) => {
                (StatusCode::CONFLICT, "invariant_violation", None, None)
            }
            DomainError::NotFound(_) => (StatusCode::NOT_FOUND, "not_found", None, None),
            DomainError::Conflict(_) => (StatusCode::CONFLICT, "conflict", None, None),
            DomainError::Unauthorized(_) => (StatusCode::UNAUTHORIZED, "unauthorized", None, None),
            DomainError::AccountLocked {
                retry_after_secs, ..
            } => (
                StatusCode::LOCKED,
                "account_locked",
                None,
                Some(*retry_after_secs),
            ),
            DomainError::Forbidden { required_perm, .. } => (
                StatusCode::FORBIDDEN,
                "forbidden",
                required_perm.clone(),
                None,
            ),
            DomainError::TokenReuseCompromised => (
                StatusCode::UNAUTHORIZED,
                "token_reuse_compromised",
                None,
                None,
            ),
            DomainError::ServiceUnavailable(_) => {
                (StatusCode::SERVICE_UNAVAILABLE, "service_unavailable", None, None)
            }
            DomainError::Internal(_) => {
                (StatusCode::INTERNAL_SERVER_ERROR, "internal_error", None, None)
            }
        };

        let body = serde_json::json!({
            "error": {
                "code": code,
                "message": self.0.to_string(),
                "required_perm": required_perm,
                "retry_after_secs": retry_after,
            }
        });
        let mut resp = (status, Json(body)).into_response();
        if let Some(secs) = retry_after {
            if let Ok(hv) = HeaderValue::from_str(&secs.to_string()) {
                resp.headers_mut().insert("Retry-After", hv);
            }
        }
        resp
    }
}

pub type ApiResult<T> = Result<T, ApiError>;

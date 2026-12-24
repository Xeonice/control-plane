use axum::http::{header, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use rust_embed::RustEmbed;

#[derive(RustEmbed)]
#[folder = "../../web/dist"]
struct WebAssets;

pub async fn serve_spa(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    if path.starts_with("api/") || path.starts_with("internal/") {
        return (
            StatusCode::NOT_FOUND,
            axum::Json(serde_json::json!({
                "error": { "code": "not_found", "message": format!("API route '/{path}' not found") }
            })),
        )
            .into_response();
    }

    let lookup = if path.is_empty() { "index.html" } else { path };
    if let Some(content) = WebAssets::get(lookup) {
        return build_asset_response(lookup, content.data.into_owned());
    }

    // SPA client-side route fallback -> index.html
    if let Some(index) = WebAssets::get("index.html") {
        return build_asset_response("index.html", index.data.into_owned());
    }

    (StatusCode::NOT_FOUND, "Console assets not built").into_response()
}

fn build_asset_response(path: &str, bytes: Vec<u8>) -> Response {
    let mime = mime_guess::from_path(path).first_or_octet_stream();
    let cache = if path.starts_with("assets/") {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, mime.as_ref().to_string()),
            (header::CACHE_CONTROL, cache.to_string()),
        ],
        bytes,
    )
        .into_response()
}

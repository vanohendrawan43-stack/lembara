use crate::state::AppState;
use axum::{
    extract::{Path, State},
    http::{header, StatusCode},
    response::{Html, IntoResponse, Response},
};
use rust_embed::RustEmbed;

#[derive(RustEmbed)]
#[folder = "web/dist"]
struct Assets;

pub async fn serve_index(State(state): State<AppState>) -> Response {
    render_index(&state.config.normalized_entrance())
}

pub async fn serve_static(State(state): State<AppState>, Path(path): Path<String>) -> Response {
    let clean = path.trim_start_matches('/');
    let lower = clean.to_lowercase();
    if lower.ends_with(".map")
        || lower
            .split('/')
            .any(|seg| seg.starts_with('.') && !seg.is_empty())
    {
        return (StatusCode::NOT_FOUND, "Not Found").into_response();
    }
    if let Some(file) = Assets::get(clean) {
        let mime = mime_guess::from_path(clean).first_or_octet_stream();
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, mime.as_ref().to_string())],
            file.data.into_owned(),
        )
            .into_response();
    }
    render_index(&state.config.normalized_entrance())
}

fn render_index(entrance: &str) -> Response {
    match Assets::get("index.html") {
        Some(file) => {
            let html = String::from_utf8_lossy(&file.data);
            let base_href = if entrance == "/" {
                "/".to_string()
            } else {
                format!("{}/", entrance)
            };
            let meta = format!(
                r#"<base href="{}"><meta name="lembara-base" content="{}">"#,
                base_href, entrance
            );
            let injected = if html.contains("</head>") {
                html.replacen("</head>", &format!("  {}\n  </head>", meta), 1)
            } else {
                format!("{}{}", meta, html)
            };
            Html(injected).into_response()
        }
        None => (
            StatusCode::SERVICE_UNAVAILABLE,
            "LEMBARA UI belum dibuild (web/dist tidak ditemukan).",
        )
            .into_response(),
    }
}

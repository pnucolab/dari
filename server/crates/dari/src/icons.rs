//! Site icons: favicon (ICO 16/32/48), PNG 192 and apple-touch-icon 180, converted from the
//! favicon image (setting `favicon`) or, without one, from the logo (setting `logo`). Any of the
//! accepted image types (SVG, PNG, JPEG, GIF, WebP, ICO, BMP) is rasterized here; the result is
//! cached in memory until the settings change.

use std::io::Cursor;
use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use image::codecs::ico::{IcoEncoder, IcoFrame};
use image::imageops::{self, FilterType};
use image::{ExtendedColorType, ImageEncoder, Rgba, RgbaImage};
use sha2::{Digest, Sha256};

use crate::db;
use crate::error::ApiResult;
use crate::state::Shared;

/// Side of the square master image the icons are scaled down from.
const MASTER: u32 = 512;
/// Largest source image accepted (pixels per side).
const MAX_SRC_PX: u32 = 8192;

pub struct Icons {
    /// Short hash of the source image (cache-busting query of the icon links).
    pub version: String,
    pub ico: Vec<u8>,
    pub png: Vec<u8>,
    pub touch: Vec<u8>,
}

/// Cache: `None` = not built yet, `Some(None)` = no source image.
pub type Cache = std::sync::RwLock<Option<Option<Arc<Icons>>>>;

/// `data:<mime>;base64,<data>` -> (mime, bytes).
fn decode_data_url(s: &str) -> Option<(&str, Vec<u8>)> {
    let rest = s.strip_prefix("data:")?;
    let (mime, data) = rest.split_once(";base64,")?;
    let bytes = base64::engine::general_purpose::STANDARD.decode(data).ok()?;
    Some((mime, bytes))
}

/// The source image fitted (aspect kept, centered) into a transparent MASTER x MASTER square.
fn master(mime: &str, bytes: &[u8]) -> Result<RgbaImage, String> {
    if mime == "image/svg+xml" {
        return render_svg(bytes);
    }
    let mut reader = image::ImageReader::new(Cursor::new(bytes)).with_guessed_format().map_err(|e| e.to_string())?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(MAX_SRC_PX);
    limits.max_image_height = Some(MAX_SRC_PX);
    limits.max_alloc = Some(512 * 1024 * 1024);
    reader.limits(limits);
    let img = reader.decode().map_err(|e| e.to_string())?.to_rgba8();
    let (w, h) = img.dimensions();
    if w == 0 || h == 0 {
        return Err("empty image".into());
    }
    let scale = MASTER as f64 / w.max(h) as f64;
    let (nw, nh) = (((w as f64 * scale).round() as u32).max(1), ((h as f64 * scale).round() as u32).max(1));
    let filter = if scale < 1.0 { FilterType::Lanczos3 } else { FilterType::CatmullRom };
    let fitted = imageops::resize(&img, nw, nh, filter);
    let mut out = RgbaImage::new(MASTER, MASTER);
    imageops::overlay(&mut out, &fitted, ((MASTER - nw) / 2).into(), ((MASTER - nh) / 2).into());
    Ok(out)
}

fn render_svg(bytes: &[u8]) -> Result<RgbaImage, String> {
    use resvg::{tiny_skia, usvg};
    let opt = usvg::Options::default();
    // embedded (data:) images only: never read a file named by the SVG
    let resolvers = usvg::Resolvers {
        image_href: usvg::ImageHrefResolver {
            resolve_data: usvg::ImageHrefResolver::default_data_resolver(),
            resolve_string: Box::new(|_, _, _| None),
        },
        ..Default::default()
    };
    let tree = usvg::Tree::from_data(bytes, &opt, &resolvers).map_err(|e| e.to_string())?;
    let size = tree.size();
    let (w, h) = (size.width(), size.height());
    if !(w > 0.0 && h > 0.0) {
        return Err("empty SVG".into());
    }
    let scale = MASTER as f32 / w.max(h);
    let (dx, dy) = ((MASTER as f32 - w * scale) / 2.0, (MASTER as f32 - h * scale) / 2.0);
    let mut pixmap = tiny_skia::Pixmap::new(MASTER, MASTER).ok_or("pixmap")?;
    resvg::render(&tree, tiny_skia::Transform::from_scale(scale, scale).post_translate(dx, dy), &mut pixmap.as_mut());
    RgbaImage::from_raw(MASTER, MASTER, pixmap.take_demultiplied()).ok_or_else(|| "pixmap".into())
}

fn png(img: &RgbaImage) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    image::codecs::png::PngEncoder::new(&mut out)
        .write_image(img.as_raw(), img.width(), img.height(), ExtendedColorType::Rgba8)
        .map_err(|e| e.to_string())?;
    Ok(out)
}

fn scaled(m: &RgbaImage, side: u32) -> RgbaImage {
    imageops::resize(m, side, side, FilterType::Lanczos3)
}

/// Builds the icons from an image data URL.
pub fn build(data_url: &str) -> Result<Icons, String> {
    let (mime, bytes) = decode_data_url(data_url).ok_or("not a base64 data URL")?;
    let m = master(mime, &bytes)?;
    let frames: Vec<RgbaImage> = [16, 32, 48].into_iter().map(|s| scaled(&m, s)).collect();
    let frames = frames
        .iter()
        .map(|f| IcoFrame::as_png(f.as_raw(), f.width(), f.height(), ExtendedColorType::Rgba8))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    let mut ico = Vec::new();
    IcoEncoder::new(&mut ico).encode_images(&frames).map_err(|e| e.to_string())?;
    // iOS fills transparency with black: the touch icon gets a white background
    let mut touch = RgbaImage::from_pixel(180, 180, Rgba([255, 255, 255, 255]));
    imageops::overlay(&mut touch, &scaled(&m, 180), 0, 0);
    let digest = Sha256::digest(data_url.as_bytes());
    Ok(Icons { version: hex::encode(&digest[..6]), ico, png: png(&scaled(&m, 192))?, touch: png(&touch)? })
}

/// Whether the data URL converts into icons (CPU-bound: run on the blocking pool).
pub async fn convertible(data_url: String) -> bool {
    tokio::task::spawn_blocking(move || build(&data_url).map_err(|e| tracing::info!("image not convertible: {e}")).is_ok())
        .await
        .unwrap_or(false)
}

pub fn invalidate(st: &Shared) {
    if let Ok(mut c) = st.icons.write() {
        *c = None;
    }
}

/// The current icons, built on first use after a change.
pub async fn current(st: &Shared) -> ApiResult<Option<Arc<Icons>>> {
    if let Ok(c) = st.icons.read()
        && let Some(v) = c.as_ref()
    {
        return Ok(v.clone());
    }
    let favicon = db::get_setting(&st.pool, "favicon").await?.filter(|v| !v.is_empty());
    let src = match favicon {
        Some(f) => Some(f),
        None => db::get_setting(&st.pool, "logo").await?.filter(|v| !v.is_empty()),
    };
    let icons = match src {
        None => None,
        Some(src) => match tokio::task::spawn_blocking(move || build(&src)).await {
            Ok(Ok(i)) => Some(Arc::new(i)),
            Ok(Err(e)) => {
                tracing::warn!("cannot build the site icons: {e}");
                None
            }
            Err(e) => {
                tracing::error!("icon build task failed: {e}");
                None
            }
        },
    };
    if let Ok(mut c) = st.icons.write() {
        *c = Some(icons.clone());
    }
    Ok(icons)
}

fn serve(icons: Option<Arc<Icons>>, mime: &'static str, pick: fn(&Icons) -> &Vec<u8>) -> Response {
    match icons {
        None => StatusCode::NOT_FOUND.into_response(),
        Some(i) => (
            [
                (header::CONTENT_TYPE, HeaderValue::from_static(mime)),
                (header::CACHE_CONTROL, HeaderValue::from_static("no-cache")),
            ],
            pick(&i).clone(),
        )
            .into_response(),
    }
}

/// `GET /api/favicon.ico`
pub async fn favicon_ico(State(st): State<Shared>) -> ApiResult<Response> {
    match current(&st).await? {
        // the built-in icon, so that pages can always link this one (no default icon flashing first)
        None => Ok((
            [
                (header::CONTENT_TYPE, HeaderValue::from_static("image/x-icon")),
                (header::CACHE_CONTROL, HeaderValue::from_static("no-cache")),
            ],
            DEFAULT_ICO,
        )
            .into_response()),
        some => Ok(serve(some, "image/x-icon", |i| &i.ico)),
    }
}

const DEFAULT_ICO: &[u8] = include_bytes!("../assets/default-favicon.ico");

/// `GET /api/favicon.png`
pub async fn favicon_png(State(st): State<Shared>) -> ApiResult<Response> {
    Ok(serve(current(&st).await?, "image/png", |i| &i.png))
}

/// `GET /api/apple-touch-icon.png`
pub async fn touch_icon(State(st): State<Shared>) -> ApiResult<Response> {
    Ok(serve(current(&st).await?, "image/png", |i| &i.touch))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data_url(mime: &str, bytes: &[u8]) -> String {
        format!("data:{mime};base64,{}", base64::engine::general_purpose::STANDARD.encode(bytes))
    }

    fn check(i: &Icons) {
        let ico = image::load_from_memory_with_format(&i.ico, image::ImageFormat::Ico).unwrap();
        assert_eq!(ico.width(), 48);
        let p = image::load_from_memory(&i.png).unwrap();
        assert_eq!((p.width(), p.height()), (192, 192));
        let t = image::load_from_memory(&i.touch).unwrap().to_rgba8();
        assert_eq!((t.width(), t.height()), (180, 180));
        assert_eq!(t.get_pixel(0, 0).0[3], 255);
        assert_eq!(i.version.len(), 12);
    }

    #[test]
    fn svg() {
        let svg = br##"<svg xmlns="http://www.w3.org/2000/svg" width="40" height="20"><rect width="40" height="20" fill="#0047b4"/></svg>"##;
        let i = build(&data_url("image/svg+xml", svg)).unwrap();
        check(&i);
        // wide image: centered, transparent above and below
        let p = image::load_from_memory(&i.png).unwrap().to_rgba8();
        assert_eq!(p.get_pixel(96, 2).0[3], 0);
        assert_eq!(p.get_pixel(96, 96).0, [0x00, 0x47, 0xb4, 255]);
    }

    #[test]
    fn svg_never_reads_files() {
        let svg = br#"<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" width="10" height="10"><image width="10" height="10" xlink:href="/etc/hostname"/></svg>"#;
        let i = build(&data_url("image/svg+xml", svg)).unwrap();
        let p = image::load_from_memory(&i.png).unwrap().to_rgba8();
        assert!(p.pixels().all(|px| px.0[3] == 0));
    }

    #[test]
    fn raster() {
        let img = RgbaImage::from_pixel(7, 3, Rgba([0, 182, 0, 255]));
        let i = build(&data_url("image/png", &png(&img).unwrap())).unwrap();
        check(&i);
        // ICO in, too
        let j = build(&data_url("image/x-icon", &i.ico)).unwrap();
        check(&j);
    }

    #[test]
    fn rejects() {
        assert!(build("data:image/png;base64,iVBORw0KGgo=").is_err());
        assert!(build(&data_url("image/svg+xml", b"<html></html>")).is_err());
        assert!(build("https://example.org/a.png").is_err());
    }
}

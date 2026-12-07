use anyhow::Result;
use jpeg_encoder::{ColorType, Encoder};
use pe_common::protocol::ScreenFramePacket;

/// Stateful GDI screen capturer with dirty-bounding-box differential JPEG compression.
/// Uses pure Win32 GDI so it works reliably on bare WinPE (Microsoft Basic Display Adapter).
pub struct ScreenCapturer {
    prev_rgb: Vec<u8>,
    prev_w: usize,
    prev_h: usize,
}

impl ScreenCapturer {
    pub fn new() -> Self {
        Self {
            prev_rgb: Vec::new(),
            prev_w: 0,
            prev_h: 0,
        }
    }

    #[allow(dead_code)]
    pub fn reset(&mut self) {
        self.prev_rgb.clear();
        self.prev_w = 0;
        self.prev_h = 0;
    }

    pub fn capture_diff(
        &mut self,
        quality: u8,
        force_keyframe: bool,
    ) -> Result<Option<ScreenFramePacket>> {
        let (w, h, rgb) = match capture_gdi_rgb() {
            Ok((w, h, rgb)) if w > 0 && h > 0 => (w, h, rgb),
            Err(e) => {
                // Headless PC (no monitor plugged in), locked desktop, or restricted display session:
                // emit a lightweight dark placeholder frame once so the remote viewer stays alive
                // while the remote CMD shell remains fully usable.
                if !force_keyframe && self.prev_w == 640 && self.prev_h == 360 {
                    return Ok(None);
                }
                tracing::warn!("GDI screen capture unavailable ({e:#}); sending headless placeholder frame");
                (640, 360, render_headless_placeholder_rgb(640, 360))
            }
            _ => return Ok(None),
        };

        let need_full = force_keyframe
            || self.prev_w != w
            || self.prev_h != h
            || self.prev_rgb.len() != rgb.len();

        if need_full {
            let jpeg = encode_jpeg_rect(&rgb, w, 0, 0, w, h, quality)?;
            self.prev_w = w;
            self.prev_h = h;
            self.prev_rgb = rgb;
            return Ok(Some(ScreenFramePacket {
                screen_w: w as u16,
                screen_h: h as u16,
                x: 0,
                y: 0,
                w: w as u16,
                h: h as u16,
                is_full: true,
                jpeg,
            }));
        }

        // Compute tight dirty bounding box across 16px blocks for fast diffing
        let mut min_x = w;
        let mut min_y = h;
        let mut max_x = 0usize;
        let mut max_y = 0usize;
        let stride = w * 3;
        let block = 16usize;

        let mut y = 0;
        while y < h {
            let bh = (h - y).min(block);
            let mut x = 0;
            while x < w {
                let bw = (w - x).min(block);
                let mut changed = false;
                for row in 0..bh {
                    let off = (y + row) * stride + x * 3;
                    let end = off + bw * 3;
                    if self.prev_rgb[off..end] != rgb[off..end] {
                        changed = true;
                        break;
                    }
                }
                if changed {
                    min_x = min_x.min(x);
                    min_y = min_y.min(y);
                    max_x = max_x.max(x + bw);
                    max_y = max_y.max(y + bh);
                }
                x += block;
            }
            y += block;
        }

        if min_x >= max_x || min_y >= max_y {
            return Ok(None); // Screen unchanged -> 0 bytes sent!
        }

        let dirty_w = max_x - min_x;
        let dirty_h = max_y - min_y;
        let is_full = (dirty_w * dirty_h * 100) / (w * h).max(1) >= 75;

        let (rx, ry, rw, rh) = if is_full {
            (0, 0, w, h)
        } else {
            (min_x, min_y, dirty_w, dirty_h)
        };

        let jpeg = encode_jpeg_rect(&rgb, w, rx, ry, rw, rh, quality)?;
        self.prev_rgb = rgb;

        Ok(Some(ScreenFramePacket {
            screen_w: w as u16,
            screen_h: h as u16,
            x: rx as u16,
            y: ry as u16,
            w: rw as u16,
            h: rh as u16,
            is_full,
            jpeg,
        }))
    }
}

fn encode_jpeg_rect(
    full_rgb: &[u8],
    full_w: usize,
    x: usize,
    y: usize,
    w: usize,
    h: usize,
    quality: u8,
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(w * h / 4);
    let q = quality.clamp(20, 95);
    let encoder = Encoder::new(&mut out, q);

    if x == 0 && w == full_w {
        let start = y * full_w * 3;
        let end = (y + h) * full_w * 3;
        encoder.encode(&full_rgb[start..end], w as u16, h as u16, ColorType::Rgb)?;
    } else {
        let mut sub = Vec::with_capacity(w * h * 3);
        let stride = full_w * 3;
        for row in y..(y + h) {
            let off = row * stride + x * 3;
            sub.extend_from_slice(&full_rgb[off..off + w * 3]);
        }
        encoder.encode(&sub, w as u16, h as u16, ColorType::Rgb)?;
    }

    Ok(out)
}

#[cfg(windows)]
fn capture_gdi_rgb() -> Result<(usize, usize, Vec<u8>)> {
    crate::desktop::switch_to_input_desktop();

    use windows_sys::Win32::Graphics::Gdi::{
        BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject, GetDC,
        GetDIBits, ReleaseDC, SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS,
        SRCCOPY,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetSystemMetrics, SM_CXSCREEN, SM_CXVIRTUALSCREEN, SM_CYSCREEN, SM_CYVIRTUALSCREEN,
        SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN,
    };

    unsafe {
        let mut vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
        let mut vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
        let mut w = GetSystemMetrics(SM_CXVIRTUALSCREEN).max(0) as usize;
        let mut h = GetSystemMetrics(SM_CYVIRTUALSCREEN).max(0) as usize;
        if w == 0 || h == 0 {
            vx = 0;
            vy = 0;
            w = GetSystemMetrics(SM_CXSCREEN).max(0) as usize;
            h = GetSystemMetrics(SM_CYSCREEN).max(0) as usize;
        }
        if w == 0 || h == 0 {
            return Ok((0, 0, Vec::new()));
        }

        let hdc_screen = GetDC(std::ptr::null_mut());
        if hdc_screen.is_null() {
            anyhow::bail!("GetDC failed");
        }
        let hdc_mem = CreateCompatibleDC(hdc_screen);
        let hbm = CreateCompatibleBitmap(hdc_screen, w as i32, h as i32);
        let old_obj = SelectObject(hdc_mem, hbm);

        let blt_ok = BitBlt(
            hdc_mem,
            0,
            0,
            w as i32,
            h as i32,
            hdc_screen,
            vx,
            vy,
            SRCCOPY,
        );

        // Win32 GDI requires unselecting the bitmap from hdc_mem BEFORE calling GetDIBits!
        SelectObject(hdc_mem, old_obj);

        let mut bmi: BITMAPINFO = std::mem::zeroed();
        bmi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
        bmi.bmiHeader.biWidth = w as i32;
        bmi.bmiHeader.biHeight = -(h as i32); // Top-down DIB
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32; // BGRA 32-bit aligned
        bmi.bmiHeader.biCompression = BI_RGB;

        let mut bgra = vec![0u8; w * h * 4];
        let lines = if blt_ok != 0 {
            GetDIBits(
                hdc_mem,
                hbm,
                0,
                h as u32,
                bgra.as_mut_ptr() as *mut _,
                &mut bmi,
                DIB_RGB_COLORS,
            )
        } else {
            0
        };

        DeleteObject(hbm);
        DeleteDC(hdc_mem);
        ReleaseDC(std::ptr::null_mut(), hdc_screen);

        if blt_ok == 0 {
            anyhow::bail!("BitBlt failed");
        }
        if lines == 0 {
            anyhow::bail!("GetDIBits failed");
        }

        // Convert BGRA -> RGB
        let mut rgb = Vec::with_capacity(w * h * 3);
        for px in bgra.chunks_exact(4) {
            rgb.push(px[2]); // R
            rgb.push(px[1]); // G
            rgb.push(px[0]); // B
        }
        Ok((w, h, rgb))
    }
}

#[cfg(not(windows))]
fn capture_gdi_rgb() -> Result<(usize, usize, Vec<u8>)> {
    Ok((0, 0, Vec::new()))
}

fn render_headless_placeholder_rgb(w: usize, h: usize) -> Vec<u8> {
    let mut rgb = vec![0u8; w * h * 3];
    for y in 0..h {
        for x in 0..w {
            let idx = (y * w + x) * 3;
            let border = x < 4 || x >= w - 4 || y < 4 || y >= h - 4;
            let grid = (x % 32 == 0) || (y % 32 == 0);
            if border {
                rgb[idx] = 59;
                rgb[idx + 1] = 130;
                rgb[idx + 2] = 246;
            } else if grid {
                rgb[idx] = 24;
                rgb[idx + 1] = 32;
                rgb[idx + 2] = 44;
            } else {
                rgb[idx] = 15;
                rgb[idx + 1] = 20;
                rgb[idx + 2] = 28;
            }
        }
    }
    rgb
}

//! Program icons for the screens: the icon inside a program file, as a PNG.
//! Runs in the tray (the user's desktop session), on worker threads.

use windows::core::HSTRING;
use windows::Win32::Graphics::Gdi::{
    CreateCompatibleDC, DeleteDC, DeleteObject, GetDIBits, GetObjectW, BITMAP, BITMAPINFO, BITMAPINFOHEADER, BI_RGB,
    DIB_RGB_COLORS, HGDIOBJ,
};
use windows::Win32::UI::Shell::SHDefExtractIconW;
use windows::Win32::UI::WindowsAndMessaging::{DestroyIcon, GetIconInfo, HICON, ICONINFO};

/// The program's icon at `size` pixels, or None (no file, no icon, or "System").
pub fn png_for(path: &str, size: u32) -> Option<Vec<u8>> {
    if !path.contains('\\') {
        return None;
    }
    unsafe {
        let mut icon = HICON::default();
        let r = SHDefExtractIconW(&HSTRING::from(path), 0, 0, Some(&mut icon), None, size & 0xFFFF);
        if r.is_err() || icon.is_invalid() {
            return None;
        }
        let png = to_png(icon);
        let _ = DestroyIcon(icon);
        png
    }
}

unsafe fn to_png(icon: HICON) -> Option<Vec<u8>> {
    let (w, h, px) = rgba(icon)?;
    Some(crate::png::encode(w as u32, h as u32, &px))
}

/// An icon's pixels: (width, height, RGBA rows top to bottom).
unsafe fn rgba(icon: HICON) -> Option<(i32, i32, Vec<u8>)> {
    let mut info = ICONINFO::default();
    GetIconInfo(icon, &mut info).ok()?;
    let result = (|| {
        if info.hbmColor.is_invalid() {
            return None; // monochrome icon: skip
        }
        let mut bm = BITMAP::default();
        if GetObjectW(HGDIOBJ(info.hbmColor.0), std::mem::size_of::<BITMAP>() as i32, Some(&mut bm as *mut _ as *mut _)) == 0 {
            return None;
        }
        let (w, h) = (bm.bmWidth, bm.bmHeight);
        if w <= 0 || h <= 0 || w > 256 || h > 256 {
            return None;
        }
        let dc = CreateCompatibleDC(None);
        let read = |bmp| {
            let mut bmi = BITMAPINFO {
                bmiHeader: BITMAPINFOHEADER {
                    biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                    biWidth: w,
                    biHeight: -h, // rows top to bottom
                    biPlanes: 1,
                    biBitCount: 32,
                    biCompression: BI_RGB.0,
                    ..Default::default()
                },
                ..Default::default()
            };
            let mut buf = vec![0u8; (w * h * 4) as usize];
            let lines = GetDIBits(dc, bmp, 0, h as u32, Some(buf.as_mut_ptr() as *mut _), &mut bmi, DIB_RGB_COLORS);
            (lines == h).then_some(buf)
        };
        let color = read(info.hbmColor);
        // Old icons have no alpha: transparency comes from the mask (white = transparent).
        let mask = color.as_ref().filter(|c| c.chunks(4).all(|p| p[3] == 0)).and_then(|_| read(info.hbmMask));
        let _ = DeleteDC(dc);
        let mut px = color?;
        for (i, p) in px.chunks_mut(4).enumerate() {
            p.swap(0, 2); // BGRA -> RGBA
            if let Some(m) = &mask {
                p[3] = if m[i * 4] == 0 { 255 } else { 0 };
            }
        }
        Some((w, h, px))
    })();
    if !info.hbmColor.is_invalid() {
        let _ = DeleteObject(HGDIOBJ(info.hbmColor.0));
    }
    if !info.hbmMask.is_invalid() {
        let _ = DeleteObject(HGDIOBJ(info.hbmMask.0));
    }
    result
}

// ---- the tray icon: the shield, with a red circle and the number of programs waiting

use windows::Win32::Graphics::Gdi::{
    CreateBitmap, CreateDIBSection, CreateFontW, DrawTextW, GdiFlush, SelectObject, SetBkMode, SetTextColor, CLIP_DEFAULT_PRECIS,
    DEFAULT_CHARSET, DEFAULT_PITCH, DT_CENTER, DT_SINGLELINE, DT_VCENTER, FW_BOLD, ANTIALIASED_QUALITY, OUT_DEFAULT_PRECIS, TRANSPARENT,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateIconIndirect, GetSystemMetrics, LoadImageW, IDI_SHIELD, IMAGE_ICON, LR_SHARED, SM_CXSMICON,
};

/// A 32-bit top-down bitmap and its pixels.
unsafe fn dib(size: i32) -> Option<(windows::Win32::Graphics::Gdi::HBITMAP, *mut u8)> {
    let bmi = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: size,
            biHeight: -size,
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB.0,
            ..Default::default()
        },
        ..Default::default()
    };
    let mut bits: *mut core::ffi::c_void = std::ptr::null_mut();
    let bmp = CreateDIBSection(None, &bmi, DIB_RGB_COLORS, &mut bits, None, 0).ok()?;
    if bits.is_null() {
        return None;
    }
    std::ptr::write_bytes(bits as *mut u8, 0, (size * size * 4) as usize);
    Some((bmp, bits as *mut u8))
}

/// How much of each pixel the text covers (0..255), drawn white on black by GDI.
unsafe fn text_mask(size: i32, text: &str, rect: windows::Win32::Foundation::RECT, height: i32) -> Vec<u8> {
    let mut out = vec![0u8; (size * size) as usize];
    let Some((bmp, bits)) = dib(size) else { return out };
    let dc = CreateCompatibleDC(None);
    let old = SelectObject(dc, HGDIOBJ(bmp.0));
    let font = CreateFontW(-height, 0, 0, 0, FW_BOLD.0 as i32, 0, 0, 0, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
        ANTIALIASED_QUALITY, DEFAULT_PITCH.0 as u32, windows::core::w!("Segoe UI"));
    let old_font = SelectObject(dc, HGDIOBJ(font.0));
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, windows::Win32::Foundation::COLORREF(0x00FF_FFFF));
    let mut t: Vec<u16> = text.encode_utf16().collect();
    let mut r = rect;
    DrawTextW(dc, &mut t, &mut r, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    let _ = GdiFlush();
    let px = std::slice::from_raw_parts(bits, (size * size * 4) as usize);
    for (i, o) in out.iter_mut().enumerate() {
        *o = px[i * 4].max(px[i * 4 + 1]).max(px[i * 4 + 2]);
    }
    SelectObject(dc, old_font);
    SelectObject(dc, old);
    let _ = DeleteObject(HGDIOBJ(font.0));
    let _ = DeleteDC(dc);
    let _ = DeleteObject(HGDIOBJ(bmp.0));
    out
}

/// An icon drawn by Windows at `size`, as straight RGBA.
unsafe fn drawn(icon: HICON, size: i32) -> Option<Vec<u8>> {
    use windows::Win32::UI::WindowsAndMessaging::{DrawIconEx, DI_NORMAL};
    let (bmp, bits) = dib(size)?;
    let dc = CreateCompatibleDC(None);
    let old = SelectObject(dc, HGDIOBJ(bmp.0));
    let ok = DrawIconEx(dc, 0, 0, icon, size, size, 0, None, DI_NORMAL).is_ok();
    let _ = GdiFlush();
    let src = std::slice::from_raw_parts(bits, (size * size * 4) as usize);
    let mut px = vec![0u8; src.len()];
    for (o, p) in px.chunks_mut(4).zip(src.chunks(4)) {
        let a = p[3] as u32;
        let un = |c: u8| if a == 0 { 0 } else { ((c as u32 * 255 + a / 2) / a).min(255) as u8 };
        o.copy_from_slice(&[un(p[2]), un(p[1]), un(p[0]), p[3]]);
    }
    SelectObject(dc, old);
    let _ = DeleteDC(dc);
    let _ = DeleteObject(HGDIOBJ(bmp.0));
    ok.then_some(px)
}

/// NetVeto's own icon (the V shield, res/netveto.ico), at `size` pixels: the lighter one for a
/// dark background. Built into every program (resources 1 and 2).
pub fn brand_icon(size: i32, dark: bool) -> Option<HICON> {
    unsafe {
        let module = windows::Win32::System::LibraryLoader::GetModuleHandleW(None).ok()?;
        let id = windows::core::PCWSTR(if dark { 2 } else { 1 } as usize as *const u16);
        LoadImageW(Some(module.into()), id, IMAGE_ICON, size, size, Default::default()).ok().map(|h| HICON(h.0))
    }
}

/// The icon next to the clock: the V shield, and when programs wait, a red circle with how many.
pub fn tray_icon(waiting: usize) -> Option<HICON> {
    unsafe {
        let size = GetSystemMetrics(SM_CXSMICON).max(16);
        let ours = brand_icon(size, super::webview::taskbar_dark());
        let shield = match ours {
            Some(i) => i,
            None => HICON(LoadImageW(None, IDI_SHIELD, IMAGE_ICON, size, size, LR_SHARED).ok()?.0),
        };
        // The shield's pixels: read from the icon, or else drawn by Windows into our own bitmap.
        let px = match rgba(shield) {
            Some((w, h, px)) if w == size && h == size => Some(px),
            _ => drawn(shield, size),
        };
        if ours.is_some() {
            let _ = windows::Win32::UI::WindowsAndMessaging::DestroyIcon(shield);
        }
        let mut px = px?;
        if waiting > 0 {
            let s = size as f32;
            let r = (s * 0.34).max(5.0);
            let (cx, cy) = (s - r, s - r);
            for y in 0..size {
                for x in 0..size {
                    let d = (((x as f32 + 0.5) - cx).powi(2) + ((y as f32 + 0.5) - cy).powi(2)).sqrt();
                    let a = (r + 0.5 - d).clamp(0.0, 1.0);
                    if a <= 0.0 {
                        continue;
                    }
                    // A thin white ring keeps the circle apart from the shield and the taskbar.
                    let (cr, cg, cb) = if d > r - 1.2 { (255.0, 255.0, 255.0) } else { (0xD9 as f32, 0x2D as f32, 0x20 as f32) };
                    let i = ((y * size + x) * 4) as usize;
                    let da = px[i + 3] as f32 / 255.0;
                    let oa = a + da * (1.0 - a);
                    for (k, c) in [cr, cg, cb].into_iter().enumerate() {
                        px[i + k] = ((c * a + px[i + k] as f32 * da * (1.0 - a)) / oa.max(1e-3)) as u8;
                    }
                    px[i + 3] = (oa * 255.0) as u8;
                }
            }
            let text = if waiting > 9 { "9+".to_string() } else { waiting.to_string() };
            let rect = windows::Win32::Foundation::RECT {
                left: (cx - r) as i32, top: (cy - r) as i32 - 1, right: (cx + r) as i32 + 1, bottom: (cy + r) as i32 + 1,
            };
            let mask = text_mask(size, &text, rect, ((r * if waiting > 9 { 1.25 } else { 1.55 }) as i32).max(7));
            for (j, m) in mask.iter().enumerate() {
                if *m == 0 {
                    continue;
                }
                let a = *m as f32 / 255.0;
                let i = j * 4;
                for k in 0..3 {
                    px[i + k] = (255.0 * a + px[i + k] as f32 * (1.0 - a)) as u8;
                }
            }
        }
        // RGBA -> BGRA, into an icon.
        let (color, bits) = dib(size)?;
        let out = std::slice::from_raw_parts_mut(bits, (size * size * 4) as usize);
        for (o, p) in out.chunks_mut(4).zip(px.chunks(4)) {
            o.copy_from_slice(&[p[2], p[1], p[0], p[3]]);
        }
        let mask = CreateBitmap(size, size, 1, 1, None);
        let info = ICONINFO { fIcon: true.into(), xHotspot: 0, yHotspot: 0, hbmMask: mask, hbmColor: color };
        let icon = CreateIconIndirect(&info).ok();
        let _ = DeleteObject(HGDIOBJ(color.0));
        let _ = DeleteObject(HGDIOBJ(mask.0));
        icon
    }
}

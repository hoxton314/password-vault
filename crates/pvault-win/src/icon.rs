//! An `HICON` from ARGB32 pixels (the tray's key mark, `crate::tray`), and the icon sizes Windows
//! asks for.
//!
//! A 32-bit top-down DIB section with straight alpha as the colour bitmap plus a monochrome AND
//! mask, through `CreateIconIndirect` (MS docs, "Icons": a 32-bpp colour bitmap carries its own
//! alpha; the mask is used only where alpha isn't). `CreateIconIndirect` copies both bitmaps, so
//! they are deleted right after.

use std::io;

use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CreateBitmap, CreateDIBSection, DIB_RGB_COLORS,
    DeleteObject, HBITMAP,
};
use windows_sys::Win32::UI::HiDpi::{GetDpiForWindow, GetSystemMetricsForDpi};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateIconIndirect, DestroyIcon, GetSystemMetrics, HICON, ICONINFO, SM_CXSMICON,
};

use crate::tray::{and_mask, argb_to_bgra, icon_size};

/// An icon this process created; destroyed on drop.
#[derive(Debug)]
pub struct OwnedIcon(HICON);

// SAFETY: an HICON is a USER handle usable from any thread of the process; we own it exclusively.
unsafe impl Send for OwnedIcon {}

impl OwnedIcon {
    /// The handle (valid while `self` lives).
    pub fn handle(&self) -> HICON {
        self.0
    }

    /// Creates a `size`×`size` icon from ARGB32 pixels (`[A, R, G, B]`, top-down, straight alpha).
    pub fn from_argb(argb: &[u8], size: u32) -> io::Result<Self> {
        let bgra = argb_to_bgra(argb, size)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "icon pixel count"))?;
        let mask = and_mask(argb, size)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "icon pixel count"))?;
        let side = size as i32;
        let bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: side,
                // Negative: top-down rows, as the pixels are.
                biHeight: -side,
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut bits: *mut core::ffi::c_void = std::ptr::null_mut();
        // SAFETY: `bmi` is a valid 32-bpp BITMAPINFO; DIB_RGB_COLORS needs no DC (null); `bits`
        // receives the section's pixel pointer; no file mapping.
        let color = unsafe {
            CreateDIBSection(
                std::ptr::null_mut(),
                &bmi,
                DIB_RGB_COLORS,
                &mut bits,
                std::ptr::null_mut(),
                0,
            )
        };
        if color.is_null() || bits.is_null() {
            let e = io::Error::last_os_error();
            if !color.is_null() {
                // SAFETY: a bitmap we just created.
                unsafe { DeleteObject(color) };
            }
            return Err(e);
        }
        // SAFETY: the section holds exactly size² 32-bit pixels (`bmi`), which is `bgra.len()`
        // bytes (checked by argb_to_bgra); the regions don't overlap.
        unsafe {
            std::ptr::copy_nonoverlapping(bgra.as_ptr(), bits.cast::<u8>(), bgra.len());
        }
        // SAFETY: `mask` has size rows of 16-bit-aligned 1-bpp scanlines (and_mask), as
        // CreateBitmap expects; it is copied.
        let mask_bmp: HBITMAP = unsafe { CreateBitmap(side, side, 1, 1, mask.as_ptr().cast()) };
        if mask_bmp.is_null() {
            let e = io::Error::last_os_error();
            // SAFETY: a bitmap we created.
            unsafe { DeleteObject(color) };
            return Err(e);
        }
        let info = ICONINFO {
            fIcon: 1,
            xHotspot: 0,
            yHotspot: 0,
            hbmMask: mask_bmp,
            hbmColor: color,
        };
        // SAFETY: `info` names two valid bitmaps of the same size; the function copies them.
        let icon = unsafe { CreateIconIndirect(&info) };
        let e = io::Error::last_os_error();
        // SAFETY: our bitmaps, no longer needed (copied into the icon or the call failed).
        unsafe {
            DeleteObject(color);
            DeleteObject(mask_bmp);
        }
        if icon.is_null() {
            return Err(e);
        }
        Ok(Self(icon))
    }
}

impl Drop for OwnedIcon {
    fn drop(&mut self) {
        // SAFETY: an icon from CreateIconIndirect, owned by us, destroyed once.
        unsafe { DestroyIcon(self.0) };
    }
}

/// The notification-area icon size (`SM_CXSMICON`: 16 at 100 %, 20, 24, 32 …) at `hwnd`'s
/// **current** DPI. A per-monitor-v2 process's plain `GetSystemMetrics` keeps the DPI of its start,
/// so a scale change would only stretch the old size.
pub(crate) fn small_icon_size(hwnd: HWND) -> u32 {
    // SAFETY: GetDpiForWindow takes any handle (0 for an invalid one); no other preconditions.
    let dpi = unsafe { GetDpiForWindow(hwnd) };
    let px = if dpi == 0 {
        // SAFETY: no preconditions.
        unsafe { GetSystemMetrics(SM_CXSMICON) }
    } else {
        // SAFETY: no preconditions.
        unsafe { GetSystemMetricsForDpi(SM_CXSMICON, dpi) }
    };
    icon_size(px)
}

/// The icon `render` draws at `size`, or `None` (logged) if Windows refuses it or the renderer
/// panics (this runs in a window procedure, which must not unwind).
pub fn render(render: &crate::tray::IconRenderer, size: u32) -> Option<OwnedIcon> {
    let Ok(px) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| render(size))) else {
        tracing::error!(size, "tray icon renderer panicked");
        return None;
    };
    match OwnedIcon::from_argb(&px, size) {
        Ok(i) => Some(i),
        Err(e) => {
            tracing::warn!(error = %e, size, "tray icon could not be created");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn makes_and_frees_an_icon() {
        for size in [16u32, 20, 24, 32] {
            let px: Vec<u8> = (0..size * size)
                .flat_map(|i| [if i % 3 == 0 { 0 } else { 255 }, 0xEC, 0xEE, 0xF2])
                .collect();
            let icon = OwnedIcon::from_argb(&px, size).unwrap();
            assert!(!icon.handle().is_null());
        }
        assert!(OwnedIcon::from_argb(&[0; 12], 2).is_err());
        assert!(small_icon_size(std::ptr::null_mut()) >= 16);
    }
}

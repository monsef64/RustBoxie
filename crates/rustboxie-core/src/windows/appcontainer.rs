//! Windows AppContainer profile helper (Windows 8+).

use core::ptr;

use crate::error::{Error, Result};
use crate::windows::ffi::*;

pub struct AppContainerSid(pub LPVOID);

impl Drop for AppContainerSid {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                FreeSid(self.0);
            }
        }
    }
}

/// Create (or derive if already created) a per-sandbox AppContainer profile SID.
pub fn ensure_profile(box_name: &str) -> Result<AppContainerSid> {
    let profile_name = format!("RustBoxie.{box_name}");
    let display = format!("RustBoxie Sandbox ({box_name})");
    let desc = "Isolated RustBoxie AppContainer sandbox";

    let name_w = to_wide_nul(&profile_name);
    let disp_w = to_wide_nul(&display);
    let desc_w = to_wide_nul(desc);
    let mut sid: LPVOID = ptr::null_mut();

    let hr = unsafe {
        CreateAppContainerProfile(
            name_w.as_ptr(),
            disp_w.as_ptr(),
            desc_w.as_ptr(),
            ptr::null(),
            0,
            &mut sid,
        )
    };
    if hr >= 0 && !sid.is_null() {
        return Ok(AppContainerSid(sid));
    }
    if hr == HRESULT_ALREADY_EXISTS {
        let hr2 = unsafe { DeriveAppContainerSidFromAppContainerName(name_w.as_ptr(), &mut sid) };
        if hr2 >= 0 && !sid.is_null() {
            return Ok(AppContainerSid(sid));
        }
        return Err(Error::Win32(
            hr2 as u32,
            "DeriveAppContainerSidFromAppContainerName".into(),
        ));
    }
    Err(Error::Win32(hr as u32, "CreateAppContainerProfile".into()))
}

pub fn delete_profile(box_name: &str) -> Result<()> {
    let profile_name = format!("RustBoxie.{box_name}");
    let name_w = to_wide_nul(&profile_name);
    let hr = unsafe { DeleteAppContainerProfile(name_w.as_ptr()) };
    if hr >= 0 {
        Ok(())
    } else {
        Err(Error::Win32(hr as u32, "DeleteAppContainerProfile".into()))
    }
}

//! Direct IOCTL client for an installed Sandboxie `SbieDrv.sys` kernel driver.
//!
//! Opens `\Device\SandboxieDriverApi` and sends the exact `ULONG64[8]` parameter array
//! using `API_SBIEDRV_CTLCODE` (`0x00222007`, `METHOD_NEITHER`).

use core::mem::size_of;
use core::ptr;

use rustboxie_proto::*;

use crate::error::{Error, Result};
use crate::windows::ffi::*;

#[derive(Clone, Debug)]
pub struct DriverVersion {
    pub version: String,
    pub abi_version: u32,
}

pub struct DriverClient {
    handle: HANDLE,
}

impl DriverClient {
    pub fn open() -> Result<Self> {
        let mut wide = to_wide_nul(API_DEVICE_NAME);
        let byte_len = ((wide.len() - 1) * 2) as u16;
        let mut uni = UNICODE_STRING {
            Length: byte_len,
            MaximumLength: (wide.len() * 2) as u16,
            Buffer: wide.as_mut_ptr(),
        };
        let mut attrs = OBJECT_ATTRIBUTES {
            Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: ptr::null_mut(),
            ObjectName: &mut uni,
            Attributes: OBJ_CASE_INSENSITIVE,
            SecurityDescriptor: ptr::null_mut(),
            SecurityQualityOfService: ptr::null_mut(),
        };
        let mut iosb = IO_STATUS_BLOCK {
            Status: 0,
            Information: 0,
        };
        let mut handle: HANDLE = INVALID_HANDLE_VALUE;
        let status = unsafe {
            NtOpenFile(
                &mut handle,
                FILE_GENERIC_READ,
                &mut attrs,
                &mut iosb,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                0,
            )
        };
        if !nt_success(status) {
            if status == STATUS_OBJECT_NAME_NOT_FOUND || status == STATUS_NO_SUCH_DEVICE {
                return Err(Error::Driver(STATUS_SERVER_DISABLED));
            }
            return Err(Error::Driver(status));
        }
        Ok(Self { handle })
    }

    pub fn call(&self, parms: &mut [u64; API_NUM_ARGS]) -> NtStatus {
        let mut iosb = IO_STATUS_BLOCK {
            Status: 0,
            Information: 0,
        };
        unsafe {
            NtDeviceIoControlFile(
                self.handle,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut iosb,
                API_SBIEDRV_CTLCODE,
                parms.as_mut_ptr() as LPVOID,
                (size_of::<u64>() * API_NUM_ARGS) as u32,
                ptr::null_mut(),
                0,
            )
        }
    }

    pub fn get_version(&self) -> Result<DriverVersion> {
        let mut ver_buf = [0u16; 32];
        let mut abi: u32 = 0;
        let mut parms = [0u64; API_NUM_ARGS];
        parms[0] = API_GET_VERSION as u64;
        parms[1] = ver_buf.as_mut_ptr() as u64;
        parms[2] = (&mut abi as *mut u32) as u64;

        let st = self.call(&mut parms);
        if !nt_success(st) {
            return Err(Error::Driver(st));
        }
        Ok(DriverVersion {
            version: from_wide_nul(&ver_buf),
            abi_version: abi,
        })
    }

    pub fn enum_processes(&self, box_name: Option<&str>, all_sessions: bool) -> Result<Vec<u32>> {
        let mut pids = [0u32; API_MAX_PIDS];
        let mut count: u32 = API_MAX_PIDS as u32;
        let box_w = box_name.map(to_wide_nul);
        let mut parms = [0u64; API_NUM_ARGS];
        parms[0] = API_ENUM_PROCESSES as u64;
        parms[1] = pids.as_mut_ptr() as u64;
        parms[2] = box_w.as_ref().map(|b| b.as_ptr() as u64).unwrap_or(0);
        parms[3] = if all_sessions { 1 } else { 0 };
        parms[4] = 0; // current session
        parms[5] = (&mut count as *mut u32) as u64;

        let st = self.call(&mut parms);
        if !nt_success(st) {
            return Err(Error::Driver(st));
        }
        let n = (count as usize).min(API_MAX_PIDS);
        Ok(pids[..n].to_vec())
    }

    pub fn query_conf(&self, section: &str, setting: &str, index: u32, flags: u32) -> Result<String> {
        let sec_w = to_wide_nul(section);
        let set_w = to_wide_nul(setting);
        let mut out_buf = [0u16; CONF_LINE_LEN + 4];
        let idx_flag = (index & CONF_INDEX_MASK) | (flags & CONF_FLAG_MASK);

        let mut parms = [0u64; API_NUM_ARGS];
        parms[0] = API_QUERY_CONF as u64;
        parms[1] = sec_w.as_ptr() as u64;
        parms[2] = set_w.as_ptr() as u64;
        parms[3] = idx_flag as u64;
        parms[4] = out_buf.as_mut_ptr() as u64;
        parms[5] = (out_buf.len() * 2) as u64;

        let st = self.call(&mut parms);
        if !nt_success(st) {
            return Err(Error::Driver(st));
        }
        Ok(from_wide_nul(&out_buf))
    }

    pub fn reload_conf(&self, session_id: u32) -> Result<()> {
        let mut parms = [0u64; API_NUM_ARGS];
        parms[0] = API_RELOAD_CONF as u64;
        parms[1] = session_id as u64;
        let st = self.call(&mut parms);
        if nt_success(st) {
            Ok(())
        } else {
            Err(Error::Driver(st))
        }
    }

    pub fn unload_driver(&self) -> Result<()> {
        let mut parms = [0u64; API_NUM_ARGS];
        parms[0] = API_UNLOAD_DRIVER as u64;
        let st = self.call(&mut parms);
        if nt_success(st) {
            Ok(())
        } else {
            Err(Error::Driver(st))
        }
    }

    pub fn set_monitor_control(&self, enable: bool) -> Result<u32> {
        let mut set_flag: u32 = if enable { 1 } else { 0 };
        let mut get_flag: u32 = 0;
        let mut parms = [0u64; API_NUM_ARGS];
        parms[0] = API_MONITOR_CONTROL as u64;
        parms[1] = (&mut set_flag as *mut u32) as u64;
        parms[2] = (&mut get_flag as *mut u32) as u64;
        let st = self.call(&mut parms);
        if nt_success(st) {
            Ok(get_flag)
        } else {
            Err(Error::Driver(st))
        }
    }

    pub fn is_box_enabled(&self, box_name: &str, sid: &str, session_id: u32) -> Result<bool> {
        let box_w = to_wide_nul(box_name);
        let sid_w = to_wide_nul(sid);
        let mut parms = [0u64; API_NUM_ARGS];
        parms[0] = API_IS_BOX_ENABLED as u64;
        parms[1] = box_w.as_ptr() as u64;
        parms[2] = sid_w.as_ptr() as u64;
        parms[3] = session_id as u64;
        let st = self.call(&mut parms);
        Ok(nt_success(st))
    }

    pub fn query_box_paths(&self, box_name: &str) -> Result<(String, String, String)> {
        let box_w = to_wide_nul(box_name);
        let mut f_buf = [0u16; 512];
        let mut k_buf = [0u16; 512];
        let mut i_buf = [0u16; 512];
        let mut f_us = UnicodeString64::for_output(&mut f_buf);
        let mut k_us = UnicodeString64::for_output(&mut k_buf);
        let mut i_us = UnicodeString64::for_output(&mut i_buf);

        let mut parms = [0u64; API_NUM_ARGS];
        parms[0] = API_QUERY_BOX_PATH as u64;
        parms[1] = box_w.as_ptr() as u64;
        parms[2] = (&mut f_us as *mut UnicodeString64) as u64;
        parms[3] = (&mut k_us as *mut UnicodeString64) as u64;
        parms[4] = (&mut i_us as *mut UnicodeString64) as u64;

        let st = self.call(&mut parms);
        if !nt_success(st) {
            return Err(Error::Driver(st));
        }
        Ok((
            from_wide_nul(&f_buf),
            from_wide_nul(&k_buf),
            from_wide_nul(&i_buf),
        ))
    }

    pub fn kill_process(&self, pid: u32) -> Result<()> {
        let mut parms = [0u64; API_NUM_ARGS];
        parms[0] = API_KILL_PROCESS as u64;
        parms[1] = pid as u64;
        let st = self.call(&mut parms);
        if nt_success(st) {
            Ok(())
        } else {
            Err(Error::Driver(st))
        }
    }
}

impl Drop for DriverClient {
    fn drop(&mut self) {
        if !self.handle.is_null() && self.handle != INVALID_HANDLE_VALUE {
            unsafe {
                NtClose(self.handle);
            }
        }
    }
}

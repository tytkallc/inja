use log::warn;
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::UI::WindowsAndMessaging::{
    GetWindowThreadProcessId, HHOOK, IsWindowVisible, SendMessageW,
    SetForegroundWindow, SetWindowsHookExW, UnhookWindowsHookEx,
    WINDOWS_HOOK_ID,
};

use crate::wrappers::LocalModule;

pub type Hook = unsafe extern "system" fn(i32, WPARAM, LPARAM) -> LRESULT;

pub struct RemoteHook {
    hook: HHOOK,
}

impl Drop for RemoteHook {
    fn drop(&mut self) {
        unsafe {
            if let Err(e) = UnhookWindowsHookEx(self.hook) {
                warn!(
                    "UnhookWindowsHookEx failed for hook {:?}, error: {}",
                    self.hook, e
                );
            }
        }
    }
}

#[derive(Default)]
pub struct RemoteWindow {
    hwnd: HWND,
    pid: u32,
    tid: u32,
}

impl From<HWND> for RemoteWindow {
    fn from(hwnd: HWND) -> Self {
        let mut pid: u32 = 0;
        let tid = unsafe { GetWindowThreadProcessId(hwnd, Some(&mut pid)) };

        Self { hwnd, pid, tid }
    }
}

impl RemoteWindow {
    pub fn hwnd(&self) -> HWND {
        self.hwnd
    }

    pub fn set_windows_hook_ex(
        &self,
        hook_id: WINDOWS_HOOK_ID,
        hook_func: Option<Hook>,
        module: Option<&LocalModule>,
    ) -> crate::Result<RemoteHook> {
        let hhook = unsafe {
            SetWindowsHookExW(
                hook_id,
                hook_func,
                module.map(|m| m.hmodule().into()),
                self.tid(),
            )
        }?;

        Ok(RemoteHook { hook: hhook })
    }

    pub fn set_foreground(&self) -> crate::Result<()> {
        unsafe { SetForegroundWindow(self.hwnd) }.ok().map_err(|e| e.into())
    }

    pub fn send_msg(
        &self,
        msg: u32,
        wparam: Option<WPARAM>,
        lparam: Option<LPARAM>,
    ) -> LRESULT {
        unsafe { SendMessageW(self.hwnd, msg, wparam, lparam) }
    }

    pub fn is_visible(&self) -> bool {
        unsafe { IsWindowVisible(self.hwnd).as_bool() }
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn tid(&self) -> u32 {
        self.tid
    }
}

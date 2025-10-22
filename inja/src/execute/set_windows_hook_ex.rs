use std::thread::sleep;

use dynasmrt::{DynasmApi, DynasmLabelApi, dynasm};
use windows::Win32::Foundation::WPARAM;
use windows::Win32::UI::Input::KeyboardAndMouse::VK_SPACE;
use windows::Win32::UI::WindowsAndMessaging::{
    WH_CALLWNDPROC, WM_KEYDOWN, WM_KEYUP,
};

use super::Executor;
use crate::inject::{Payload, PreparedPayload};
use crate::wrappers::{
    HandleWrapper as _, Hook, LocalModule, RemoteAllocator, RemoteProcess,
};

pub(super) struct SetWindowsHookExExecutor;

impl Executor for SetWindowsHookExExecutor {
    fn execute(
        remote_process: &mut RemoteProcess,
        payload: Box<dyn Payload>,
    ) -> crate::Result<()> {
        let windows = remote_process.get_windows()?;
        println!("Found {} windows in target process", windows.len());

        let prepared_payload = payload.prepare(remote_process)?;
        let shellcode = build_shellcode(prepared_payload)?;
        let shellcode_alloc = remote_process.alloc(shellcode.len(), true)?;
        (unsafe {
            remote_process.write(shellcode_alloc.as_ptr(), &shellcode)
        })?;

        let remote_hook: Hook =
            unsafe { std::mem::transmute(shellcode_alloc.as_ptr()) };
        let module = LocalModule::from_name("user32.dll")?;

        for window in &windows {
            let hook = window.set_windows_hook_ex(
                WH_CALLWNDPROC,
                Some(remote_hook),
                Some(&module),
            );
            if hook.is_err() {
                println!(
                    "Failed to install hook on window {:?} (thread id: {}): {:?}",
                    window.handle(),
                    window.tid(),
                    hook.err()
                );
                continue;
            }

            println!(
                "Installed hook on window {:?} (thread id: {})",
                window.handle(),
                window.tid()
            );
            let space_key = WPARAM(VK_SPACE.0 as usize);
            window.set_foreground()?;
            window.send_msg(WM_KEYDOWN, Some(space_key), None);
            sleep(std::time::Duration::from_millis(10));
            window.send_msg(WM_KEYUP, Some(space_key), None);
        }

        Ok(())
    }
}

fn build_shellcode(
    payload: PreparedPayload,
) -> crate::Result<crate::Shellcode> {
    let mut ops: dynasmrt::Assembler<dynasmrt::x64::X64Relocation> =
        dynasmrt::x64::Assembler::new()?;

    const NOT_LOADED: i8 = 0;
    const LOADED: i8 = 1;

    dynasm!(ops
    ; .arch x64
    ; sub   rsp, 0x28

    ; mov al, NOT_LOADED
    ; mov dl, LOADED
    // atomically check if [->load_check] is equal al (NOT_LOADED), if yes replace it with dl (LOADED) there
    ; lock cmpxchg BYTE [->load_check], dl
    ; jne ->already_loaded // [->load_check] != NOT_LOADED already (dll was loaded), return
    // [->load_check] != NOT_LOADED

    ; mov   rax, QWORD payload.consume() as i64 // payload call
    ; call  rax

    ; ->already_loaded:

    ; add   rsp, 0x28
    ; xor rax, rax // return 0 from hooked function
    ; ret

    // place to store loadcheck variable, shouldn't be jumped to!
    ; ->load_check:
    ; .i8 NOT_LOADED
    );

    let buf = ops.finalize().unwrap();
    Ok(buf.to_vec())
}

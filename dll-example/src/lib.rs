use core::ffi::c_void;

use windows::Win32::Foundation::HMODULE;
use windows::Win32::System::LibraryLoader::FreeLibraryAndExitThread;
use windows::Win32::System::SystemServices::DLL_PROCESS_ATTACH;
use windows::Win32::System::Threading::{
    CreateThread, THREAD_CREATION_FLAGS,
};
use windows::Win32::UI::WindowsAndMessaging::{
    MB_ICONINFORMATION, MessageBoxW,
};
use windows::core::w;

// TODO: this should be built in build.rs
unsafe extern "system" fn msg_box(param: *mut c_void) -> u32 {
    let hmodule = HMODULE(param);
    unsafe {
        MessageBoxW(None, w!("meow1337"), w!("injected"), MB_ICONINFORMATION);
        FreeLibraryAndExitThread(hmodule, 0)
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn DllMain(
    hinst: HMODULE,
    reason: u32,
    _lpv_reserved: *mut c_void,
) -> bool {
    match reason {
        DLL_PROCESS_ATTACH => unsafe {
            let _ = CreateThread(
                None,
                0,
                Some(msg_box),
                Some(hinst.0),
                THREAD_CREATION_FLAGS(0),
                None,
            );
        },
        _ => (),
    }
    return true;
}

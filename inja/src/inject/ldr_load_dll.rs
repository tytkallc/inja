use std::path::Path;

use dynasmrt::{DynasmApi, dynasm};
use windows::Win32::Foundation::{HANDLE, UNICODE_STRING};

use crate::inject::{Payload, PreparedPayload};
use crate::utils::to_wide;
use crate::wrappers::{Module as _, RemoteAllocator as _, RemoteProcess};

pub struct LdrLoadDll {
    ldr_load_addr: usize,
    dll_path: String,
}

impl LdrLoadDll {
    pub fn new(
        process: &mut RemoteProcess,
        dll_path: &Path,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let ntdll_mod = process.get_module("ntdll.dll")?;
        let ldr_load_addr = ntdll_mod.get_func_addr("LdrLoadDll")?;

        let dll_path_str =
            dll_path.to_str().ok_or("Couldnt convert path to &str")?;
        Ok(Self { ldr_load_addr, dll_path: dll_path_str.to_string() })
    }

    fn shellcode(
        &self,
        process: &mut RemoteProcess,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let dll_path_mem_alloc = process.write_wide_string(&self.dll_path)?;

        let dll_path_wide = to_wide(&self.dll_path);

        let dll_path_unicode = UNICODE_STRING {
            Length: (self.dll_path.len() * size_of::<u16>()) as u16,
            MaximumLength: (dll_path_wide.len() * size_of::<u16>()) as u16,
            Buffer: windows::core::PWSTR(
                dll_path_mem_alloc.as_ptr() as *mut u16
            ),
        };
        let dll_path_unicode_alloc =
            process.alloc(size_of::<UNICODE_STRING>(), false)?;
        unsafe {
            process.write_struct(
                dll_path_unicode_alloc.as_ptr(),
                &dll_path_unicode,
            )?;
        }

        let dll_handle_alloc = process.alloc(size_of::<HANDLE>(), false)?;

        let mut ops: dynasmrt::Assembler<dynasmrt::x64::X64Relocation> =
            dynasmrt::x64::Assembler::new()?;

        dynasm!(ops
        ; .arch x64

        ; sub   rsp, 0x28
        ; mov   rcx, 1   //; arg1: DllPath -> NoPath
        ; mov rdx, 0                                               // arg2: DllCharacteristics
        ; mov r8, QWORD dll_path_unicode_alloc.as_ptr() as i64         // arg3: DllName
        ; mov r9, QWORD dll_handle_alloc.as_ptr() as i64       // arg4: (out) DllHandle
        ; mov   rax, QWORD self.ldr_load_addr as i64 //; fn to call: inject_func_ptr (LdrLoadDll)
        ; call  rax
        ; add   rsp, 0x28

        ; ret
        );

        std::mem::forget(dll_path_mem_alloc);
        std::mem::forget(dll_path_unicode_alloc);
        std::mem::forget(dll_handle_alloc);

        let buf = ops.finalize().unwrap();
        Ok(buf.to_vec())
    }
}

impl Payload for LdrLoadDll {
    fn prepare(
        self: Box<Self>,
        process: &mut RemoteProcess,
    ) -> Result<PreparedPayload, Box<dyn std::error::Error>> {
        let this = *self;

        let shellcode = this.shellcode(process)?;
        // todo: add some alloc struct method or make write allocate for
        // itself
        let shellcode_alloc = process.alloc(shellcode.len(), true)?;
        shellcode_alloc.write(&shellcode)?;

        std::mem::forget(this);

        Ok(PreparedPayload(shellcode_alloc))
    }
}

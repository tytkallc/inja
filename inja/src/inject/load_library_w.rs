use std::path::Path;

use dynasmrt::{DynasmApi, dynasm};

use crate::inject::{Payload, PreparedPayload};
use crate::wrappers::{Module as _, RemoteAllocator as _, RemoteProcess};

pub struct LoadLibraryW {
    load_library_addr: usize,
    dll_path: String,
}

impl LoadLibraryW {
    pub fn new(
        process: &RemoteProcess, // shouldn't mutate process
        dll_path: &Path,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        // fixme: move this to prepare
        let kernel32_mod = process.get_module("kernel32.dll")?;
        let load_library_addr = kernel32_mod.get_func_addr("LoadLibraryW")?;

        let dll_path_str =
            dll_path.to_str().ok_or("Couldnt convert path to &str")?;

        Ok(Self { load_library_addr, dll_path: dll_path_str.to_string() })
    }

    fn shellcode(
        &self,
        process: &mut RemoteProcess,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let dll_path_alloc = process.write_wide_string(&self.dll_path)?;

        let mut ops: dynasmrt::Assembler<dynasmrt::x64::X64Relocation> =
            dynasmrt::x64::Assembler::new()?;

        dynasm!(ops
        ; .arch x64

        ; sub   rsp, 0x28
        ; mov   rcx, QWORD dll_path_alloc.as_ptr() as i64    //; arg1: dll_path_ptr
        ; mov   rax, QWORD self.load_library_addr as i64 //; fn to call: inject_func_ptr (LoadLibrary)
        ; call  rax
        ; add   rsp, 0x28

        ; ret
        );

        std::mem::forget(dll_path_alloc); //fixme: forgotten memory struct or sth come on

        let buf = ops.finalize().unwrap();
        Ok(buf.to_vec())
    }
}

impl Payload for LoadLibraryW {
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

use std::os::raw::c_void;

use dynasmrt::{DynasmApi, dynasm};

use crate::wrappers::{
    AllocatedMemory, Module as _, RemoteAllocator, RemoteProcess,
};

pub struct PreparedPayload(AllocatedMemory);

impl PreparedPayload {
    pub fn consume(self) -> *mut c_void {
        let payload_addr = self.0.as_ptr();
        // todo: it might be good, that we forget explicitly, but maybe would
        // be better to make some "ForgottenMem" strcut without clearing
        // destructor or "take" - that returns inner and forgets
        std::mem::forget(self.0);
        payload_addr
    }
}

pub enum InjectionMethod {
    LoadLibraryW,
}

impl InjectionMethod {
    pub fn payload(
        &self,
        process: &mut RemoteProcess,
        dll_path: &str,
    ) -> Result<Box<dyn Payload>, Box<dyn std::error::Error>> {
        let payload: Box<dyn Payload> = match self {
            Self::LoadLibraryW => {
                Box::new(LoadLibraryW::new(process, dll_path)?)
            }
        };
        Ok(payload)
    }
}

pub trait Payload {
    fn shellcode(&self) -> Result<Vec<u8>, Box<dyn std::error::Error>>;
    fn prepare(
        self: Box<Self>,
        process: &mut RemoteProcess,
    ) -> Result<PreparedPayload, Box<dyn std::error::Error>>;
}

pub struct LoadLibraryW {
    load_library_addr: usize,
    dll_path_mem_alloc: AllocatedMemory,
}

impl LoadLibraryW {
    pub fn new(
        process: &mut RemoteProcess,
        dll_path: &str,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let kernel32_mod = process.get_module("kernel32.dll")?;
        let load_library_addr = kernel32_mod.get_func_addr("LoadLibraryW")?;
        let dll_path_mem_alloc = process.write_wide_string(dll_path)?; // todo: maybe this should be in prepare
        Ok(Self { load_library_addr, dll_path_mem_alloc })
    }
}

impl Payload for LoadLibraryW {
    fn shellcode(&self) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let mut ops: dynasmrt::Assembler<dynasmrt::x64::X64Relocation> =
            dynasmrt::x64::Assembler::new()?;

        dynasm!(ops
        ; .arch x64

        ; sub   rsp, 0x28
        ; mov   rcx, QWORD self.dll_path_mem_alloc.as_ptr() as i64    //; arg1: dll_path_ptr
        ; mov   rax, QWORD self.load_library_addr as i64 //; fn to call: inject_func_ptr (LoadLibrary)
        ; call  rax
        ; add   rsp, 0x28

        ; ret
        );

        let buf = ops.finalize().unwrap();
        Ok(buf.to_vec())
    }

    fn prepare(
        self: Box<Self>,
        process: &mut RemoteProcess,
    ) -> Result<PreparedPayload, Box<dyn std::error::Error>> {
        let this = *self;

        let shellcode = this.shellcode()?;
        // todo: add some alloc struct method or make write allocate for
        // itself
        let shellcode_alloc = process.alloc(shellcode.len(), true)?;
        shellcode_alloc.write(&shellcode)?;
        std::mem::forget(this.dll_path_mem_alloc);
        Ok(PreparedPayload(shellcode_alloc))
    }
}

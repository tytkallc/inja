use std::os::raw::c_void;
use std::path::Path;

use dynasmrt::{DynasmApi, dynasm};
use windows::Win32::Foundation::{HANDLE, UNICODE_STRING};
use windows::core::PCWSTR;

use crate::utils::to_wide;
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
        std::mem::forget(self);
        payload_addr
    }
}

#[derive(Debug, Default, strum::Display, strum::EnumString)]
#[strum(serialize_all = "kebab-case")]
pub enum InjectionMethod {
    #[default]
    LoadLibraryW,
    LdrLoadDll,
}

#[repr(C)]
union _LdrSearchPath {
    no_path: bool,
    search_path: PCWSTR,
}

impl InjectionMethod {
    pub fn payload(
        &self,
        process: &mut RemoteProcess,
        dll_path: &Path,
    ) -> Result<Box<dyn Payload>, Box<dyn std::error::Error>> {
        let payload: Box<dyn Payload> = match self {
            Self::LoadLibraryW => {
                Box::new(LoadLibraryW::new(process, dll_path)?)
            }
            Self::LdrLoadDll => Box::new(LdrLoadDll::new(process, dll_path)?),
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
    dll_filename_alloc: AllocatedMemory,
}

pub struct LdrLoadDll {
    ldr_load_addr: usize,
    //dll_path_alloc: AllocatedMemory,
    dll_path_unicode_alloc: AllocatedMemory,
    dll_handle_alloc: AllocatedMemory,
}

impl LoadLibraryW {
    pub fn new(
        process: &mut RemoteProcess,
        dll_path: &Path,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        // fixme: move this to prepare
        let kernel32_mod = process.get_module("kernel32.dll")?;
        let load_library_addr = kernel32_mod.get_func_addr("LoadLibraryW")?;

        let dll_path_str =
            dll_path.to_str().ok_or("Couldnt convert path to &str")?;
        let dll_path_mem_alloc = process.write_wide_string(dll_path_str)?;
        Ok(Self { load_library_addr, dll_filename_alloc: dll_path_mem_alloc })
    }
}

impl LdrLoadDll {
    pub fn new(
        process: &mut RemoteProcess,
        dll_path: &Path,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let ntdll_mod = process.get_module("ntdll.dll")?;
        let ldr_load_addr = ntdll_mod.get_func_addr("LdrLoadDll")?;

        // let dll_dirname = dll_path.parent().unwrap().to_str().unwrap();
        // let dll_name = dll_path.file_name().unwrap().to_str().unwrap();
        // println!("dll_dirname: {}", dll_dirname);
        // println!("dll_name: {}", dll_name);
        // let dll_path_alloc = process.write_wide_string(dll_dirname)?;

        // let dll_name_wide = to_wide(dll_name);
        // let dll_name_alloc = process.write_wide_string(dll_name)?;

        let dll_path_str =
            dll_path.to_str().ok_or("Couldnt convert path to &str")?;
        let dll_path_mem_alloc = process.write_wide_string(dll_path_str)?;

        let dll_path_wide = to_wide(dll_path_str);

        let dll_path_unicode = UNICODE_STRING {
            Length: (dll_path_str.len() * size_of::<u16>()) as u16,
            MaximumLength: (dll_path_wide.len() * size_of::<u16>()) as u16,
            Buffer: windows::core::PWSTR(
                dll_path_mem_alloc.as_ptr() as *mut u16
            ),
        };
        std::mem::forget(dll_path_mem_alloc);

        let dll_path_unicode_alloc =
            process.alloc(size_of::<UNICODE_STRING>(), false)?;
        unsafe {
            process.write_struct(
                dll_path_unicode_alloc.as_ptr(),
                &dll_path_unicode,
            )?;
        }

        let dll_handle_alloc = process.alloc(size_of::<HANDLE>(), false)?;
        Ok(Self { ldr_load_addr, dll_path_unicode_alloc, dll_handle_alloc })
    }
}

impl Payload for LdrLoadDll {
    fn shellcode(&self) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let mut ops: dynasmrt::Assembler<dynasmrt::x64::X64Relocation> =
            dynasmrt::x64::Assembler::new()?;

        dynasm!(ops
        ; .arch x64

        ; sub   rsp, 0x28
        ; mov   rcx, 1   //; arg1: DllPath -> NoPath
        ; mov rdx, 0                                               // arg2: DllCharacteristics
        ; mov r8, QWORD self.dll_path_unicode_alloc.as_ptr() as i64         // arg3: DllName
        ; mov r9, QWORD self.dll_handle_alloc.as_ptr() as i64       // arg4: (out) DllHandle
        ; mov   rax, QWORD self.ldr_load_addr as i64 //; fn to call: inject_func_ptr (LdrLoadDll)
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

        std::mem::forget(this);

        Ok(PreparedPayload(shellcode_alloc))
    }
}

impl Payload for LoadLibraryW {
    fn shellcode(&self) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let mut ops: dynasmrt::Assembler<dynasmrt::x64::X64Relocation> =
            dynasmrt::x64::Assembler::new()?;

        dynasm!(ops
        ; .arch x64

        ; sub   rsp, 0x28
        ; mov   rcx, QWORD self.dll_filename_alloc.as_ptr() as i64    //; arg1: dll_path_ptr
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

        std::mem::forget(this);

        Ok(PreparedPayload(shellcode_alloc))
    }
}

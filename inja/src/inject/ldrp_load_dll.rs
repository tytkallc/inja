use std::ffi::c_void;
use std::path::Path;
use std::ptr::null_mut;

use dynasmrt::{DynasmApi, dynasm};
use windows::Win32::Foundation::UNICODE_STRING;
use windows::Win32::System::WindowsProgramming::LDR_DATA_TABLE_ENTRY;
use windows::core::PCWSTR;

use crate::inject::{Payload, PreparedPayload};
use crate::symbols::SymbolHandler;
use crate::to_wide;
use crate::wrappers::{Module as _, RemoteAllocator as _, RemoteProcess};

// needed for win10_1511
#[repr(C)]
#[derive(Default)]
struct LdrpPathSearchContext {
    dll_search_path_out: PCWSTR,
    unknown0: [*mut c_void; 3],
    orginal_full_dll_name: PCWSTR,
    unknown1: [*mut c_void; 7],
    unknown2: [u64; 4],
}

pub struct LdrpLoadDll {
    ldrp_load_addr: usize,
    dll_path: String,
}

impl LdrpLoadDll {
    pub fn new(
        process: &mut RemoteProcess,
        dll_path: &Path,
    ) -> crate::Result<Self> {
        let symbol_handler = SymbolHandler::new(process)?;
        let remote_module = process.get_module("ntdll.dll")?;
        let ldrp_load_addr = symbol_handler
            .get_symbol_address(&remote_module, "LdrpLoadDll")?;

        let dll_path_str =
            dll_path.to_str().ok_or(crate::InjaError::PathToStr)?;
        Ok(Self { ldrp_load_addr, dll_path: dll_path_str.to_string() })
    }

    fn shellcode(
        &self,
        process: &mut RemoteProcess,
    ) -> crate::Result<crate::Shellcode> {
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

        let mut search_path_ctx = LdrpPathSearchContext::default();
        //search_path_ctx.orginal_full_dll_name =
        // PCWSTR(dll_path_mem_alloc.as_ptr() as *mut u16);

        let search_ctx_alloc =
            process.alloc(size_of::<LdrpPathSearchContext>(), false)?;
        unsafe {
            process
                .write_struct(search_ctx_alloc.as_ptr(), &search_path_ctx)?;
        }

        let ldr_data_table_entry_ptr: *mut LDR_DATA_TABLE_ENTRY = null_mut();
        let ldr_data_table_entry_ptr_alloc =
            process.alloc(size_of::<*mut LDR_DATA_TABLE_ENTRY>(), false)?;
        (unsafe {
            process.write_struct(
                ldr_data_table_entry_ptr_alloc.as_ptr(),
                &ldr_data_table_entry_ptr,
            )
        })?;

        let mut ops: dynasmrt::Assembler<dynasmrt::x64::X64Relocation> =
            dynasmrt::x64::Assembler::new()?;

        dynasm!(ops
        ; .arch x64

        ; sub   rsp, 0x28
        ; mov rcx, QWORD dll_path_unicode_alloc.as_ptr() as i64   //; arg1: dll name unicode
        ; mov rdx, QWORD  search_ctx_alloc.as_ptr() as i64        // arg2: search ctx
        ; mov r8, 0 // arg3: load ctx flags
        ; mov r9, QWORD ldr_data_table_entry_ptr_alloc.as_ptr() as i64 // arg4: (out) data table entry
        ; mov   rax, QWORD self.ldrp_load_addr as i64 //; fn to call: inject_func_ptr (LdrLoadDll)
        ; call  rax
        ; add   rsp, 0x28

        ; ret
        );

        std::mem::forget(dll_path_mem_alloc);
        std::mem::forget(dll_path_unicode_alloc);
        std::mem::forget(search_ctx_alloc);
        std::mem::forget(ldr_data_table_entry_ptr_alloc);

        let buf = ops.finalize().unwrap();
        Ok(buf.to_vec())
    }
}

impl Payload for LdrpLoadDll {
    fn prepare(
        self: Box<Self>,
        process: &mut RemoteProcess,
    ) -> crate::Result<super::PreparedPayload> {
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

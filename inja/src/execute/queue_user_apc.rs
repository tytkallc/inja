use windows::Win32::Foundation::PAPCFUNC;

use dynasmrt::{DynasmApi, DynasmLabelApi, dynasm};
use super::Executor;
use crate::inject::{Payload, PreparedPayload};
use crate::wrappers::RemoteProcess;
use crate::wrappers::RemoteAllocator as _;
pub(super) struct QueueUserAPCExecutor;

type PapcFunc = unsafe extern "system" fn(usize);

impl Executor for QueueUserAPCExecutor {
    fn execute(
        remote_process: &mut RemoteProcess,
        payload: Box<dyn Payload>,
    ) -> crate::Result<()> {
        // 1. get & enumerate threads of remote proc
        let threads = remote_process.get_threads()?;
        println!("Found {} threads", threads.len());

        // 2.1 cast shellcode to fn pointer
        let prepared_payload = payload.prepare(remote_process)?;
        let shellcode = build_shellcode(prepared_payload)?;
        let shellcode_alloc = remote_process.alloc(shellcode.len(), true)?;
        (unsafe {
            remote_process.write(shellcode_alloc.as_ptr(), &shellcode)
        })?;
        let p_thread_start_func: PapcFunc =
            unsafe { std::mem::transmute(shellcode_alloc.as_ptr()) };

        println!(
            "Created thread start function pointer: {p_thread_start_func:p}"
        );

        // 2.2 Queue APC to each thread
        for remote_thread in threads {
            // todo: should we do it on all threads?
            remote_thread.queue_user_apc(Some(p_thread_start_func), 0)?;
        }

        Ok(())
    }
}

// TODO: let's consider making all the payloads atomic by default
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
    // [->load_check] == NOT_LOADED

    ; mov   rax, QWORD payload.consume() as i64 // payload call
    ; call  rax

    ; ->already_loaded:

    ; add   rsp, 0x28
    //; xor rax, rax // return 0 from hooked function
    ; ret

    // place to store loadcheck variable, shouldn't be jumped to!
    ; ->load_check:
    ; .i8 NOT_LOADED
    );

    let buf = ops.finalize().unwrap();
    Ok(buf.to_vec())
}

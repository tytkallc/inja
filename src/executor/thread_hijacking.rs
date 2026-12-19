use dynasmrt::{dynasm, DynasmApi};

use crate::wrappers::{
    AllocatedMemory, RemoteAllocator as _, RemoteProcess
};

use super::ExecutionMethod;

pub(super) struct ThreadHijackingExecutor;

impl ExecutionMethod for ThreadHijackingExecutor {
    fn execute(
        remote_process: &RemoteProcess,
        inject_func_addr: usize,
        dll_path_mem_alloc: &AllocatedMemory,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let mut threads = remote_process.get_threads()?; // todo: look for a better thread
        println!("Found {} threads", threads.len());
        let mut remote_thread = threads.pop().ok_or("No threads found")?;
        remote_thread.suspend()?;

        let mut context = remote_thread.get_context()?;
        let stub = build_shcode(
            dll_path_mem_alloc.as_ptr() as u64,
            inject_func_addr as u64,
            context.get().Rip
        )?;

        let shellcode_mem = remote_process.alloc(stub.len(), true)?;
        shellcode_mem.write(&stub)?;
        shellcode_mem.flush_icache()?;

        context.get_mut().Rip = shellcode_mem.as_ptr() as u64;

        remote_thread.set_context(&context)?;

        remote_thread.resume()?;

        std::mem::forget(shellcode_mem); // todo: this is workaround, fix later

        Ok(())
    }
}

fn build_shcode(
    dll_path_ptr: u64,
    inject_func_ptr: u64,
    original_rip: u64
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut ops = dynasmrt::x64::Assembler::new()?;

    dynasm!(ops
        ; .arch x64

        // to both enable ret instead of jmp and to preserve hijacked thread's rax
        ; push rax                           // 1. rsp = rax = hijacked thread's RAX                ... after push rsp is at -0x08
        ; mov rax, QWORD original_rip as i64 // 2. rsp = hijacked thread's RAX, rax = original_rip
        ; xchg rax, [rsp]                    // 3. rsp = original_rip, rax = hijacked thread's RAX
        // after that when we are done we simply ret to jmp back into original suspended thread IP

        // at this point in time, we've suspended a thread
        // so we must preserve ALL volatile registers (rax, rcx, rdx, r8-r11, xmm0-xmm5)
        // (as opposed to usually preserving non-volatiles before fn call to make sure we can still have our values and fn doesn't overwrite them THIS time we're the function worse yet, we haven't been called by the thread, we've been blatantly injected by modifying RIP address - we must take care of the thread's asm and if it called us ABI convention would have him do it - crazy hacker stuff)
        ; pushfq    // push flags
        ; push rax  // push ALL volatile registers;
        ; push rcx
        ; push rdx
        ; push r8
        ; push r9
        ; push r10
        ; push r11

        // in msvc x64 ABI
        // before every call stack must be 0x10 aligned
        // REMINDER: at this point in time, we've suspended a thread middle of execution
        // msdn confirms that there is no guarantee whether suspended thread's rsp will be 0x10 aligned
        // therefore we must handle both cases -> we do this by:
        ; push rbp
        ; mov rbp, rsp // first we preserve the original rsp whether it is aligned or misaligned we need to restore its exact value before resuming the thread
        ; and rsp, -16 // this cool trick always sets 4 lsb to 0 always 0x10 aligning every number - great success

        ; sub rsp, 0x20 // shadow space
        ; sub rsp, 0x60 // space to preserve xmms; 0x60 for xmm0-5; 0x80 keeps 0x10-align

        ; movaps [rsp+0x20], xmm0 // store ABOVE the shadow space
        ; movaps [rsp+0x30], xmm1
        ; movaps [rsp+0x40], xmm2
        ; movaps [rsp+0x50], xmm3
        ; movaps [rsp+0x60], xmm4
        ; movaps [rsp+0x70], xmm5

        ; mov rcx, QWORD dll_path_ptr as i64  // addr of dll being injected; first and only arg to inject_func_ptr call
        ; mov rax, QWORD inject_func_ptr as i64
        ; call rax

        ; movaps xmm0, [rsp+0x20] // restore xmm's
        ; movaps xmm1, [rsp+0x30]
        ; movaps xmm2, [rsp+0x40]
        ; movaps xmm3, [rsp+0x50]
        ; movaps xmm4, [rsp+0x60]
        ; movaps xmm5, [rsp+0x70]

        // We no longer need to cleanup shadow space since we're restoring rsp next instruction anyway
        // commented out not removed to avoid confusion
        //; add rsp, 0x20 
        ; mov rsp, rbp
        ; pop rbp

        ; pop r11
        ; pop r10
        ; pop r9
        ; pop r8
        ; pop rdx
        ; pop rcx
        ; pop rax
        ; popfq  // restore flags

        ; ret
    );

    let buf = ops.finalize().unwrap();
    println!("{:#04X?}, length: {}", buf.to_vec(), buf.to_vec().len());
    Ok(buf.to_vec())
}
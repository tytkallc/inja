use std::time::Duration;

use windows::Win32::System::Threading::CreateRemoteThread;

use crate::{payload::{Payload}, wrappers::{
    HandleWrapper as _, RemoteProcess, RemoteThread
}};

use super::Executor;

type CreateRemoteThreadFunc = unsafe extern "system" fn(*mut std::ffi::c_void) -> u32;

pub(super) struct CreateRemoteThreadExecutor;

impl Executor for CreateRemoteThreadExecutor {
    fn execute(
        remote_process: &mut RemoteProcess,
        payload: Box<dyn Payload>
    ) -> Result<(), Box<dyn std::error::Error>> {
        let prepared_payload = payload.prepare(remote_process)?;
        let injecton_func: CreateRemoteThreadFunc = unsafe { std::mem::transmute(prepared_payload.consume()) };

        let remote_thread = RemoteThread::from(
            unsafe {
                CreateRemoteThread(
                    remote_process.handle(),
                    None,
                    0,
                    Some(injecton_func),
                    None,
                    0,
                    None
                )
            }?
        );

        remote_thread.wait_until_active(Duration::from_millis(u32::MAX as u64))?;

        Ok(())
    }

}
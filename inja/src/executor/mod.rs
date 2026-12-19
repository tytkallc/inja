use crate::{payload::Payload, wrappers::RemoteProcess};

mod create_remote_thread;
mod nt_create_thread_ex;
mod thread_hijacking;
mod set_windows_hook_ex;
mod kernel_callback_table;
mod queue_user_apc;
mod fake_veh;

use create_remote_thread::CreateRemoteThreadExecutor;
use nt_create_thread_ex::NtCreateThreadExExecutor;
use set_windows_hook_ex::SetWindowsHookExExecutor;
use thread_hijacking::ThreadHijackingExecutor;
use kernel_callback_table::KernelCallbackTableExecutor;
use queue_user_apc::QueueUserAPCExecutor;
use fake_veh::FakeVeh;
use crate::ExecutionMethod;

pub trait Executor {
    fn execute(
        remote_process: &mut RemoteProcess,
        payload: Box<dyn Payload>
    ) -> Result<(), Box<dyn std::error::Error>>;
}

impl ExecutionMethod {
    pub fn execute(&self, process: &mut RemoteProcess, payload: Box<dyn Payload>) -> Result<(), Box<dyn std::error::Error>> {
        match self {
            ExecutionMethod::CreateRemoteThread => CreateRemoteThreadExecutor::execute(
                process,
                payload
            ),
            ExecutionMethod::NtCreateThreadEx => NtCreateThreadExExecutor::execute(
                process,
                payload
            ),
            ExecutionMethod::ThreadHijacking => ThreadHijackingExecutor::execute(
                process,
                payload
            ),
            ExecutionMethod::SetWindowsHookEx => SetWindowsHookExExecutor::execute(
                process,
                payload
            ),
            ExecutionMethod::KernelCallbackTable => KernelCallbackTableExecutor::execute(
                process,
                payload
            ),
            ExecutionMethod::QueueUserAPC => QueueUserAPCExecutor::execute(
                process,
                payload
            ),
            ExecutionMethod::FakeVeh => FakeVeh::execute(
                process,
                payload
            ),
        }
    }
}
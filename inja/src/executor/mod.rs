use crate::payload::Payload;
use crate::wrappers::RemoteProcess;

mod create_remote_thread;
mod fake_veh;
mod kernel_callback_table;
mod nt_create_thread_ex;
mod queue_user_apc;
mod set_windows_hook_ex;
mod thread_hijacking;

use create_remote_thread::CreateRemoteThreadExecutor;
use fake_veh::FakeVeh;
use kernel_callback_table::KernelCallbackTableExecutor;
use nt_create_thread_ex::NtCreateThreadExExecutor;
use queue_user_apc::QueueUserAPCExecutor;
use set_windows_hook_ex::SetWindowsHookExExecutor;
use thread_hijacking::ThreadHijackExecutor;

use strum::{Display, EnumString, EnumIter, VariantNames};

// fixme: compromise, clap doesnt show the best help msg with this, probably alaises should be on cli side
#[derive(
    Debug, Default, Clone, Copy,
    Display, EnumString, EnumIter, VariantNames
)]
#[strum(serialize_all = "kebab-case")]
pub enum ExecMethod {
    #[default]
    #[strum(serialize = "remote-thread", serialize = "rt")]
    CreateRemoteThread,
    #[strum(serialize = "nt-thread", serialize = "nt")]
    NtCreateThreadEx,
    #[strum(serialize = "hijack")]
    ThreadHijack,
    #[strum(serialize = "window-hook", serialize = "hook")]
    SetWindowsHookEx,
    #[strum(serialize = "kct")]
    KernelCallbackTable,
    #[strum(serialize = "apc")]
    QueueUserAPC,
    #[strum(serialize = "veh")]
    FakeVeh,
}

impl ExecMethod {
    // neat trick so caller doesnt need to bring strum into scope to have variants
    pub const VALUES: &'static [&'static str] =
        <Self as strum::VariantNames>::VARIANTS;
}

pub trait Executor {
    fn execute(
        remote_process: &mut RemoteProcess,
        payload: Box<dyn Payload>,
    ) -> Result<(), Box<dyn std::error::Error>>;
}

impl ExecMethod {
    pub fn execute(
        &self,
        process: &mut RemoteProcess,
        payload: Box<dyn Payload>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        match self {
            ExecMethod::CreateRemoteThread => {
                CreateRemoteThreadExecutor::execute(process, payload)
            }
            ExecMethod::NtCreateThreadEx => {
                NtCreateThreadExExecutor::execute(process, payload)
            }
            ExecMethod::ThreadHijack => {
                ThreadHijackExecutor::execute(process, payload)
            }
            ExecMethod::SetWindowsHookEx => {
                SetWindowsHookExExecutor::execute(process, payload)
            }
            ExecMethod::KernelCallbackTable => {
                KernelCallbackTableExecutor::execute(process, payload)
            }
            ExecMethod::QueueUserAPC => {
                QueueUserAPCExecutor::execute(process, payload)
            }
            ExecMethod::FakeVeh => FakeVeh::execute(process, payload),
        }
    }
}

mod memory;
mod module;
mod process;
mod snapshot;
mod structs;
mod thread;
mod window;

pub use memory::{AllocatedMemory, RemoteAllocator};
pub use module::{LocalModule, Module, RemoteModule};
pub use process::RemoteProcess;
pub use snapshot::{ModuleSnapshot, ProcessSnapshot, ThreadSnapshot};
pub use structs::*;
pub use thread::RemoteThread;
pub use window::Hook;

pub trait HandleWrapper {
    type HandleType;

    fn handle(&self) -> Self::HandleType;
    fn handle_mut(&mut self) -> &mut Self::HandleType;
}

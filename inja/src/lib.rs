mod error;
mod execute;
mod inject;
mod injector;
mod symbols;
mod wrappers;

pub use execute::{ExecMethod, Executor};
pub use inject::InjectionMethod;
pub use injector::Injector;

use error::Result;
pub use error::InjaError;

type Shellcode = Vec<u8>;

pub fn to_wide(str: &str) -> Vec<u16> {
    str.encode_utf16().chain(std::iter::once(0)).collect()
}

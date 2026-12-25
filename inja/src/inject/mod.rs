use std::ffi::c_void;
use std::path::Path;

use crate::wrappers::{AllocatedMemory, RemoteProcess};

pub struct PreparedPayload(AllocatedMemory);

mod ldr_load_dll;
mod load_library_w;
mod ldrp_load_dll;

use ldr_load_dll::LdrLoadDll;
use load_library_w::LoadLibraryW;
use ldrp_load_dll::LdrpLoadDll;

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

pub trait Payload {
    fn prepare(
        self: Box<Self>,
        process: &mut RemoteProcess,
    ) -> Result<PreparedPayload, Box<dyn std::error::Error>>;
}

#[derive(Debug, Default, strum::Display, strum::EnumString)]
#[strum(serialize_all = "kebab-case")]
pub enum InjectionMethod {
    #[default]
    LoadLibraryW,
    LdrLoadDll,
    LdrpLoadDll,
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
            Self::LdrpLoadDll => Box::new(LdrpLoadDll::new(process, dll_path)?),
        };
        Ok(payload)
    }
}

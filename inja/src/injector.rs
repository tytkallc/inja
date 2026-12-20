use std::path::Path;

use crate::ExecutionMethod;
use crate::payload::InjectionMethod;
use crate::wrappers::RemoteProcess;

pub struct Injector {
    process: RemoteProcess,
}

impl Injector {
    pub fn new(
        process_name: &str,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let process = RemoteProcess::from_name(process_name)?;
        Ok(Injector { process })
    }

    pub fn inject(
        &mut self,
        dll_path: &Path,
        injection: InjectionMethod,
        execution: ExecutionMethod,
    ) -> Result<(), Box<dyn std::error::Error>> {
        if !dll_path.exists() {
            // fixme: we should sheck that a bit higher tbh
            return Err("dll doesnt exist".into());
        }

        let dll_str =
            dll_path.to_str().ok_or("Couldnt convert path to &str")?;

        let payload = injection.payload(&mut self.process, dll_str)?;

        println!("target process PID: {}", self.process.pid());

        execution.execute(&mut self.process, payload)?;
        Ok(())
    }
}

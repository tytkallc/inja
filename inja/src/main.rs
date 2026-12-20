mod executor;
mod injector;
mod payload;
mod symbols;
mod utils;
mod wrappers;

use core::fmt;
use std::path::PathBuf;
use std::process::exit;

use clap::{Parser, ValueEnum};

use crate::injector::Injector;

#[derive(Parser, Debug)]
struct Args {
    dll_path: PathBuf, // gotta resolve it into full path

    process_name: String,

    // TODO: add example flag support
    // path not needed if we running embedded example dll
    // #[arg(long, conflicts_with = "dll_path")]
    // example: bool,
    #[clap(
        short = 'e',
        long = "exec",
        value_parser,
        default_value_t = ExecutionMethod::CreateRemoteThread
    )]
    execution_method: ExecutionMethod,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ExecutionMethod {
    #[clap(name = "remote-thread")]
    CreateRemoteThread,
    #[clap(name = "nt-thread")]
    NtCreateThreadEx,
    #[clap(name = "hijack")]
    ThreadHijacking,
    #[clap(name = "hook")]
    SetWindowsHookEx,
    #[clap(name = "kct")]
    KernelCallbackTable,
    #[clap(name = "apc")]
    QueueUserAPC,
    #[clap(name = "veh")]
    FakeVeh,
}

impl fmt::Display for ExecutionMethod {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            ExecutionMethod::CreateRemoteThread => write!(f, "remote-thread"),
            ExecutionMethod::NtCreateThreadEx => write!(f, "nt-thread"),
            ExecutionMethod::ThreadHijacking => write!(f, "hijack"),
            ExecutionMethod::SetWindowsHookEx => write!(f, "hook"),
            ExecutionMethod::KernelCallbackTable => write!(f, "kct"),
            ExecutionMethod::QueueUserAPC => write!(f, "apc"),
            ExecutionMethod::FakeVeh => write!(f, "veh"),
        }
    }
}

fn main() {
    let args = Args::parse();

    let absolute_dll_path = match args.dll_path.canonicalize() {
        Ok(path) => path,
        Err(e) => {
            eprintln!("Error resolving DLL path {:?}: {}", args.dll_path, e);
            exit(1);
        }
    };

    let mut injector = match Injector::new(&args.process_name) {
        Ok(inj) => inj,
        Err(e) => {
            eprintln!("Error finding process '{}': {}", args.process_name, e);
            exit(1);
        }
    };

    println!(
        "Injecting {} into {} using strategy: {}",
        absolute_dll_path.display(),
        args.process_name,
        args.execution_method
    );

    if let Err(e) = injector.inject(
        &absolute_dll_path,
        payload::InjectionMethod::LoadLibraryW,
        args.execution_method,
    ) {
        eprintln!("Injection failed: {e}");
        exit(1);
    }

    println!("Injection successful (or trigger sent).");
}

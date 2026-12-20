use std::{path::PathBuf};
use std::process::exit;

use clap::{Parser, builder::{PossibleValuesParser, TypedValueParser}};
use inja::{ExecMethod, InjectionMethod, Injector};

#[derive(Parser, Debug)]
struct Args {
    dll_path: PathBuf, // gotta resolve it into full path

    process_name: String,

    // TODO: add example flag support
    // path not needed if we running embedded example dll
    // #[arg(long, conflicts_with = "dll_path")]
    // example: bool,
    #[clap(
        short, long,
        default_value_t = ExecMethod::CreateRemoteThread,
        value_parser = PossibleValuesParser::new(ExecMethod::VALUES)
            .try_map(|s| s.parse::<ExecMethod>())
    )]
    execution_method: ExecMethod,
}

// #[derive(Debug, Clone, Copy, ValueEnum)]
// #[value(rename_all = "kebab-case")]
// pub enum ExecArg {
//     #[value(aliases = ["rt", "remote-thread"])]
//     CreateRemoteThread,
//     #[value(aliases = ["nt", "nt-thread"])]
//     NtCreateThreadEx,
//     #[value(alias = "hijack")]
//     ThreadHijack,
//     #[value(aliases = ["hook", "window-hook"])]
//     SetWindowsHookEx,
//     #[value(alias = "kct")]
//     KernelCallbackTable,
//     #[value(alias = "apc")]
//     QueueUserAPC,
//     #[value(alias = "veh")]
//     FakeVeh,
// }

// impl From<ExecArg> for ExecMethod {
//     fn from(value: ExecArg) -> Self {
//         match value {
//             ExecArg::CreateRemoteThread => {
//                 ExecMethod::CreateRemoteThread
//             }
//             ExecArg::NtCreateThreadEx => {
//                 ExecMethod::NtCreateThreadEx
//             }
//             ExecArg::ThreadHijack => ExecMethod::ThreadHijack,
//             ExecArg::SetWindowsHookEx => {
//                 ExecMethod::SetWindowsHookEx
//             }
//             ExecArg::KernelCallbackTable => {
//                 ExecMethod::KernelCallbackTable
//             }
//             ExecArg::QueueUserAPC => ExecMethod::QueueUserAPC,
//             ExecArg::FakeVeh => ExecMethod::FakeVeh,
//         }
//     }
// }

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
        InjectionMethod::LoadLibraryW,
        args.execution_method,
    ) {
        eprintln!("Injection failed: {e}");
        exit(1);
    }

    println!("Injection successful (or trigger sent).");
}

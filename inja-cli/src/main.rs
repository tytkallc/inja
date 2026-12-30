use std::path::PathBuf;
use std::process::exit;
use std::str::FromStr;

use clap::{Parser, ValueEnum};
use clap_verbosity_flag::{InfoLevel, Verbosity};
use inja::{ExecMethod, InjectionMethod, Injector};
use log::info;

#[derive(Parser, Debug)]
struct Args {
    dll_path: PathBuf, // gotta resolve it into full path
    // TODO: add example flag support
    // path not needed if we running embedded example dll
    // #[arg(long, conflicts_with = "dll_path")]
    // example: bool,
    process_name: String,

    #[clap(
        short, long,
        default_value_t = InjectArg::LoadLibraryW,
    )]
    injection_method: InjectArg,

    #[clap(
        short, long,
        default_value_t = ExecArg::CreateRemoteThread,
    )]
    execution_method: ExecArg,

    #[command(flatten)]
    verbose: Verbosity<InfoLevel>,
}

#[derive(Debug, Clone, Copy, ValueEnum, strum::Display)]
#[value(rename_all = "kebab-case")]
#[strum(serialize_all = "kebab-case")]
enum InjectArg {
    #[value(aliases = ["load", "load-lib", "load-library"])]
    LoadLibraryW,
    #[value(aliases = ["ldr", "ldr-load"])]
    LdrLoadDll,
    #[value(aliases = ["ldrp", "ldrp-load"])]
    LdrpLoadDll,
}

impl TryFrom<InjectArg> for InjectionMethod {
    type Error = anyhow::Error;

    // todo: kind of a workaround to reduce boilerplate, but think if thuis is
    // correct way to do it
    fn try_from(value: InjectArg) -> Result<Self, Self::Error> {
        let inject = Self::from_str(&value.to_string())?;
        Ok(inject)
    }
}

#[derive(Debug, Clone, Copy, ValueEnum, strum::Display)]
#[value(rename_all = "kebab-case")]
#[strum(serialize_all = "kebab-case")]
enum ExecArg {
    #[value(aliases = ["rt", "remote-thread"])]
    CreateRemoteThread,
    #[value(aliases = ["nt", "nt-thread"])]
    NtCreateThreadEx,
    #[value(alias = "hijack")]
    ThreadHijack,
    #[value(aliases = ["hook", "window-hook"])]
    SetWindowsHookEx,
    #[value(alias = "kct")]
    KernelCallbackTable,
    #[value(alias = "apc")]
    QueueUserAPC,
    #[value(alias = "veh")]
    FakeVeh,
}

impl TryFrom<ExecArg> for ExecMethod {
    type Error = anyhow::Error;

    // todo: kind of a workaround to reduce boilerplate, but think if thuis is
    // correct way to do it
    fn try_from(value: ExecArg) -> Result<Self, Self::Error> {
        let exec = Self::from_str(&value.to_string())?;
        Ok(exec)
    }
}

fn main() {
    let args = Args::parse();

    env_logger::Builder::new()
        .filter_level(args.verbose.log_level_filter())
        .parse_default_env() // makes RUST_LOG override argument
        .init();

    let absolute_dll_path = match args.dll_path.canonicalize() {
        Ok(path) => path,
        Err(e) => {
            eprintln!("Error resolving DLL path {:?}: {}", args.dll_path, e);
            exit(1);
        }
    };

    if !absolute_dll_path.exists() {
        eprintln!("File {} doesn't exists", absolute_dll_path.display());
        exit(1);
    }

    let mut injector = match Injector::new(&args.process_name) {
        Ok(inj) => inj,
        Err(e) => {
            eprintln!("Error finding process '{}': {}", args.process_name, e);
            exit(1);
        }
    };

    info!(
        "Injecting {} into {} using injection: {} and execution: {}",
        absolute_dll_path.display(),
        args.process_name,
        args.injection_method,
        args.execution_method
    );

    if let Err(e) = injector.inject(
        &absolute_dll_path,
        args.injection_method.try_into().unwrap(),
        args.execution_method.try_into().unwrap(),
    ) {
        eprintln!("Injection trigger failed: {e}");
        exit(1);
    }

    info!("Injection trigger sent successfully.");
}

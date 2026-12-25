use errors::Result;
use std::{io::Write, process::ExitCode};

#[cfg(windows)]
pub(crate) mod win;

#[cfg(unix)]
pub(crate) mod uni;

#[cfg(any(
    all(feature = "net-tokio", any(feature = "net-smol", feature = "net-std")),
    all(feature = "net-smol", feature = "net-std"),
))]
compile_error!("Exactly one of the net features may be selected...");

#[cfg(any(feature = "net-tokio", feature = "net-smol"))]
mod async_main {
    include!(concat!(env!("OUT_DIR"), "/async_main.rs"));
}

#[cfg(feature = "net-std")]
mod std_main {
    include!(concat!(env!("OUT_DIR"), "/std_main.rs"));
}

pub(crate) mod args;
pub(crate) mod errors;
pub(crate) mod fmt;

#[cfg(not(any(feature = "net-tokio", feature = "net-smol", feature = "net-std")))]
compile_error!("One of the net features must be enabled!!!");

#[cfg(feature = "net-tokio")]
#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    exit_code(async_main::main().await)
}

#[cfg(feature = "net-smol")]
fn main() -> ExitCode {
    exit_code(smol::block_on(async { async_main::main().await }))
}

#[cfg(feature = "net-std")]
fn main() -> ExitCode {
    exit_code(std_main::main())
}

fn exit_code(res: Result<()>) -> ExitCode {
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "Error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(unix)]
pub fn os_nameservers() -> Result<Vec<std::net::IpAddr>> {
    uni::get_dns_servers()
}

#[cfg(windows)]
pub fn os_nameservers() -> Result<Vec<std::net::IpAddr>> {
    win::get_dns_servers()
}

#[cfg(not(any(unix, windows)))]
pub fn os_nameservers() -> Result<Vec<std::net::IpAddr>> {
    Ok(Vec::new())
}

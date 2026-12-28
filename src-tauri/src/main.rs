// No console window in any build: the installers built with --debug would otherwise open one.
#![windows_subsystem = "windows"]

fn main() {
    #[cfg(windows)]
    {
        let arguments: Vec<String> = std::env::args().collect();
        if let Some(code) = vpnmosaic::native::run_mode(&arguments) {
            std::process::exit(code);
        }
    }
    vpnmosaic::desktop::run();
}

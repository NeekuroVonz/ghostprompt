#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    if std::env::args().any(|arg| arg == "--cleanup") {
        ghostprompt_lib::cleanup();
    } else {
        ghostprompt_lib::run();
    }
}

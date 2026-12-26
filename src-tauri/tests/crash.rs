//! In a program of its own, because the hook sees the errors of every test in the process.

use ghostprompt_lib::{
    state::{DEMO_HOST, Shared},
    watch_crashes,
};
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering::Relaxed},
    },
    time::Duration,
};

#[test]
fn an_error_in_one_task_never_turns_the_shield_off() {
    let state = Shared::new(std::env::temp_dir().join("ghostprompt-none"));
    state.shield.store(true, Relaxed);
    let restored = Arc::new(AtomicU32::new(0));
    let count = restored.clone();
    watch_crashes(&state, move || {
        count.fetch_add(1, Relaxed);
    });

    let (told, heard) = std::sync::mpsc::channel();
    state.on_change(move |note| {
        if let Some((title, _)) = note {
            let _ = told.send(title.to_owned());
        }
    });
    std::thread::spawn(|| panic!("a made-up error")).join().unwrap_err();
    assert_eq!(heard.recv_timeout(Duration::from_secs(5)).unwrap(), "GhostPrompt had an internal error");
    assert!(state.shield.load(Relaxed));
    assert_eq!(restored.load(Relaxed), 0);
    assert!(state.pac().contains("PROXY"));
    let (sent, _) =
        state.outbound("POST", DEMO_HOST, "/v1/messages", r#"{"content":"mail mai.tran@harborline.example"}"#);
    assert!(!sent.contains("mai.tran"), "{sent}");

    // The thread that called `watch_crashes` stands for the whole app.
    catch_unwind(AssertUnwindSafe(|| panic!("a made-up error"))).unwrap_err();
    assert_eq!(restored.load(Relaxed), 1);
    assert!(!state.shield.load(Relaxed));
}

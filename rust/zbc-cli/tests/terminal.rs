// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

//! A key read with '-' at a terminal, or at a prompt of --verbose (cli-contract.md 1): `zbc-cli` on a pseudo-terminal. What is
//! typed is not shown, with or without the system's `stty` on PATH, and an interrupt while the key is asked leaves the terminal
//! with its echo.

#![cfg(target_os = "linux")]

use std::ffi::{c_char, c_int};
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::FromRawFd;
use std::os::unix::process::ExitStatusExt;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

extern "C" {
    fn posix_openpt(flags: c_int) -> c_int;
    fn grantpt(fd: c_int) -> c_int;
    fn unlockpt(fd: c_int) -> c_int;
    fn ptsname_r(fd: c_int, name: *mut c_char, len: usize) -> c_int;
    fn kill(pid: c_int, signal: c_int) -> c_int;
}
const O_RDWR: c_int = 2;
const O_NOCTTY: c_int = 0o400;

/// A test key of spec/vectors, as a node's typed key.
fn node_key() -> String {
    format!("ed25519:{}", "22".repeat(32))
}

struct Terminal {
    /// The side a person types at; what the terminal shows comes back from it.
    keyboard: File,
    /// Kept open, so that the terminal outlives the program that ran on it.
    _line: File,
    shown: Arc<Mutex<Vec<u8>>>,
    child: Child,
    _stderr: std::process::ChildStderr,
}

/// `zbc-cli remove-node <key> - ...` with a pseudo-terminal as its standard input, up to the moment it asks for the key.
fn asked_for_a_key(path: &str) -> Terminal {
    let (master, name) = unsafe {
        let master = posix_openpt(O_RDWR | O_NOCTTY);
        assert!(master >= 0 && grantpt(master) == 0 && unlockpt(master) == 0, "no pseudo-terminal");
        let mut name = [0 as c_char; 128];
        assert_eq!(ptsname_r(master, name.as_mut_ptr(), name.len()), 0);
        (master, std::ffi::CStr::from_ptr(name.as_ptr()).to_str().unwrap().to_string())
    };
    let line = std::fs::OpenOptions::new().read(true).write(true).open(&name).unwrap();
    let keyboard = unsafe { File::from_raw_fd(master) };
    let mut child = Command::new(env!("CARGO_BIN_EXE_zbc-cli"))
        .args(["remove-node", &"11".repeat(32), "-", "--genesis", &"ab".repeat(32), "--timestamp", "1700000000", "--offline"])
        .env_clear().env("PATH", path)
        .stdin(Stdio::from(line.try_clone().unwrap())).stdout(Stdio::piped()).stderr(Stdio::piped())
        .spawn().unwrap();
    // what the terminal shows, as it comes
    let shown: Arc<Mutex<Vec<u8>>> = Arc::default();
    let (mut screen, seen) = (keyboard.try_clone().unwrap(), shown.clone());
    std::thread::spawn(move || {
        let mut part = [0u8; 256];
        while let Ok(n) = screen.read(&mut part) {
            seen.lock().unwrap().extend_from_slice(&part[..n]);
        }
    });
    // the question ends ": ", and it is written when the echo is off already
    let (mut stderr, mut asked, mut byte) = (child.stderr.take().unwrap(), Vec::new(), [0u8; 1]);
    while !asked.ends_with(b": ") {
        assert_eq!(stderr.read(&mut byte).unwrap(), 1, "the program ended before it asked: {}", String::from_utf8_lossy(&asked));
        asked.push(byte[0]);
    }
    Terminal { keyboard, _line: line, shown, child, _stderr: stderr }
}

impl Terminal {
    fn typed(&mut self, text: &str) {
        self.keyboard.write_all(text.as_bytes()).unwrap();
        std::thread::sleep(Duration::from_millis(300));
    }
    fn shows(&self, text: &str) -> bool {
        String::from_utf8_lossy(&self.shown.lock().unwrap()).contains(text)
    }
}

#[test]
fn a_key_typed_at_a_terminal_is_not_shown() {
    // with the system's stty on PATH and without it: the echo is switched by the tool itself
    for (path, stty) in [(std::env::var("PATH").unwrap_or_default().as_str(), "with"), ("/nonexistent", "without")] {
        let mut t = asked_for_a_key(path);
        t.typed(&format!("{}\n", node_key()));
        let mut out = String::new();
        t.child.stdout.take().unwrap().read_to_string(&mut out).unwrap();
        assert!(t.child.wait().unwrap().success() && out.contains("\"success\": true"), "{stty} stty on PATH: {out}");
        assert!(!t.shows(&"22".repeat(32)), "{stty} stty on PATH: the key was shown as it was typed");
        // and afterwards the terminal shows again what is typed
        t.typed("after\n");
        assert!(t.shows("after"), "{stty} stty on PATH: the terminal was left without echo");
    }
}

#[test]
fn an_interrupt_while_a_key_is_asked_leaves_the_terminal_its_echo() {
    for signal in [2, 15] {
        // SIGINT (Ctrl-C), SIGTERM
        let mut t = asked_for_a_key(&std::env::var("PATH").unwrap_or_default());
        t.typed("hidden");
        assert!(!t.shows("hidden"), "signal {signal}: the echo was on while the key was asked");
        assert_eq!(unsafe { kill(t.child.id() as c_int, signal) }, 0);
        // the signal ends the program as it does by default
        assert_eq!(t.child.wait().unwrap().signal(), Some(signal));
        t.typed("after\n");
        assert!(t.shows("after"), "signal {signal}: the terminal was left without echo");
    }
}

/// `zbc-cli <command> --verbose ...` with nothing but options, at a terminal: every field is asked, on standard output.
struct Asking {
    keyboard: File,
    _line: File,
    shown: Arc<Mutex<Vec<u8>>>,
    child: Child,
    questions: std::process::ChildStdout,
}

fn asks_every_field(args: &[&str]) -> Asking {
    let (master, name) = unsafe {
        let master = posix_openpt(O_RDWR | O_NOCTTY);
        assert!(master >= 0 && grantpt(master) == 0 && unlockpt(master) == 0, "no pseudo-terminal");
        let mut name = [0 as c_char; 128];
        assert_eq!(ptsname_r(master, name.as_mut_ptr(), name.len()), 0);
        (master, std::ffi::CStr::from_ptr(name.as_ptr()).to_str().unwrap().to_string())
    };
    let line = std::fs::OpenOptions::new().read(true).write(true).open(&name).unwrap();
    let keyboard = unsafe { File::from_raw_fd(master) };
    let mut child = Command::new(env!("CARGO_BIN_EXE_zbc-cli")).args(args).env_clear()
        .stdin(Stdio::from(line.try_clone().unwrap())).stdout(Stdio::piped()).stderr(Stdio::piped())
        .spawn().unwrap();
    let shown: Arc<Mutex<Vec<u8>>> = Arc::default();
    let (mut screen, seen) = (keyboard.try_clone().unwrap(), shown.clone());
    std::thread::spawn(move || {
        let mut part = [0u8; 256];
        while let Ok(n) = screen.read(&mut part) {
            seen.lock().unwrap().extend_from_slice(&part[..n]);
        }
    });
    let questions = child.stdout.take().unwrap();
    Asking { keyboard, _line: line, shown, child, questions }
}

impl Asking {
    /// Wait for the next question (it ends ": "), then type the answer and a line end.
    fn answer(&mut self, text: &str) {
        self.answer_bytes(text.as_bytes());
    }
    fn answer_bytes(&mut self, text: &[u8]) {
        let (mut asked, mut byte) = (Vec::new(), [0u8; 1]);
        while !asked.ends_with(b": ") {
            assert_eq!(self.questions.read(&mut byte).unwrap(), 1, "the program ended before it asked: {}", String::from_utf8_lossy(&asked));
            asked.push(byte[0]);
        }
        self.keyboard.write_all(&[text, b"\n"].concat()).unwrap();
        std::thread::sleep(Duration::from_millis(300));
    }
    fn shows(&self, text: &str) -> bool {
        String::from_utf8_lossy(&self.shown.lock().unwrap()).contains(text)
    }
}

/// cli-contract.md 1: at a prompt of --verbose nothing of a private key is shown while it is typed; every other field is,
/// and afterwards the terminal shows again what is typed.
#[test]
fn a_key_typed_at_a_prompt_of_verbose_is_not_shown() {
    let (key, to) = ("22".repeat(32), "ZBC_2BFLEMTU_FO2KWOQT_NC6UMFPE_43ICESVX_DIAWXL4F_ECRTFSLX_Q43UIV2I");
    let mut t = asks_every_field(&["send-zbc", "--verbose", "--offline", "--genesis", &"ab".repeat(32), "--timestamp", "1700000000"]);
    t.answer(&key);
    assert!(!t.shows(&key) && !t.shows(&key[..8]), "the sender's key was shown as it was typed");
    t.answer(to);
    assert!(t.shows(to), "a field that is no secret is shown as it is typed");
    t.answer("5");
    let mut out = String::new();
    t.questions.read_to_string(&mut out).unwrap();
    assert!(t.child.wait().unwrap().success() && out.contains("OFFLINE: transaction built and signed"), "{out}");
    assert!(!t.shows(&key) && !out.contains(&key));
    t.keyboard.write_all(b"after\n").unwrap();
    std::thread::sleep(Duration::from_millis(300));
    assert!(t.shows("after"), "the terminal was left without echo");
}

/// The same for a voucher's QR text, which is a private key: voucher-claim asks it first.
#[test]
fn a_voucher_typed_at_a_prompt_of_verbose_is_not_shown() {
    let qr = format!("ZBCV1:ABABABAB:{}", "22".repeat(32));
    let to = "ZBC_2BFLEMTU_FO2KWOQT_NC6UMFPE_43ICESVX_DIAWXL4F_ECRTFSLX_Q43UIV2I";
    let mut t = asks_every_field(&["voucher-claim", "--verbose", "--offline", "--genesis", &"ab".repeat(32)]);
    t.answer(&qr);
    assert!(!t.shows(&qr) && !t.shows(&"22".repeat(16)), "the voucher's QR text was shown as it was typed");
    t.answer(to);
    assert!(t.shows(to));
    // the command does not run --offline: it ends with that refusal, after everything was asked
    assert_eq!(t.child.wait().unwrap().code(), Some(2));
    t.keyboard.write_all(b"after\n").unwrap();
    std::thread::sleep(Duration::from_millis(300));
    assert!(t.shows("after"), "the terminal was left without echo");
}

/// An argument that is no UTF-8 is a usage error in one JSON object, and nothing of it is repeated: the combined command and
/// a single program alike.
#[test]
fn an_argument_that_is_no_utf8_is_refused_and_not_repeated() {
    use std::os::unix::ffi::OsStrExt;
    let key = "22".repeat(32);
    let mut broken = key.clone().into_bytes();
    broken[10] = 0xff;
    let single = std::path::Path::new(env!("CARGO_BIN_EXE_zbc-cli")).with_file_name("zbc-send");
    for (program, first) in [(std::path::PathBuf::from(env!("CARGO_BIN_EXE_zbc-cli")), Some("send-zbc")), (single, None)] {
        let mut command = Command::new(&program);
        if let Some(first) = first {
            command.arg(first);
        }
        let out = command.arg(std::ffi::OsStr::from_bytes(&broken)).args(["x", "5", "--offline", "--genesis", "v1"]).env_clear().stdin(Stdio::null()).output().unwrap();
        let said = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        assert_eq!(out.status.code(), Some(2), "{said}");
        assert!(said.contains("\"error_class\": \"usage\"") && said.contains("is not UTF-8"), "{said}");
        assert!(!said.contains(&key[..10]) && !said.contains(&key[12..]), "the argument is repeated: {said}");
    }
}

/// A byte that is no UTF-8 in an answer typed at a prompt of --verbose: another text would be signed in its place.
#[test]
fn an_answer_at_a_prompt_that_is_no_utf8_is_refused() {
    let mut t = asks_every_field(&["setup-dataset", "--verbose", "--offline", "--genesis", &"ab".repeat(32), "--timestamp", "1700000000"]);
    t.answer(&"22".repeat(32));
    t.answer("ZBC_2BFLEMTU_FO2KWOQT_NC6UMFPE_43ICESVX_DIAWXL4F_ECRTFSLX_Q43UIV2I");
    t.answer("p");
    t.answer_bytes(b"a\xffb");
    let (mut out, mut said) = (String::new(), String::new());
    t.questions.read_to_string(&mut out).unwrap();
    t.child.stderr.take().unwrap().read_to_string(&mut said).unwrap();
    assert_eq!(t.child.wait().unwrap().code(), Some(2), "{out}{said}");
    assert!(said.contains("is not UTF-8") && !said.contains('\u{fffd}'), "{said}");
}

/// A variable that is set and is no UTF-8 is not passed over as if it were not set: nothing is signed for the chain a node
/// names in the place of ZOOBC_GENESIS_HASH, and no other node than the one of ZBC_API is asked.
#[test]
fn a_variable_that_is_no_utf8_is_not_one_that_is_not_set() {
    use std::os::unix::ffi::OsStrExt;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let asked = Arc::new(Mutex::new(0));
    let count = asked.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            *count.lock().unwrap() += 1;
            let _ = stream.read(&mut [0u8; 65536]);
            let body = format!("{{\"signing_version\": 2, \"genesis_hash\": \"{}\"}}", "cd".repeat(32));
            let _ = stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes());
        }
    });
    let (key, genesis) = ("22".repeat(32), "ab".repeat(32));
    let run = |first: &str, name: &str, value: &[u8], more: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_zbc-cli"))
            .args(["send-zbc", first, "ZBC_2BFLEMTU_FO2KWOQT_NC6UMFPE_43ICESVX_DIAWXL4F_ECRTFSLX_Q43UIV2I", "5", "--fee", "5", "--timestamp", "1700000000"]).args(more)
            .env_clear().env(name, std::ffi::OsStr::from_bytes(value)).stdin(Stdio::null()).output().unwrap();
        (out.status.code().unwrap(), format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)))
    };
    let broken = |text: &str| [text.as_bytes(), b"\xff"].concat();
    let (rc, said) = run(&key, "ZOOBC_GENESIS_HASH", &broken(&genesis), &["--api", &url]);
    assert!(rc == 2 && said.contains("--genesis must be the 64-hex genesis block hash"), "{said}");
    let elsewhere = broken(&format!("{url}/p"));
    let (rc, said) = run(&key, "ZBC_API", &elsewhere, &["--genesis", &genesis]);
    assert!(rc == 2 && said.contains("ZBC_API is not UTF-8") && !said.contains("localhost") && !said.contains('\u{fffd}'), "{said}");
    let mut wrong = key.clone().into_bytes();
    wrong[40] = 0xff;
    let (rc, said) = run("-", "ZBC_KEY", &wrong, &["--genesis", &genesis, "--offline"]);
    assert!(rc == 2 && !said.contains("is not set") && !said.contains(&key[..20]), "{said}");
    assert_eq!(*asked.lock().unwrap(), 0, "a node was asked");
    // where the variable is not used it stops nothing
    for more in [&["--genesis", &genesis, "--offline"][..], &["--genesis", &genesis, "--offline", "--api", &url]] {
        assert_eq!(run(&key, "ZBC_API", &elsewhere, more).0, 0);
    }
}

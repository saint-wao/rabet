//! Black-box tests of the `rabet` program. Adapted from the tests written for
//! the December 2026 audit. Run them as an ordinary user as well as root: the
//! ownership checks behave differently.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;

use tempfile::TempDir;

fn run(dir: &Path, args: &[&str]) -> (i32, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_rabet"))
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    let text = [o.stdout, o.stderr].concat();
    let code = o.status.code().expect("killed by a signal");
    (code, String::from_utf8_lossy(&text).into_owned())
}

fn ok(dir: &Path, args: &[&str]) -> String {
    let (code, text) = run(dir, args);
    assert_eq!(code, 0, "{args:?}: {text}");
    text
}

/// Fails cleanly (exit 1, not a crash or a usage error) and says why.
fn refused(dir: &Path, args: &[&str], why: &str) {
    let (code, text) = run(dir, args);
    assert_eq!(code, 1, "{args:?}: {text}");
    assert!(text.contains(why), "{args:?}: {text}");
}

fn chmod(path: impl AsRef<Path>, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// A directory with unprotected keys for a, b and c, and `m.rabet`: `msg`
/// sealed from a to b.
fn world(msg: &[u8]) -> TempDir {
    let t = tempfile::tempdir().unwrap();
    let d = t.path();
    for name in ["a", "b", "c"] {
        ok(d, &["keygen", name, "--no-passphrase"]);
    }
    fs::write(d.join("m"), msg).unwrap();
    ok(d, &["seal", "--to", "b.rpub", "--key", "a.rkey", "m"]);
    t
}

const OPEN: [&str; 5] = ["open", "--key", "b.rkey", "--from", "a.rpub"];

fn open_with<'a>(extra: &[&'a str]) -> Vec<&'a str> {
    [&OPEN[..], extra].concat()
}

#[test]
fn round_trip() {
    let t = world(b"hello rabet");
    let d = t.path();
    ok(d, &open_with(&["-o", "got", "m.rabet"]));
    assert_eq!(fs::read(d.join("got")).unwrap(), b"hello rabet");
    let mode = |f: &str| fs::metadata(d.join(f)).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        (mode("got"), mode("a.rkey"), mode("a.rpub")),
        (0o600, 0o600, 0o644)
    );
    assert_eq!(ok(d, &["fingerprint", "a.rpub"]).trim().len(), 32);
}

#[test]
fn passphrases() {
    let t = world(b"x");
    let d = t.path();
    fs::write(d.join("pw"), "hunter2\r\nsecond line").unwrap();
    fs::write(d.join("bad"), "nope\n").unwrap();
    chmod(d.join("pw"), 0o600);
    chmod(d.join("bad"), 0o600);
    ok(d, &["keygen", "p", "--moderate", "--passphrase-file", "pw"]);
    let seal = |pw| {
        [
            "seal",
            "--to",
            "b.rpub",
            "--key",
            "p.rkey",
            "--passphrase-file",
            pw,
            "-o",
            "x",
            "m",
        ]
    };
    refused(d, &seal("bad"), "passphrase");
    assert!(!d.join("x").exists());
    ok(d, &seal("pw"));
}

#[test]
fn no_passphrase_conflicts_with_a_passphrase_file() {
    let t = tempfile::tempdir().unwrap();
    fs::write(t.path().join("pw"), "x").unwrap();
    let (code, text) = run(
        t.path(),
        &["keygen", "k", "--no-passphrase", "--passphrase-file", "pw"],
    );
    assert!(code == 2 && text.contains("cannot be used with"), "{text}");
    assert!(!t.path().join("k.rkey").exists());
}

#[test]
fn rejections_look_the_same_and_leave_nothing_behind() {
    let t = world(&[7; 5000]);
    let d = t.path();
    let mut bytes = fs::read(d.join("m.rabet")).unwrap();
    let middle = bytes.len() / 2;
    bytes[middle] ^= 1;
    fs::write(d.join("damaged"), bytes).unwrap();
    let before = fs::read_dir(d).unwrap().count();
    let mut said = Vec::new();
    for (key, from, file) in [
        ("b.rkey", "c.rpub", "m.rabet"),
        ("c.rkey", "a.rpub", "m.rabet"),
        ("b.rkey", "a.rpub", "damaged"),
    ] {
        let (code, text) = run(
            d,
            &["open", "--key", key, "--from", from, "-o", "got", file],
        );
        assert_eq!(code, 1);
        said.push(text);
    }
    assert!(
        said[0].contains("cannot open") && said.iter().all(|s| *s == said[0]),
        "{said:?}"
    );
    assert_eq!(fs::read_dir(d).unwrap().count(), before);
}

#[test]
fn overwriting_needs_force() {
    let t = world(b"z");
    let d = t.path();
    fs::write(d.join("got"), "old").unwrap();
    refused(d, &open_with(&["-o", "got", "m.rabet"]), "already exists");
    assert_eq!(fs::read(d.join("got")).unwrap(), b"old");
    ok(d, &open_with(&["--force", "-o", "got", "m.rabet"]));
    assert_eq!(fs::read(d.join("got")).unwrap(), b"z");
}

#[test]
fn a_replay_is_refused() {
    let t = world(b"once");
    let d = t.path();
    ok(
        d,
        &open_with(&["--replay-cache", "rc", "-o", "o1", "m.rabet"]),
    );
    refused(
        d,
        &open_with(&["--replay-cache", "rc", "-o", "o2", "m.rabet"]),
        "opened before",
    );
    assert!(!d.join("o2").exists());
    assert_eq!(fs::metadata(d.join("rc")).unwrap().len(), 32);
}

#[test]
fn limits() {
    let t = world(&[0; 20000]);
    let d = t.path();
    // The sealed file is a little over 78 KB.
    for (i, size) in ["1M", "1g", "1T", "100k", "1000000"].iter().enumerate() {
        ok(
            d,
            &open_with(&["--max-size", size, "-o", &format!("g{i}"), "m.rabet"]),
        );
    }
    for size in ["10K", "78000", "0"] {
        refused(
            d,
            &open_with(&["--max-size", size, "-o", "no", "m.rabet"]),
            "larger than",
        );
    }
    for size in ["", "K", "x", "-1", "99999999T"] {
        let arg = format!("--max-size={size}");
        assert_eq!(
            run(d, &open_with(&[&arg, "-o", "no", "m.rabet"])).0,
            2,
            "{size:?}"
        );
    }
    ok(
        d,
        &open_with(&["--max-age", "3600", "-o", "young", "m.rabet"]),
    );
    std::thread::sleep(std::time::Duration::from_millis(2100));
    refused(
        d,
        &open_with(&["--max-age", "0", "-o", "no", "m.rabet"]),
        "older than",
    );
}

#[test]
fn unsafe_places_are_refused() {
    let t = world(b"x");
    let d = t.path();
    fs::create_dir(d.join("shared")).unwrap();
    chmod(d.join("shared"), 0o1777);
    refused(
        d,
        &["keygen", "shared/k", "--no-passphrase"],
        "refusing to write",
    );
    refused(
        d,
        &open_with(&["--replay-cache", "shared/rc", "-o", "no", "m.rabet"]),
        "refusing to write",
    );
    // Output into a sticky directory we own is fine; without the sticky bit not.
    ok(d, &open_with(&["-o", "shared/out", "m.rabet"]));
    chmod(d.join("shared"), 0o777);
    refused(
        d,
        &open_with(&["-o", "shared/out2", "m.rabet"]),
        "refusing to write",
    );
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        // A sticky directory owned by someone else: they could swap the output.
        chmod(d.join("shared"), 0o1777);
        std::os::unix::fs::chown(d.join("shared"), Some(12345), None).unwrap();
        refused(
            d,
            &open_with(&["-o", "shared/out3", "m.rabet"]),
            "refusing to write",
        );
    }
    // An unprotected key others can read, and a FIFO as input.
    chmod(d.join("b.rkey"), 0o644);
    refused(d, &open_with(&["-o", "no", "m.rabet"]), "chmod 600");
    chmod(d.join("b.rkey"), 0o600);
    assert!(Command::new("mkfifo")
        .arg(d.join("pipe"))
        .status()
        .unwrap()
        .success());
    refused(d, &open_with(&["-o", "no", "pipe"]), "not a regular file");
}

/// Run the program on its own terminal, paste `keys` at the first prompt, and
/// return the exit code, what the screen showed, and the input left over for
/// whatever program reads the terminal next.
fn on_a_terminal(dir: &Path, args: &[&str], keys: Vec<u8>) -> (i32, String, Vec<u8>) {
    let (mut m, mut s) = (0, 0);
    let (none, no_size) = (std::ptr::null_mut(), std::ptr::null_mut());
    let no_termios = std::ptr::null_mut();
    // SAFETY: openpty fills in two new descriptors, which the Files then own.
    let (mut master, mut slave) = unsafe {
        assert_eq!(libc::openpty(&mut m, &mut s, none, no_termios, no_size), 0);
        (File::from_raw_fd(m), File::from_raw_fd(s))
    };
    let mut command = Command::new(env!("CARGO_BIN_EXE_rabet"));
    let end = || slave.try_clone().unwrap();
    command.args(args).current_dir(dir);
    command.stdin(end()).stdout(end()).stderr(end());
    // SAFETY: both calls are allowed between fork and exec.
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn().unwrap();
    let mut screen = vec![0u8; 256];
    let n = master.read(&mut screen).unwrap(); // waits for the prompt
    screen.truncate(n);
    let mut out = master.try_clone().unwrap();
    let shown = std::sync::Arc::new(std::sync::Mutex::new(screen));
    let sink = shown.clone();
    // Both threads end when the terminal is closed.
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok(n @ 1..) = out.read(&mut buf) {
            sink.lock().unwrap().extend_from_slice(&buf[..n]);
        }
    });
    std::thread::spawn(move || {
        let _ = master.write_all(&keys);
    });
    let code = child.wait().unwrap().code().unwrap_or(-1);
    // Now be the next program, reading everything as it comes.
    // SAFETY: termios is plain data and the descriptor is open.
    unsafe {
        let mut t: libc::termios = std::mem::zeroed();
        assert_eq!(libc::tcgetattr(slave.as_raw_fd(), &mut t), 0);
        assert!(t.c_lflag & libc::ECHO != 0, "echo was not restored");
        t.c_lflag &= !libc::ICANON;
        t.c_cc[libc::VMIN] = 0;
        t.c_cc[libc::VTIME] = 5;
        assert_eq!(libc::tcsetattr(slave.as_raw_fd(), libc::TCSANOW, &t), 0);
    }
    let mut left = Vec::new();
    let mut buf = [0u8; 4096];
    while let Ok(n @ 1..) = slave.read(&mut buf) {
        left.extend_from_slice(&buf[..n]);
    }
    let text = String::from_utf8_lossy(&shown.lock().unwrap()).into_owned();
    (code, text, left)
}

#[test]
fn a_paste_never_reaches_the_next_program() {
    let t = world(b"x");
    let d = t.path();
    fs::write(d.join("pw"), "right\n").unwrap();
    chmod(d.join("pw"), 0o600);
    ok(d, &["keygen", "p", "--moderate", "--passphrase-file", "pw"]);
    let seal = [
        "seal", "--to", "b.rpub", "--key", "p.rkey", "--force", "-o", "x", "m",
    ];
    let long = |n: usize| [b"SECRET ".repeat(n / 7), b"\n".to_vec()].concat();
    for (keys, want, says) in [
        (b"right\n".to_vec(), 0, "sealed"),
        (long(1200), 1, "too long"),
        (long(20_000), 1, "too long"),
        (
            [b"wrong\n".to_vec(), long(600), long(600)].concat(),
            1,
            "wrong or missing",
        ),
    ] {
        let size = keys.len();
        let (code, screen, left) = on_a_terminal(d, &seal, keys);
        assert_eq!(code, want, "{size} bytes: {screen}");
        assert!(screen.contains(says), "{size} bytes: {screen}");
        assert!(
            !screen.contains("SECRET"),
            "{size} bytes: the paste was shown"
        );
        assert!(left.is_empty(), "{size} bytes: {} left over", left.len());
    }
}

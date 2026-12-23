//! The `rabet` command-line tool.

use std::ffi::CString;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use rabet::keyfile::{self, Cost};
use rabet::{Algorithms, Bundle, Error, Identity, Policy};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "rabet",
    version,
    about = "Signed, sender-hidden, hybrid post-quantum file encryption (not audited)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create an identity: NAME.rkey (secret) and NAME.rpub (public).
    Keygen {
        name: PathBuf,
        /// Use the 64 MiB / 3-pass Argon2id profile instead of 2 GiB / 1 pass.
        #[arg(long, conflicts_with = "no_passphrase")]
        moderate: bool,
        /// Store the secret key without a passphrase.
        #[arg(long, conflicts_with = "passphrase_file")]
        no_passphrase: bool,
        /// Read the passphrase from the first line of this file.
        #[arg(long, value_name = "FILE")]
        passphrase_file: Option<PathBuf>,
        #[arg(long)]
        force: bool,
    },
    /// Show the fingerprint of a public key.
    Fingerprint { public: PathBuf },
    /// Encrypt FILE to a recipient, signed with your key.
    Seal {
        #[arg(long, value_name = "RPUB")]
        to: PathBuf,
        #[arg(long, value_name = "RKEY")]
        key: PathBuf,
        #[arg(short, long, value_name = "OUT")]
        output: Option<PathBuf>,
        #[arg(long, value_name = "FILE")]
        passphrase_file: Option<PathBuf>,
        #[arg(long)]
        force: bool,
        file: PathBuf,
    },
    /// Decrypt FILE and verify that one of the --from senders signed it.
    Open {
        #[arg(long, value_name = "RKEY")]
        key: PathBuf,
        /// An expected sender's public key. Repeat to accept any of several.
        #[arg(long = "from", value_name = "RPUB", required = true)]
        from: Vec<PathBuf>,
        #[arg(short, long, value_name = "OUT")]
        output: Option<PathBuf>,
        /// Reject files sealed more than this many seconds ago.
        #[arg(long, value_name = "SECONDS")]
        max_age: Option<u64>,
        /// Record accepted files here and reject any file seen before.
        #[arg(long, value_name = "PATH")]
        replay_cache: Option<PathBuf>,
        /// Refuse sealed files larger than this (suffixes K, M, G, T).
        #[arg(long, value_name = "SIZE", default_value = "64G", value_parser = parse_size)]
        max_size: u64,
        #[arg(long, value_name = "FILE")]
        passphrase_file: Option<PathBuf>,
        #[arg(long)]
        force: bool,
        file: PathBuf,
    },
}

fn parse_size(text: &str) -> Result<u64, String> {
    let (digits, shift) = match text.chars().last() {
        Some('K' | 'k') => (&text[..text.len() - 1], 10),
        Some('M' | 'm') => (&text[..text.len() - 1], 20),
        Some('G' | 'g') => (&text[..text.len() - 1], 30),
        Some('T' | 't') => (&text[..text.len() - 1], 40),
        _ => (text, 0),
    };
    let n: u64 = digits.parse().map_err(|_| format!("not a size: {text}"))?;
    n.checked_mul(1u64 << shift)
        .ok_or_else(|| format!("size too large: {text}"))
}

#[derive(Debug)]
struct Fail(String);

impl From<Error> for Fail {
    fn from(e: Error) -> Self {
        Fail(e.to_string())
    }
}
impl From<std::io::Error> for Fail {
    fn from(e: std::io::Error) -> Self {
        Fail(format!("I/O error: {e}"))
    }
}

fn fail<T>(msg: impl Into<String>) -> Result<T, Fail> {
    Err(Fail(msg.into()))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn euid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

/// Keep secrets out of core dumps, and stop other processes of the same user
/// from attaching a debugger. Best effort: root can still do both, and memory
/// can still be written to swap.
fn harden_process() {
    let none = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `none` outlives the call; prctl here takes only integers.
    let ok = unsafe {
        libc::setrlimit(libc::RLIMIT_CORE, &none) == 0
            && libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) == 0
    };
    if !ok {
        eprintln!("rabet: warning: could not disable core dumps");
    }
}

// ------------------------------------------------------------ directories

fn parent_of(path: &Path) -> PathBuf {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Trust {
    /// Outputs: a directory of ours (or root's). It may be shared if it is
    /// sticky, like /tmp: then only the file's and the directory's owners can
    /// rename or replace the output, and both are us or root.
    Output,
    /// Key files and the replay cache: only directories owned by us (or
    /// root) that no one else can write to.
    Private,
}

fn check_directory(dir: &Path, trust: Trust) -> Result<(), Fail> {
    let meta = fs::metadata(dir)?;
    let mode = meta.permissions().mode();
    let others_write = mode & 0o022 != 0;
    let sticky = mode & 0o1000 != 0;
    let owner_ok = meta.uid() == euid() || meta.uid() == 0;
    let ok = match trust {
        Trust::Private => owner_ok && !others_write,
        Trust::Output => owner_ok && (!others_write || sticky),
    };
    if !ok {
        return fail(format!(
            "refusing to write into {}: another user owns it or can write there",
            dir.display()
        ));
    }
    Ok(())
}

// ------------------------------------------------------------ staged output

fn c_path(path: &Path) -> Result<CString, Fail> {
    CString::new(path.as_os_str().as_bytes()).map_err(|_| Fail("path contains a NUL byte".into()))
}

/// A file being written. It is created with `O_TMPFILE`, so it has no name
/// at all until `publish` links it into place: if the process is killed,
/// nothing named is left behind. (The data blocks are freed, not wiped.)
struct Staged {
    file: File,
    dir: PathBuf,
    dest: PathBuf,
    force: bool,
}

impl Staged {
    fn new(dest: &Path, force: bool, trust: Trust) -> Result<Self, Fail> {
        let dir = parent_of(dest);
        check_directory(&dir, trust)?;
        if !force && fs::symlink_metadata(dest).is_ok() {
            return fail(format!(
                "{} already exists (use --force to replace it)",
                dest.display()
            ));
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_TMPFILE)
            .open(&dir)
            .map_err(|e| {
                Fail(format!(
                    "cannot create an unnamed temporary file in {} ({e}); \
                     the file system must support O_TMPFILE",
                    dir.display()
                ))
            })?;
        Ok(Self {
            file,
            dir,
            dest: dest.to_path_buf(),
            force,
        })
    }

    fn file(&mut self) -> &mut File {
        &mut self.file
    }

    /// Give the file a name: `link` fails if the name exists, so without
    /// --force nothing is ever replaced, even something created after `new`.
    fn link_as(&self, name: &Path) -> std::io::Result<()> {
        let proc = CString::new(format!("/proc/self/fd/{}", self.file.as_raw_fd())).unwrap();
        let target = c_path(name).map_err(|f| std::io::Error::other(f.0))?;
        // SAFETY: both arguments are valid NUL-terminated strings.
        let rc = unsafe {
            libc::linkat(
                libc::AT_FDCWD,
                proc.as_ptr(),
                libc::AT_FDCWD,
                target.as_ptr(),
                libc::AT_SYMLINK_FOLLOW,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }

    fn publish(self, mode: u32) -> Result<(), Fail> {
        self.file
            .set_permissions(fs::Permissions::from_mode(mode))?;
        self.file.sync_all()?;
        if self.force {
            // Link under a fresh random name, then rename over the target.
            let mut tag = [0u8; 12];
            rabet::random(&mut tag)?;
            let temp = self.dir.join(format!(".rabet-{}", hex::encode(tag)));
            self.link_as(&temp)
                .map_err(|e| Fail(format!("cannot write into {}: {e}", self.dir.display())))?;
            if let Err(e) = fs::rename(&temp, &self.dest) {
                let _ = fs::remove_file(&temp);
                return fail(format!("cannot replace {}: {e}", self.dest.display()));
            }
        } else {
            self.link_as(&self.dest)
                .map_err(|e| Fail(format!("cannot create {}: {e}", self.dest.display())))?;
        }
        if let Ok(dir) = File::open(&self.dir) {
            let _ = dir.sync_all();
        }
        Ok(())
    }
}

// ------------------------------------------------------------ reading

/// Open a path for reading without following a final symlink and without
/// blocking on a FIFO, and require a regular file. Metadata comes from the
/// open descriptor, so it describes the file actually read.
fn open_regular(path: &Path) -> Result<(File, Metadata), Fail> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| Fail(format!("cannot read {}: {e}", path.display())))?;
    let meta = f.metadata()?;
    if !meta.is_file() {
        return fail(format!("{} is not a regular file", path.display()));
    }
    Ok((f, meta))
}

/// Read a small file into a zeroizing buffer allocated once, at full size,
/// so no partial copy is left behind by a reallocation.
fn read_small(path: &Path, limit: u64) -> Result<(Zeroizing<Vec<u8>>, Metadata), Fail> {
    let (mut f, meta) = open_regular(path)?;
    if meta.len() > limit {
        return fail(format!("{} is too large", path.display()));
    }
    let mut buf = Zeroizing::new(vec![0u8; meta.len() as usize + 1]);
    let mut done = 0;
    loop {
        if done == buf.len() {
            return fail(format!("{} grew while being read", path.display()));
        }
        match f.read(&mut buf[done..]) {
            Ok(0) => break,
            Ok(n) => done += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    buf.truncate(done);
    Ok((buf, meta))
}

fn read_public(path: &Path) -> Result<Bundle, Fail> {
    let (bytes, _) = read_small(path, 1 << 20)?;
    Bundle::from_bytes(&bytes).map_err(|e| Fail(format!("{}: {e}", path.display())))
}

/// The first line of a passphrase file, without its line ending (`\n` or
/// `\r\n`).
fn read_passphrase_file(path: &Path) -> Result<Zeroizing<String>, Fail> {
    let (raw, meta) = read_small(path, 4096)?;
    if meta.mode() & 0o077 != 0 {
        eprintln!("rabet: warning: other users can read {}", path.display());
    }
    let end = raw.iter().position(|&b| b == b'\n').unwrap_or(raw.len());
    let line = raw[..end].strip_suffix(b"\r").unwrap_or(&raw[..end]);
    let text =
        std::str::from_utf8(line).map_err(|_| Fail("passphrase file is not UTF-8".into()))?;
    let mut out = Zeroizing::new(String::with_capacity(text.len()));
    out.push_str(text);
    Ok(out)
}

/// Longest passphrase that can be typed, in bytes.
const MAX_TYPED: usize = 1024;

/// The terminal with echo and line editing off, restored when dropped.
struct RawTerminal {
    tty: File,
    saved: libc::termios,
}

impl RawTerminal {
    fn new(tty: File) -> io::Result<Self> {
        // SAFETY: termios is plain data; the descriptor is open; the
        // pointers are valid for the calls.
        unsafe {
            let mut saved: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(tty.as_raw_fd(), &mut saved) != 0 {
                return Err(io::Error::last_os_error());
            }
            let mut raw = saved;
            raw.c_lflag &= !(libc::ECHO | libc::ECHONL | libc::ICANON | libc::ISIG);
            raw.c_cc[libc::VMIN] = 1;
            raw.c_cc[libc::VTIME] = 0;
            if libc::tcsetattr(tty.as_raw_fd(), libc::TCSANOW, &raw) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self { tty, saved })
        }
    }
}

impl RawTerminal {
    /// Read and throw away input until none has arrived for a moment. The
    /// rest of a long or multi-line paste would otherwise go to the shell,
    /// which would show it, run it or save it in its history. Flushing alone
    /// is not enough: a large paste is still arriving when we stop reading.
    fn discard_input(&mut self) {
        const QUIET_MS: libc::c_int = 100;
        let mut junk = Zeroizing::new([0u8; 1024]);
        let end = Instant::now() + Duration::from_secs(5);
        while Instant::now() < end {
            let mut ready = libc::pollfd {
                fd: self.tty.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: `ready` is one valid entry and outlives the call.
            let n = unsafe { libc::poll(&mut ready, 1, QUIET_MS) };
            if n <= 0 || !matches!(self.tty.read(&mut junk[..]), Ok(1..)) {
                break;
            }
        }
    }
}

impl Drop for RawTerminal {
    fn drop(&mut self) {
        self.discard_input();
        let _ = self.tty.write_all(b"\n");
        // TCSAFLUSH also discards anything that arrived since.
        // SAFETY: as in `new`.
        unsafe { libc::tcsetattr(self.tty.as_raw_fd(), libc::TCSAFLUSH, &self.saved) };
    }
}

/// Read what is typed up to Enter into one buffer that never moves, so that
/// wiping it leaves no copy behind. `None` means Ctrl-C.
fn read_typed(input: &mut impl Read) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let mut line = Zeroizing::new(Vec::with_capacity(MAX_TYPED));
    let mut byte = Zeroizing::new([0u8; 1]);
    // Inside an escape sequence, such as an arrow key: 1 after ESC, 2 after
    // the bracket. These are dropped.
    let mut escape = 0;
    loop {
        match input.read(&mut byte[..]) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
        match (escape, byte[0]) {
            (_, b'\n' | b'\r') => return Ok(Some(line)),
            (_, 0x03) => return Ok(None),
            (1, b'[' | b'O') => escape = 2,
            (1, _) | (2, 0x40..=0x7e) => escape = 0,
            (2, _) => {}
            (_, 0x1b) => escape = 1,
            (_, 0x04) if line.is_empty() => return Err(io::ErrorKind::UnexpectedEof.into()),
            // Backspace: remove one whole UTF-8 character.
            (_, 0x08 | 0x7f) => while line.pop().is_some_and(|b| b & 0xc0 == 0x80) {},
            // Ctrl-U
            (_, 0x15) => line.clear(),
            (_, 0..=0x1f) => {}
            (_, b) if line.len() < MAX_TYPED => line.push(b),
            _ => return Err(io::Error::other("it is too long")),
        }
    }
}

fn prompt(text: &str) -> Result<Zeroizing<String>, Fail> {
    let cannot = |e: io::Error| Fail(format!("cannot read passphrase: {e}"));
    let tty = File::options()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(cannot)?;
    // Echo goes off before the prompt appears, so nothing typed in answer to
    // it can be shown.
    let mut terminal = RawTerminal::new(tty).map_err(cannot)?;
    terminal.tty.write_all(text.as_bytes()).map_err(cannot)?;
    let typed = read_typed(&mut terminal.tty);
    drop(terminal);
    let Some(line) = typed.map_err(cannot)? else {
        // SAFETY: raise has no preconditions.
        unsafe { libc::raise(libc::SIGINT) };
        return fail("interrupted");
    };
    let text = std::str::from_utf8(&line).map_err(|_| Fail("passphrase is not UTF-8".into()))?;
    Ok(Zeroizing::new(text.to_owned()))
}

fn load_identity(
    alg: &Algorithms,
    path: &Path,
    pass_file: Option<&Path>,
) -> Result<Identity, Fail> {
    let (bytes, meta) = read_small(path, 1 << 20)?;
    if meta.uid() != euid() {
        return fail(format!("{} is owned by another user", path.display()));
    }
    let cost = keyfile::inspect(&bytes)?;
    if meta.mode() & 0o077 != 0 {
        if cost.is_none() {
            return fail(format!(
                "{} has no passphrase and other users can read it; run chmod 600 on it",
                path.display()
            ));
        }
        eprintln!("rabet: warning: other users can read {}", path.display());
    }
    if let Some(c) = cost {
        if !c.meets_floor() {
            eprintln!(
                "rabet: warning: {} uses weak Argon2id settings ({} KiB, {} passes); \
                 re-create it with rabet keygen",
                path.display(),
                c.m_kib,
                c.t
            );
        }
    }
    let passphrase = match (cost.is_some(), pass_file) {
        (false, _) => None,
        (true, Some(p)) => Some(read_passphrase_file(p)?),
        (true, None) => Some(prompt(&format!("Passphrase for {}: ", path.display()))?),
    };
    Ok(keyfile::open_identity(
        alg,
        &bytes,
        passphrase.as_ref().map(|p| p.as_str()),
    )?)
}

// ------------------------------------------------------------ replay cache

/// An exclusive-locked list of accepted message ids, held from check to
/// record so two concurrent `open`s cannot both accept the same file.
struct ReplayCache {
    file: File,
    ids: Vec<[u8; 32]>,
}

const LOCK_WAIT: Duration = Duration::from_secs(30);

impl ReplayCache {
    fn lock(path: &Path) -> Result<Self, Fail> {
        check_directory(&parent_of(path), Trust::Private)?;
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|e| Fail(format!("cannot open replay cache {}: {e}", path.display())))?;
        let meta = file.metadata()?;
        if !meta.is_file() || meta.uid() != euid() || meta.mode() & 0o077 != 0 {
            return fail(format!(
                "replay cache {} must be a regular file owned by you with mode 600",
                path.display()
            ));
        }
        // Make sure a newly created cache survives a power cut: syncing the
        // file does not sync its name in the directory.
        File::open(parent_of(path))?.sync_all()?;
        let start = Instant::now();
        loop {
            // SAFETY: the descriptor is valid for the lifetime of `file`.
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc == 0 {
                break;
            }
            if start.elapsed() > LOCK_WAIT {
                return fail("replay cache is locked by another process; gave up after 30 s");
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let mut raw = Vec::new();
        file.read_to_end(&mut raw)?;
        let whole = raw.len() - raw.len() % 32;
        if whole != raw.len() {
            // A torn append from a crash while recording. Ids are recorded
            // before any output is published, so the torn id's plaintext was
            // never delivered: dropping the fragment is safe.
            file.set_len(whole as u64)?;
            file.sync_all()?;
            eprintln!("rabet: warning: removed an incomplete record from the replay cache");
        }
        let ids = raw[..whole]
            .chunks_exact(32)
            .map(|c| c.try_into().unwrap())
            .collect();
        Ok(Self { file, ids })
    }

    fn contains(&self, id: &[u8; 32]) -> bool {
        self.ids.iter().any(|x| x == id)
    }

    fn record(&mut self, id: &[u8; 32]) -> Result<(), Fail> {
        self.file.seek(SeekFrom::End(0))?;
        self.file.write_all(id)?;
        self.file.sync_all()?;
        Ok(())
    }
    // The lock is released when the file is closed.
}

// ------------------------------------------------------------ commands

fn file_name(path: &Path) -> Result<String, Fail> {
    path.file_name()
        .and_then(|n| n.to_str())
        .map(str::to_owned)
        .ok_or_else(|| Fail("NAME must end in a file name".into()))
}

fn keygen(
    name: &Path,
    moderate: bool,
    no_pass: bool,
    pass_file: Option<&Path>,
    force: bool,
) -> Result<(), Fail> {
    let alg = Algorithms::load()?;
    let secret_path = name.with_file_name(format!("{}.rkey", file_name(name)?));
    let public_path = name.with_file_name(format!("{}.rpub", file_name(name)?));
    let mut secret_out = Staged::new(&secret_path, force, Trust::Private)?;
    let mut public_out = Staged::new(&public_path, force, Trust::Private)?;

    let passphrase = if no_pass {
        None
    } else if let Some(p) = pass_file {
        Some(read_passphrase_file(p)?)
    } else {
        let a = prompt("New passphrase: ")?;
        let b = prompt("Repeat passphrase: ")?;
        if *a != *b {
            return fail("passphrases do not match");
        }
        Some(a)
    };
    let cost = if moderate {
        Cost::MODERATE
    } else {
        Cost::STRONG
    };

    let id = Identity::generate(&alg)?;
    let sealed = Zeroizing::new(
        keyfile::seal_identity(&id, passphrase.as_ref().map(|p| (p.as_str(), cost))).map_err(
            |e| match e {
                Error::KeyFile(w) if w.contains("Argon2id failed") => Fail(format!(
                    "{e}; the default profile needs 2 GiB of memory, try --moderate"
                )),
                other => other.into(),
            },
        )?,
    );
    secret_out.file().write_all(&sealed)?;
    public_out.file().write_all(id.bundle().as_bytes())?;
    secret_out.publish(0o600)?;
    public_out.publish(0o644)?;
    eprintln!(
        "wrote {} and {}",
        secret_path.display(),
        public_path.display()
    );
    println!("{}", id.bundle().short_fingerprint());
    Ok(())
}

fn seal_cmd(
    to: &Path,
    key: &Path,
    output: Option<PathBuf>,
    pass_file: Option<&Path>,
    force: bool,
    file: &Path,
) -> Result<(), Fail> {
    let alg = Algorithms::load()?;
    let recipient = read_public(to)?;
    let sender = load_identity(&alg, key, pass_file)?;
    let dest = output.unwrap_or_else(|| append_ext(file, "rabet"));
    let (input, meta) = open_regular(file)?;
    let mut staged = Staged::new(&dest, force, Trust::Output)?;
    // No BufReader/BufWriter: their buffers would hold plaintext and are not
    // zeroed. The format already reads and writes in 64 KiB blocks.
    rabet::seal(
        &alg,
        input,
        meta.len(),
        staged.file(),
        &recipient,
        &sender,
        now(),
    )?;
    staged.publish(0o644)?;
    eprintln!(
        "sealed {} for {} -> {}",
        file.display(),
        recipient.short_fingerprint(),
        dest.display()
    );
    Ok(())
}

fn append_ext(path: &Path, ext: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".");
    s.push(ext);
    PathBuf::from(s)
}

fn default_open_output(file: &Path) -> Result<PathBuf, Fail> {
    let name = file_name(file)?;
    match name.strip_suffix(".rabet") {
        Some(stem) if !stem.is_empty() => Ok(file.with_file_name(stem)),
        _ => fail("cannot pick an output name; use -o"),
    }
}

struct OpenArgs<'a> {
    key: &'a Path,
    from: &'a [PathBuf],
    output: Option<PathBuf>,
    max_age: Option<u64>,
    replay_cache: Option<&'a Path>,
    max_size: u64,
    pass_file: Option<&'a Path>,
    force: bool,
    file: &'a Path,
}

fn open_cmd(a: OpenArgs<'_>) -> Result<(), Fail> {
    let alg = Algorithms::load()?;
    let senders = a
        .from
        .iter()
        .map(|p| read_public(p))
        .collect::<Result<Vec<_>, _>>()?;
    let recipient = load_identity(&alg, a.key, a.pass_file)?;
    let dest = match a.output {
        Some(d) => d,
        None => default_open_output(a.file)?,
    };
    let (input, _) = open_regular(a.file)?;
    let mut staged = Staged::new(&dest, a.force, Trust::Output)?;

    let mut cache = a.replay_cache.map(ReplayCache::lock).transpose()?;
    let opened = {
        let seen_fn = |id: &[u8; 32]| cache.as_ref().is_some_and(|c| c.contains(id));
        let policy = Policy {
            now: now(),
            max_age: a.max_age,
            seen: Some(&seen_fn),
            max_size: Some(a.max_size),
        };
        // Ciphertext reads may be buffered; plaintext goes straight to the
        // staged file, unbuffered, so no unzeroed copy is left in a buffer.
        rabet::open(
            &alg,
            BufReader::new(input),
            staged.file(),
            &recipient,
            &senders,
            &policy,
        )?
    };
    // Record first, then publish. A crash in between leaves the file marked
    // as opened but undelivered (fail closed) rather than delivered but
    // unmarked, which would let a replay through.
    if let Some(c) = cache.as_mut() {
        c.record(&opened.id)?;
    }
    if let Err(Fail(why)) = staged.publish(0o600) {
        let note = if cache.is_some() {
            " The file is now recorded in the replay cache, so opening it again needs a different --replay-cache."
        } else {
            ""
        };
        return fail(format!("{why}.{note}"));
    }
    drop(cache);
    eprintln!(
        "opened {} -> {}: {} bytes from {} ({}), sealed at {} (Unix time)",
        a.file.display(),
        dest.display(),
        opened.length,
        a.from[opened.sender].display(),
        senders[opened.sender].short_fingerprint(),
        opened.timestamp
    );
    Ok(())
}

fn main() -> ExitCode {
    harden_process();
    let cli = Cli::parse();
    let result = match &cli.command {
        Command::Keygen {
            name,
            moderate,
            no_passphrase,
            passphrase_file,
            force,
        } => keygen(
            name,
            *moderate,
            *no_passphrase,
            passphrase_file.as_deref(),
            *force,
        ),
        Command::Fingerprint { public } => {
            read_public(public).map(|b| println!("{}", b.short_fingerprint()))
        }
        Command::Seal {
            to,
            key,
            output,
            passphrase_file,
            force,
            file,
        } => seal_cmd(
            to,
            key,
            output.clone(),
            passphrase_file.as_deref(),
            *force,
            file,
        ),
        Command::Open {
            key,
            from,
            output,
            max_age,
            replay_cache,
            max_size,
            passphrase_file,
            force,
            file,
        } => open_cmd(OpenArgs {
            key,
            from,
            output: output.clone(),
            max_age: *max_age,
            replay_cache: replay_cache.as_deref(),
            max_size: *max_size,
            pass_file: passphrase_file.as_deref(),
            force: *force,
            file,
        }),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(Fail(msg)) => {
            eprintln!("rabet: {msg}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn typed(keys: &[u8]) -> Option<Vec<u8>> {
        let line = read_typed(&mut &keys[..]).unwrap();
        line.map(|l| l.to_vec())
    }

    #[test]
    fn typing_and_editing() {
        assert_eq!(typed(b"hunter2\rmore").unwrap(), b"hunter2");
        assert_eq!(typed(b"ab\x7fc\n").unwrap(), b"ac");
        assert_eq!(typed(b"\x7f\x7fa\n").unwrap(), b"a");
        assert_eq!(
            typed("caf\u{e9}\u{20ac}\x7f\x7fe\n".as_bytes()).unwrap(),
            b"cafe"
        );
        assert_eq!(typed(b"wrong\x15right\n").unwrap(), b"right");
        assert_eq!(typed(b"a\x1b[Db\x1bOC\x1b[1;5Cc\x01\n").unwrap(), b"abc");
        assert_eq!(typed(b"\n").unwrap(), b"");
        assert!(typed(b"abc\x03\n").is_none());
    }

    #[test]
    fn typing_limits() {
        let most = [&[b'a'; MAX_TYPED][..], b"\n"].concat();
        let line = read_typed(&mut &most[..]).unwrap().unwrap();
        assert_eq!((line.len(), line.capacity()), (MAX_TYPED, MAX_TYPED));
        let more = [&[b'a'; MAX_TYPED + 1][..], b"\n"].concat();
        assert!(read_typed(&mut &more[..]).is_err());
        assert!(read_typed(&mut &b"no enter"[..]).is_err());
        assert!(read_typed(&mut &b"\x04"[..]).is_err());
    }
}

"""Optional thin Python wrapper around the `rabet` command-line tool.

No cryptography happens in Python: every call runs the Rust binary. Pass
passphrases through files (never on the command line).
"""

import shutil
import subprocess
from pathlib import Path

__all__ = ["RabetError", "keygen", "seal", "open_file", "fingerprint"]


class RabetError(RuntimeError):
    """The tool refused; the message is its explanation."""


def _run(binary, *args):
    exe = binary or shutil.which("rabet")
    if not exe:
        raise RabetError("rabet binary not found on PATH")
    proc = subprocess.run([exe, *map(str, args)], capture_output=True, text=True)
    if proc.returncode != 0:
        raise RabetError(proc.stderr.strip().removeprefix("rabet: "))
    return proc.stdout.strip()


def keygen(name, passphrase_file=None, moderate=False, binary=None, no_passphrase=False):
    """Create an identity. An unprotected key needs an explicit no_passphrase=True."""
    if bool(passphrase_file) == bool(no_passphrase):
        raise RabetError("give either passphrase_file or no_passphrase=True")
    args = ["keygen", name]
    args += ["--no-passphrase"] if no_passphrase else ["--passphrase-file", passphrase_file]
    if moderate:
        args.append("--moderate")
    return _run(binary, *args)  # the short fingerprint


def fingerprint(public, binary=None):
    return _run(binary, "fingerprint", public)


def seal(file, to, key, output=None, passphrase_file=None, binary=None):
    args = ["seal", "--to", to, "--key", key, file]
    if output:
        args += ["-o", output]
    if passphrase_file:
        args += ["--passphrase-file", passphrase_file]
    _run(binary, *args)
    return Path(output) if output else Path(str(file) + ".rabet")


def open_file(file, key, senders, output, passphrase_file=None, max_age=None,
              replay_cache=None, binary=None):
    args = ["open", "--key", key, "-o", output, file]
    for s in ([senders] if isinstance(senders, (str, Path)) else senders):
        args += ["--from", s]
    if passphrase_file:
        args += ["--passphrase-file", passphrase_file]
    if max_age is not None:
        args += ["--max-age", max_age]
    if replay_cache:
        args += ["--replay-cache", replay_cache]
    _run(binary, *args)
    return Path(output)

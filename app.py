#!/usr/bin/env python3
"""Supervise one or more standalone Slipstream client listeners.

Environment variables:
    SLIPSTREAM_BIN
        Path to the slipstream-client executable.

    SLIPSTREAM_RESOLVER
        One or more resolvers separated by commas.
        Example: 1.1.1.1:53,8.8.8.8:53

    SLIPSTREAM_TARGETS
        Comma-separated domain:port targets.
        IPv6-style target addresses are not accepted because targets must be
        DNS domain names.

    SLIPSTREAM_RETRY_SECONDS
        Delay before restarting a failed client.

    SLIPSTREAM_ERROR_GRACE_SECONDS
        Time allowed for recovery after connection closed/client error.

    SLIPSTREAM_START_GRACE_SECONDS
        Maximum time allowed to receive the first connection ready message.

    SLIPSTREAM_TERMINATE_TIMEOUT
        Time allowed for graceful child termination.

    SLIPSTREAM_LOGDIR
        Directory containing per-listener log files.

    SLIPSTREAM_LOG_MAX_BYTES
        Rotate a log after it reaches this size. Set to 0 to disable rotation.

    SLIPSTREAM_LOG_BACKUPS
        Number of rotated log files to retain.
"""

from __future__ import annotations

import ipaddress
import os
import queue
import re
import signal
import subprocess
import sys
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Optional


DOMAIN_RE = re.compile(
    r"(?=^.{1,253}\.?$)"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z]{2,63}\.?$"
)


def env_int(
    name: str,
    default: int,
    *,
    minimum: int = 0,
    maximum: Optional[int] = None,
) -> int:
    raw = os.environ.get(name, str(default)).strip()

    try:
        value = int(raw)
    except ValueError as exc:
        raise SystemExit(f"{name} must be an integer; received {raw!r}") from exc

    if value < minimum:
        raise SystemExit(f"{name} must be at least {minimum}")

    if maximum is not None and value > maximum:
        raise SystemExit(f"{name} must not exceed {maximum}")

    return value


BIN = os.environ.get(
    "SLIPSTREAM_BIN",
    "/usr/local/bin/slipstream-client",
).strip()

LOGDIR = Path(
    os.environ.get("SLIPSTREAM_LOGDIR", "/var/log/slipstream").strip()
)

RETRY_SECONDS = env_int(
    "SLIPSTREAM_RETRY_SECONDS",
    300,
    minimum=1,
    maximum=86400,
)

ERROR_GRACE_SECONDS = env_int(
    "SLIPSTREAM_ERROR_GRACE_SECONDS",
    30,
    minimum=1,
    maximum=3600,
)

START_GRACE_SECONDS = env_int(
    "SLIPSTREAM_START_GRACE_SECONDS",
    60,
    minimum=1,
    maximum=3600,
)

TERMINATE_TIMEOUT = env_int(
    "SLIPSTREAM_TERMINATE_TIMEOUT",
    5,
    minimum=1,
    maximum=120,
)

LOG_MAX_BYTES = env_int(
    "SLIPSTREAM_LOG_MAX_BYTES",
    10 * 1024 * 1024,
    minimum=0,
)

LOG_BACKUPS = env_int(
    "SLIPSTREAM_LOG_BACKUPS",
    3,
    minimum=0,
    maximum=20,
)

TARGETS_RAW = os.environ.get(
    "SLIPSTREAM_TARGETS",
    "r.iooq.ir:20817",
)

RESOLVERS_RAW = os.environ.get(
    "SLIPSTREAM_RESOLVER",
    "8.8.8.8:53",
)


stop_event = threading.Event()
children: dict[str, subprocess.Popen[str]] = {}
children_lock = threading.RLock()
log_lock = threading.Lock()


def log(message: str) -> None:
    """Write an atomic manager log line."""

    with log_lock:
        print(
            f"[{datetime.now().astimezone():%Y-%m-%d %H:%M:%S %z}] "
            f"{message}",
            flush=True,
        )


def valid_domain(value: str) -> bool:
    value = value.rstrip(".")
    return bool(DOMAIN_RE.fullmatch(value))


def parse_endpoint(value: str) -> tuple[str, int]:
    """Parse an IPv4/IPv6 resolver endpoint."""

    value = value.strip()

    if value.startswith("["):
        closing = value.find("]")
        if closing < 0 or closing + 1 >= len(value):
            raise ValueError("expected [IPv6]:port")

        host = value[1:closing]
        separator = value[closing + 1 : closing + 2]
        port_text = value[closing + 2 :]

        if separator != ":":
            raise ValueError("expected [IPv6]:port")
    else:
        try:
            host, port_text = value.rsplit(":", 1)
        except ValueError as exc:
            raise ValueError("expected IP:port") from exc

    try:
        ipaddress.ip_address(host)
    except ValueError as exc:
        raise ValueError("resolver host must be an IPv4 or IPv6 address") from exc

    try:
        port = int(port_text)
    except ValueError as exc:
        raise ValueError("resolver port must be an integer") from exc

    if not 1 <= port <= 65535:
        raise ValueError("resolver port must be between 1 and 65535")

    return host, port


def canonical_resolver(value: str) -> str:
    host, port = parse_endpoint(value)
    ip = ipaddress.ip_address(host)

    if ip.version == 6:
        return f"[{ip.compressed}]:{port}"

    return f"{ip.compressed}:{port}"


def parse_resolvers(raw: str) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()

    for item in raw.replace("\n", ",").split(","):
        item = item.strip()
        if not item:
            continue

        try:
            resolver = canonical_resolver(item)
        except ValueError as exc:
            raise SystemExit(
                f"Invalid SLIPSTREAM_RESOLVER entry {item!r}: {exc}"
            ) from exc

        if resolver not in seen:
            result.append(resolver)
            seen.add(resolver)

    if not result:
        raise SystemExit("SLIPSTREAM_RESOLVER contains no resolvers")

    return result


def parse_targets(raw: str) -> list[tuple[str, int]]:
    result: list[tuple[str, int]] = []
    seen_targets: set[tuple[str, int]] = set()
    seen_ports: set[int] = set()

    for item in raw.split(","):
        item = item.strip()
        if not item:
            continue

        try:
            domain, port_text = item.rsplit(":", 1)
            domain = domain.strip().lower().rstrip(".")
            port = int(port_text)
        except (ValueError, TypeError) as exc:
            raise SystemExit(
                f"Invalid SLIPSTREAM_TARGETS entry {item!r}; "
                "expected domain:port"
            ) from exc

        if not valid_domain(domain):
            raise SystemExit(
                f"Invalid domain in SLIPSTREAM_TARGETS: {domain!r}"
            )

        if not 1 <= port <= 65535:
            raise SystemExit(
                f"Invalid port in SLIPSTREAM_TARGETS: {port!r}"
            )

        target = (domain, port)

        if target in seen_targets:
            continue

        if port in seen_ports:
            raise SystemExit(
                f"Duplicate local listener port in SLIPSTREAM_TARGETS: {port}"
            )

        result.append(target)
        seen_targets.add(target)
        seen_ports.add(port)

    if not result:
        raise SystemExit("SLIPSTREAM_TARGETS contains no valid targets")

    return result


RESOLVERS = parse_resolvers(RESOLVERS_RAW)
TARGETS = parse_targets(TARGETS_RAW)


def process_key(domain: str, port: int) -> str:
    return f"{domain}:{port}"


def child_environment() -> dict[str, str]:
    env = os.environ.copy()
    env.setdefault("RUST_BACKTRACE", "1")
    return env


def build_command(domain: str, port: int) -> list[str]:
    command = [
        BIN,
        "--domain",
        domain,
    ]

    for resolver in RESOLVERS:
        command.extend(["--resolver", resolver])

    command.extend(
        [
            "--tcp-listen-host",
            "127.0.0.1",
            "--tcp-listen-port",
            str(port),
            "--congestion-control",
            "bbr",
            "--keep-alive-interval",
            "1000",
        ]
    )

    return command


def rotate_log(path: Path) -> None:
    """Rotate one listener log without external dependencies."""

    if LOG_MAX_BYTES <= 0 or LOG_BACKUPS <= 0:
        return

    try:
        if path.stat().st_size < LOG_MAX_BYTES:
            return
    except FileNotFoundError:
        return
    except OSError as exc:
        log(f"[log] Cannot inspect {path}: {exc}")
        return

    try:
        oldest = path.with_name(f"{path.name}.{LOG_BACKUPS}")
        oldest.unlink(missing_ok=True)

        for index in range(LOG_BACKUPS - 1, 0, -1):
            source = path.with_name(f"{path.name}.{index}")
            destination = path.with_name(f"{path.name}.{index + 1}")

            if source.exists():
                source.replace(destination)

        path.replace(path.with_name(f"{path.name}.1"))
    except OSError as exc:
        log(f"[log] Cannot rotate {path}: {exc}")


def terminate_process(
    proc: subprocess.Popen[str],
    *,
    timeout: int = TERMINATE_TIMEOUT,
) -> None:
    """Terminate a child and guarantee that it is reaped."""

    if proc.poll() is not None:
        try:
            proc.wait(timeout=0)
        except (subprocess.TimeoutExpired, ChildProcessError):
            pass
        return

    try:
        proc.terminate()
    except ProcessLookupError:
        return
    except OSError as exc:
        log(f"[process] Could not terminate PID {proc.pid}: {exc}")

    try:
        proc.wait(timeout=timeout)
        return
    except subprocess.TimeoutExpired:
        log(
            f"[process] PID {proc.pid} did not terminate within "
            f"{timeout}s; killing it"
        )

    try:
        proc.kill()
    except ProcessLookupError:
        pass
    except OSError as exc:
        log(f"[process] Could not kill PID {proc.pid}: {exc}")

    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        log(f"[process] PID {proc.pid} could not be reaped after SIGKILL")


def register_child(
    key: str,
    proc: subprocess.Popen[str],
) -> None:
    with children_lock:
        children[key] = proc


def unregister_child(
    key: str,
    proc: subprocess.Popen[str],
) -> None:
    with children_lock:
        if children.get(key) is proc:
            children.pop(key, None)


def output_reader(
    proc: subprocess.Popen[str],
    events: queue.Queue[tuple[str, str]],
) -> None:
    """Read child output without blocking its supervisor."""

    stream = proc.stdout

    if stream is None:
        events.put(("eof", ""))
        return

    try:
        for raw_line in stream:
            line = raw_line.rstrip("\r\n")

            # The queue is intentionally bounded. Discarding one old output
            # event is safer than blocking the child process indefinitely.
            while not stop_event.is_set():
                try:
                    events.put(("line", line), timeout=0.5)
                    break
                except queue.Full:
                    try:
                        events.get_nowait()
                    except queue.Empty:
                        pass
    except (OSError, ValueError) as exc:
        try:
            events.put(("reader_error", str(exc)), timeout=0.5)
        except queue.Full:
            pass
    finally:
        try:
            events.put(("eof", ""), timeout=0.5)
        except queue.Full:
            pass


def wait_before_restart(key: str, seconds: int, reason: str) -> bool:
    """Return True when shutdown was requested during the delay."""

    log(f"[{key}] {reason}; restarting in {seconds} seconds")
    return stop_event.wait(seconds)


def manage_target(domain: str, port: int) -> None:
    key = process_key(domain, port)
    logfile = LOGDIR / f"{port}.log"

    while not stop_event.is_set():
        rotate_log(logfile)
        command = build_command(domain, port)

        log(f"[{key}] Starting Slipstream")

        try:
            proc = subprocess.Popen(
                command,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                close_fds=True,
                env=child_environment(),
                start_new_session=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            if wait_before_restart(
                key,
                RETRY_SECONDS,
                f"start failed: {type(exc).__name__}: {exc}",
            ):
                break
            continue

        register_child(key, proc)

        events: queue.Queue[tuple[str, str]] = queue.Queue(maxsize=4096)
        reader_thread = threading.Thread(
            target=output_reader,
            args=(proc, events),
            daemon=True,
            name=f"slipstream-output-{port}",
        )
        reader_thread.start()

        started_at = time.monotonic()
        suspect_since: Optional[float] = None
        ready_seen = False
        reason = "Slipstream process exited"

        try:
            with logfile.open(
                "a",
                encoding="utf-8",
                errors="replace",
                buffering=1,
            ) as log_file:
                while not stop_event.is_set():
                    kind: Optional[str]
                    line: str

                    try:
                        kind, line = events.get(timeout=1)
                    except queue.Empty:
                        kind, line = None, ""

                    if kind == "line":
                        timestamped = (
                            f"[{datetime.now().astimezone():"
                            f"%Y-%m-%d %H:%M:%S %z}] {line}"
                        )
                        log_file.write(timestamped + "\n")
                        log(f"[{key}] {line}")

                        lower = line.casefold()

                        if "connection ready" in lower:
                            if not ready_seen:
                                log(f"[{key}] Connection is ready")
                            ready_seen = True
                            suspect_since = None
                            continue

                        if "address already in use" in lower:
                            reason = "local listener port is already in use"
                            break

                        if (
                            "connection closed" in lower
                            or "client error" in lower
                        ):
                            if suspect_since is None:
                                suspect_since = time.monotonic()
                                reason = (
                                    "connection error without recovery "
                                    "confirmation"
                                )

                    elif kind == "reader_error":
                        log(f"[{key}] Output reader error: {line}")

                    elif kind == "eof":
                        return_code = proc.poll()
                        reason = (
                            "output stream closed"
                            if return_code is None
                            else f"process exited with code {return_code}"
                        )
                        break

                    return_code = proc.poll()
                    if return_code is not None:
                        reason = f"process exited with code {return_code}"
                        break

                    now = time.monotonic()

                    if (
                        not ready_seen
                        and now - started_at >= START_GRACE_SECONDS
                    ):
                        reason = (
                            "no connection ready message within "
                            f"{START_GRACE_SECONDS} seconds"
                        )
                        break

                    if (
                        suspect_since is not None
                        and now - suspect_since >= ERROR_GRACE_SECONDS
                    ):
                        reason = (
                            "no recovery confirmation within "
                            f"{ERROR_GRACE_SECONDS} seconds"
                        )
                        break

        except OSError as exc:
            reason = f"log file error: {exc}"
            log(f"[{key}] {reason}")
        finally:
            terminate_process(proc)

            if proc.stdout is not None:
                try:
                    proc.stdout.close()
                except OSError:
                    pass

            reader_thread.join(timeout=2)
            unregister_child(key, proc)

        if stop_event.is_set():
            break

        if wait_before_restart(key, RETRY_SECONDS, reason):
            break

    log(f"[{key}] Supervisor stopped")


def shutdown(signum: Optional[int], _frame: object) -> None:
    """Signal-safe shutdown entry point for the main thread."""

    first_request = not stop_event.is_set()
    stop_event.set()

    if first_request:
        signal_name = "internal request"

        if signum is not None:
            try:
                signal_name = signal.Signals(signum).name
            except ValueError:
                signal_name = str(signum)

        log(
            "Stopping manager and managed Slipstream processes "
            f"after {signal_name}"
        )

    with children_lock:
        active = list(children.items())

    for key, proc in active:
        log(f"[{key}] Stopping PID {proc.pid}")
        terminate_process(proc)


def validate_runtime() -> None:
    if not BIN:
        raise SystemExit("SLIPSTREAM_BIN must not be empty")

    if not os.path.isfile(BIN):
        raise SystemExit(f"{BIN} was not found")

    if not os.access(BIN, os.X_OK):
        raise SystemExit(f"{BIN} is not executable")

    try:
        LOGDIR.mkdir(mode=0o750, parents=True, exist_ok=True)
        os.chmod(LOGDIR, 0o750)

        probe = LOGDIR / ".write-test"
        probe.touch(exist_ok=True)
        probe.unlink(missing_ok=True)
    except OSError as exc:
        raise SystemExit(
            f"Log directory {LOGDIR} is not writable: {exc}"
        ) from exc


def main() -> int:
    validate_runtime()

    signal.signal(signal.SIGINT, shutdown)
    signal.signal(signal.SIGTERM, shutdown)

    threads: list[threading.Thread] = []

    for domain, port in TARGETS:
        thread = threading.Thread(
            target=manage_target,
            args=(domain, port),
            daemon=False,
            name=f"slipstream-supervisor-{port}",
        )
        thread.start()
        threads.append(thread)

    log(
        "Manager started with "
        f"{len(TARGETS)} target(s) and {len(RESOLVERS)} resolver(s)"
    )

    exit_code = 0

    try:
        while not stop_event.wait(1):
            dead_threads = [
                thread.name for thread in threads if not thread.is_alive()
            ]

            if dead_threads:
                log(
                    "ERROR: supervisor thread stopped unexpectedly: "
                    + ", ".join(dead_threads)
                )
                exit_code = 1
                break
    except KeyboardInterrupt:
        log("Keyboard interrupt received")
    finally:
        shutdown(None, None)

        deadline = time.monotonic() + TERMINATE_TIMEOUT + 3

        for thread in threads:
            remaining = max(0.1, deadline - time.monotonic())
            thread.join(timeout=remaining)

        stuck = [thread.name for thread in threads if thread.is_alive()]

        if stuck:
            log(
                "ERROR: supervisor threads did not stop cleanly: "
                + ", ".join(stuck)
            )
            exit_code = 1

        log("Manager stopped")

    return exit_code


if __name__ == "__main__":
    sys.exit(main())

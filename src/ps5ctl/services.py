"""External service clients and process supervisors (host.js, PS5Upload, ShadowMountPlus, nexHEN)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
import time
from typing import Any
import urllib.error
from urllib.parse import quote
import urllib.request

from .net import os_kind, tcp_probe
from .paths import DOWNLOADS_DIR, FILTERED_HOST_JS, HOST_CERT, HOST_ROOT, load_catalog
from .ui import ui


_DETACH_LAUNCHER_JS = r"""
const fs = require("fs");
const { spawn } = require("child_process");
const [logFile, supervisorCode, ...supArgs] = process.argv.slice(1);
const outFd = fs.openSync(logFile, "a");
const child = spawn(process.execPath, ["-e", supervisorCode, ...supArgs], {
  detached: true,
  stdio: ["ignore", outFd, outFd],
});
fs.closeSync(outFd);
child.unref();
"""


_SUPERVISOR_JS = r"""
const fs = require("fs");
const { spawn } = require("child_process");
const [stopFile, stateFile, hostJs, ...hostArgs] = process.argv.slice(1);
const child = spawn(process.execPath, [hostJs, ...hostArgs], { stdio: ["ignore", "inherit", "inherit"] });
let stopping = false;
function stopChild() {
  if (stopping) return;
  stopping = true;
  try { child.kill("SIGTERM"); } catch (_) {}
  setTimeout(() => { try { child.kill("SIGKILL"); } catch (_) {} }, 2000).unref();
}
const timer = setInterval(() => {
  if (fs.existsSync(stopFile)) stopChild();
}, 200);
process.on("SIGTERM", stopChild);
process.on("SIGINT", stopChild);
child.on("exit", (code, sig) => {
  clearInterval(timer);
  try { fs.writeFileSync(stateFile, `exit:${code === null ? (sig || 1) : code}\n`); } catch (_) {}
  process.exit(code === null ? 0 : code);
});
"""


def find_node() -> tuple[str, str]:
    """Locate Node.js >= 18.3 (supporting util.parseArgs required by host.js). Returns (path, version)."""
    candidates: list[Path] = []
    if os.environ.get("NODE_BIN"):
        candidates.append(Path(os.environ["NODE_BIN"]))
    which_node = shutil.which("node")
    if which_node:
        candidates.append(Path(which_node))
    if os.environ.get("NVM_BIN"):
        candidates.append(Path(os.environ["NVM_BIN"]) / "node")

    nvm_dir = Path.home() / ".nvm" / "versions" / "node"
    if nvm_dir.is_dir():
        for p in sorted(nvm_dir.glob("*/bin/node"), reverse=True):
            candidates.append(p)

    candidates.extend(
        [
            Path.home() / ".volta" / "bin" / "node",
            Path("/opt/homebrew/bin/node"),
            Path("/usr/local/bin/node"),
            Path("/usr/bin/node"),
        ]
    )
    if os_kind() == "windows":
        candidates.extend(
            [
                Path("C:/Program Files/nodejs/node.exe"),
                Path("C:/Program Files (x86)/nodejs/node.exe"),
            ]
        )

    for candidate in candidates:
        if not candidate.is_file() or not os.access(candidate, os.X_OK):
            continue
        try:
            check = subprocess.run(
                [str(candidate), "-e", "const u=require('util'); if(typeof u.parseArgs!=='function') process.exit(1); console.log(process.version);"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if check.returncode == 0:
                return str(candidate), check.stdout.strip()
        except (OSError, subprocess.SubprocessError):
            continue

    raise RuntimeError("Node.js (>= 18.3 with util.parseArgs) was not found. Install Node.js or set NODE_BIN.")


def detect_privilege_cmd(dns_port: int, https_port: int, node_bin: str) -> str:
    """Return '', 'sudo', or 'doas' depending on OS, ports, and Linux capabilities."""
    if dns_port >= 1024 and https_port >= 1024:
        return ""
    kind = os_kind()
    if kind == "windows":
        return ""
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return ""
    if kind == "linux" and shutil.which("getcap"):
        try:
            real_node = str(Path(node_bin).resolve())
            proc = subprocess.run(["getcap", real_node], capture_output=True, text=True, timeout=3, check=False)
            if "cap_net_bind_service" in proc.stdout:
                return ""
        except (OSError, subprocess.SubprocessError):
            pass
    if shutil.which("sudo"):
        return "sudo"
    if shutil.which("doas"):
        return "doas"
    raise RuntimeError(
        f"Binding privileged ports ({dns_port}/{https_port}) requires root, sudo, doas, "
        "cap_net_bind_service (Linux), or ports >= 1024."
    )


class HostSupervisor:
    """Runs the DNS/HTTPS exploit host with nanoDNS filtering, bind checks, and orphan-free shutdown."""

    def __init__(
        self,
        node_bin: str,
        ip: str,
        upstream: str,
        dns_port: int = 53,
        https_port: int = 443,
        priv_cmd: str = "",
        host_js: Path = FILTERED_HOST_JS,
        host_root: Path = HOST_ROOT,
        host_cert: Path = HOST_CERT,
        dns_rules: dict[str, Any] | None = None,
        upstream_port: int = 53,
    ) -> None:
        self.node_bin = node_bin
        self.ip = ip
        self.upstream = upstream
        self.upstream_port = upstream_port
        self.dns_port = dns_port
        self.https_port = https_port
        self.priv_cmd = priv_cmd
        self.host_js = host_js
        self.host_root = host_root
        self.host_cert = host_cert
        self.dns_rules = dns_rules

        self.run_dir: Path | None = None
        self.log_file: Path | None = None
        self.state_file: Path | None = None
        self.stop_file: Path | None = None
        self.rules_file: Path | None = None
        self.proc: subprocess.Popen | None = None
        self._detached: bool = False
        self._log_fh = None

    def start(self, startup_timeout: float = 10.0) -> None:
        if not self.host_js.is_file():
            raise FileNotFoundError(f"Host script not found: {self.host_js}")
        if not self.host_cert.is_file():
            raise FileNotFoundError(f"TLS certificate not found: {self.host_cert}")

        self.run_dir = Path(tempfile.mkdtemp(prefix="ps5ctl-run-"))
        self.log_file = Path(tempfile.gettempdir()) / f"ps5-14xx-host-{os.getpid()}.log"
        self.state_file = self.run_dir / "state"
        self.stop_file = self.run_dir / "stop"
        self.log_file.write_text("", encoding="utf-8")
        self.state_file.write_text("", encoding="utf-8")

        sup_args = [
            str(self.stop_file),
            str(self.state_file),
            str(self.host_js),
            "--root",
            str(self.host_root),
            "--ip",
            self.ip,
            "--port",
            str(self.https_port),
            "--dns-port",
            str(self.dns_port),
            "--upstream",
            self.upstream,
        ]
        if self.host_js == FILTERED_HOST_JS:
            rules_data = self.dns_rules
            if rules_data is None:
                try:
                    rules_data = load_catalog().get("dns_filter")
                except Exception:
                    rules_data = None
            if rules_data:
                self.rules_file = self.run_dir / "dns-rules.json"
                self.rules_file.write_text(json.dumps(rules_data), encoding="utf-8")
                sup_args.extend(["--rules", str(self.rules_file)])
            if self.upstream_port != 53:
                sup_args.extend(["--upstream-port", str(self.upstream_port)])

        if self.priv_cmd:
            # Authenticate on the user's controlling TTY so macOS per-TTY sudo tickets work,
            # then spawn the supervisor detached via a short-lived elevated launcher that exits
            # immediately (so sudo's `use_pty` restores the terminal cleanly with no staircase output).
            if self.priv_cmd == "sudo":
                subprocess.run(["sudo", "-v"], check=True)
                launch_cmd = ["sudo", "-n"]
            elif self.priv_cmd == "doas":
                subprocess.run(["doas", "true"], check=True)
                launch_cmd = ["doas"]
            else:
                launch_cmd = [self.priv_cmd]

            launch_cmd.extend([self.node_bin, "-e", _DETACH_LAUNCHER_JS, str(self.log_file), _SUPERVISOR_JS, *sup_args])
            res = subprocess.run(launch_cmd, capture_output=True, text=True, check=False)
            if res.returncode != 0:
                err = (res.stderr or res.stdout or "").strip()
                self.stop()
                raise RuntimeError(
                    f"PS5 exploit host failed to launch with {self.priv_cmd}.\n{err}"
                )
            self._detached = True
        else:
            cmd = [self.node_bin, "-e", _SUPERVISOR_JS, *sup_args]
            self._log_fh = self.log_file.open("w", encoding="utf-8")
            popen_kwargs: dict[str, Any] = {
                "stdin": subprocess.DEVNULL,
                "stdout": self._log_fh,
                "stderr": subprocess.STDOUT,
            }
            if os.name != "nt":
                popen_kwargs["start_new_session"] = True
            self.proc = subprocess.Popen(cmd, **popen_kwargs)
            self._detached = False

        https_marker = f"https {self.ip}:{self.https_port}"
        dns_marker = f"dns {self.ip}:{self.dns_port}"
        deadline = time.monotonic() + startup_timeout
        while time.monotonic() < deadline:
            if self.state_file.stat().st_size > 0:
                break
            if self.proc is not None and self.proc.poll() is not None:
                break
            text = self.log_file.read_text(encoding="utf-8", errors="replace")
            if https_marker in text and dns_marker in text:
                return
            time.sleep(0.2)

        log_out = self.log_file.read_text(encoding="utf-8", errors="replace").strip()
        self.stop()
        raise RuntimeError(
            f"PS5 exploit host failed to bind DNS {self.ip}:{self.dns_port} / HTTPS {self.ip}:{self.https_port}.\n{log_out}"
        )

    def is_alive(self) -> bool:
        if self.state_file and self.state_file.is_file() and self.state_file.stat().st_size > 0:
            return False
        if self._detached:
            return self.run_dir is not None and self.run_dir.is_dir()
        if self.proc is None:
            return False
        return self.proc.poll() is None

    def read_log(self) -> str:
        if self.log_file and self.log_file.is_file():
            return self.log_file.read_text(encoding="utf-8", errors="replace")
        return ""

    def stop(self) -> None:
        if self.stop_file and self.run_dir and self.run_dir.is_dir():
            try:
                self.stop_file.write_text("stop\n", encoding="utf-8")
            except OSError:
                pass
        if self.proc is not None or self._detached:
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                if self.proc is not None and self.proc.poll() is not None:
                    break
                if self.state_file and self.state_file.is_file() and self.state_file.stat().st_size > 0:
                    break
                time.sleep(0.1)
            if self.proc is not None and self.proc.poll() is None and not self.priv_cmd:
                try:
                    self.proc.terminate()
                    self.proc.wait(timeout=2.0)
                except (OSError, subprocess.SubprocessError):
                    pass
        self._detached = False
        if self._log_fh is not None:
            try:
                self._log_fh.close()
            except OSError:
                pass
            self._log_fh = None
        if self.run_dir and self.run_dir.is_dir():
            shutil.rmtree(self.run_dir, ignore_errors=True)

    def __enter__(self) -> "HostSupervisor":
        self.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.stop()


def _http_json(method: str, url: str, body: dict[str, Any] | None = None, timeout: float = 10.0) -> dict[str, Any]:
    headers = {"Accept": "application/json"}
    data: bytes | None = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read()
        return json.loads(raw) if raw else {}


class ShadowMountClient:
    def __init__(self, ps5_addr: str, port: int = 10101) -> None:
        self.base = f"http://{ps5_addr}:{port}"

    def version(self, timeout: float = 2.0) -> dict[str, Any]:
        return _http_json("POST", f"{self.base}/api/v1/version", {}, timeout=timeout)

    def is_ready(self, timeout: float = 2.0) -> bool:
        try:
            self.version(timeout=timeout)
            return True
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError, ValueError):
            return False

    def scan(self, reset_attempts: bool = False, timeout: float = 30.0) -> dict[str, Any]:
        return _http_json("POST", f"{self.base}/api/v1/scan", {"reset_attempts": reset_attempts}, timeout=timeout)


class PS5UploadClient:
    def __init__(self, engine_url: str = "http://127.0.0.1:19113") -> None:
        self.base = engine_url.rstrip("/")

    def version(self, timeout: float = 2.0) -> dict[str, Any]:
        return _http_json("GET", f"{self.base}/api/version", timeout=timeout)

    def is_ready(self, timeout: float = 1.5) -> bool:
        try:
            self.version(timeout=timeout)
            return True
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError, ValueError):
            return False

    def send_helper(self, ps5_addr: str) -> bool:
        """Ask the running PS5Upload engine to send its bundled helper payload to elfldr (:9021)."""
        url = f"{self.base}/api/payload/send?host={quote(ps5_addr, safe='')}&confirm_friends=1"
        req = urllib.request.Request(
            url,
            data=b"",
            headers={"Accept": "application/json", "X-Confirm-Friends": "1"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=20.0) as resp:
                if not (200 <= resp.status < 300):
                    return False
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError):
            return False
        # Wait briefly for the PS5Upload AVA1 helper on port 9120 to start listening.
        for _ in range(15):
            if tcp_probe(ps5_addr, 9120, timeout=0.6):
                return True
            time.sleep(0.4)
        return tcp_probe(ps5_addr, 9120, timeout=1.0)

    def _poll_job(self, job_id: str, on_progress=None) -> dict[str, Any]:
        while True:
            job = _http_json("GET", f"{self.base}/api/jobs/{quote(str(job_id), safe='')}", timeout=30.0)
            job_data = job.get("job", job)
            if on_progress is not None:
                done_b = int(
                    job_data.get("bytes_sent")
                    or job_data.get("sent_bytes")
                    or job_data.get("transferred_bytes")
                    or 0
                )
                tot_b = int(job_data.get("bytes_total") or job_data.get("total_bytes") or 0)
                done_f = int(job_data.get("files_done") or job_data.get("files_sent") or 0)
                tot_f = int(job_data.get("files_total") or job_data.get("total_files") or 0)
                if done_b > 0 or done_f > 0:
                    on_progress(done_f, tot_f, done_b, tot_b)
            status = str(job_data.get("status", job.get("status", ""))).lower()
            if status in {"done", "failed", "cancelled", "interrupted"}:
                if status != "done":
                    err_reason = str(job_data.get("error_reason", ""))
                    err_msg = str(job_data.get("error", job))
                    raise RuntimeError(f"{err_reason}: {err_msg}" if err_reason else f"Upload job {job_id} {status}: {err_msg}")
                return job
            time.sleep(0.5)

    def _run_with_auto_helper(self, ps5_addr: str, fn):
        try:
            return fn()
        except Exception as exc:
            if "helper_not_ava1" in str(exc) and self.send_helper(ps5_addr):
                return fn()
            raise

    def install_pkg(self, ps5_addr: str, host_file: Path) -> dict[str, Any]:
        def _do() -> dict[str, Any]:
            res = _http_json(
                "POST",
                f"{self.base}/api/pkg/install",
                {"ps5_addr": ps5_addr, "host_file": str(host_file)},
                timeout=1800.0,
            )
            if res.get("error"):
                raise RuntimeError(str(res["error"]))
            return res

        return self._run_with_auto_helper(ps5_addr, _do)

    def upload_file(self, ps5_addr: str, src_file: Path, dest_path: str, on_progress=None) -> dict[str, Any]:
        def _do() -> dict[str, Any]:
            res = _http_json(
                "POST",
                f"{self.base}/api/transfer/file",
                {"addr": ps5_addr, "src": str(src_file), "dest": dest_path},
                timeout=1800.0,
            )
            job_id = res.get("job_id")
            if not job_id:
                if res.get("error"):
                    raise RuntimeError(str(res["error"]))
                return res
            return self._poll_job(str(job_id), on_progress=on_progress)

        return self._run_with_auto_helper(ps5_addr, _do)

    def upload_dir(
        self,
        ps5_addr: str,
        src_dir: Path,
        dest_root: str,
        skip_existing: bool = True,
        on_progress=None,
    ) -> dict[str, Any]:
        def _do() -> dict[str, Any]:
            res = _http_json(
                "POST",
                f"{self.base}/api/transfer/dir",
                {
                    "addr": ps5_addr,
                    "src_dir": str(src_dir),
                    "dest_root": dest_root,
                    "skip_existing": "fast" if skip_existing else "off",
                },
                timeout=1800.0,
            )
            job_id = res.get("job_id")
            if not job_id:
                if res.get("error"):
                    raise RuntimeError(str(res["error"]))
                return res
            return self._poll_job(str(job_id), on_progress=on_progress)

        return self._run_with_auto_helper(ps5_addr, _do)

    def launch_if_installed(self) -> bool:
        """Best-effort optional launch of PS5Upload companion app across macOS, Linux, Windows."""
        if self.is_ready():
            return True
        kind = os_kind()
        launched = False
        if kind == "macos":
            for app in (Path("/Applications/PS5Upload.app"), Path.home() / "Applications" / "PS5Upload.app"):
                if app.is_dir():
                    subprocess.Popen(["open", "-a", str(app)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    launched = True
                    break
            if not launched:
                arch = "mac-arm64" if "arm" in platform.machine().lower() else "mac-x64"
                dmgs = list((DOWNLOADS_DIR / "phantomptr__ps5upload").glob(f"*{arch}*.dmg"))
                ui.skip("PS5Upload.app not installed (optional)", str(dmgs[0]) if dmgs else "")
        elif kind == "linux":
            candidates = [Path(shutil.which("ps5upload"))] if shutil.which("ps5upload") else []
            candidates.extend((DOWNLOADS_DIR / "phantomptr__ps5upload").glob("*linux*.AppImage"))
            candidates.extend((Path.home() / "Applications").glob("PS5Upload*.AppImage"))
            for bin_path in candidates:
                if bin_path.is_file() and os.access(bin_path, os.X_OK):
                    subprocess.Popen([str(bin_path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
                    launched = True
                    break
            if not launched:
                ui.skip("PS5Upload not found on Linux (optional)")
        elif kind == "windows":
            candidates = [Path(shutil.which("PS5Upload.exe"))] if shutil.which("PS5Upload.exe") else []
            local_app = os.environ.get("LOCALAPPDATA")
            if local_app:
                candidates.append(Path(local_app) / "Programs" / "PS5Upload" / "PS5Upload.exe")
            candidates.append(Path("C:/Program Files/PS5Upload/PS5Upload.exe"))
            for exe in candidates:
                if exe.is_file():
                    subprocess.Popen([str(exe)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    launched = True
                    break
            if not launched:
                ui.skip("PS5Upload.exe not found (optional)")

        if launched:
            ready = False
            with ui.spinner(f"Waiting for PS5Upload engine ({self.base})..."):
                for _ in range(15):
                    if self.is_ready():
                        ready = True
                        break
                    time.sleep(1.0)
            if ready:
                ui.ok("PS5Upload engine ready", self.base)
                return True
            ui.warn("PS5Upload opened, but engine has not answered yet", "continuing with exploit host")
        return False


def probe_nexhen_service(host: str, ports: list[int]) -> int | None:
    """Return the first open nexHEN service port, or None."""
    with ThreadPoolExecutor(max_workers=len(ports)) as pool:
        results = list(pool.map(lambda p: p if tcp_probe(host, p, timeout=0.6) else 0, ports))
    for p in results:
        if p:
            return p
    return None


def detect_active_kstuff_session(
    ps5_addr: str,
    nexhen_ports: list[int],
    shadowmount_port: int = 10101,
) -> str | None:
    """Detect whether post-kstuff daemons are already active on the PS5 (re-injecting kstuff risks KP)."""
    sm = ShadowMountClient(ps5_addr, shadowmount_port)
    if sm.is_ready(timeout=1.2):
        return f"ShadowMountPlus (:{shadowmount_port})"
    nex_port = probe_nexhen_service(ps5_addr, nexhen_ports)
    if nex_port:
        return f"nexHEN (:{nex_port})"
    return None

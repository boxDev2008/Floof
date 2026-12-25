"""What build.py, dist.py and the scripts in tools/ share: running commands, downloading, and building in parallel only
what changed. Needs Python 3.9 or newer and nothing outside its standard library."""
import hashlib
import io
import lzma
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
IS_WINDOWS = os.name == "nt"
DEBIAN_MIRROR = "https://deb.debian.org/debian"
DOWNLOAD_ATTEMPTS = 3


class BuildError(Exception):
    """A failure to report without a traceback."""


def main(function):
    """Runs a script's main function and turns failures into an exit code."""
    try:
        function()
    except BuildError as error:
        sys.exit(str(error))
    except KeyboardInterrupt:
        sys.exit(130)


def host_arch():
    machine = platform.machine().lower()
    return {"amd64": "x64", "x86_64": "x64", "aarch64": "arm64"}.get(machine, machine)


def cpu_count():
    return len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else os.cpu_count() or 1


def require_linux(script):
    if not sys.platform.startswith("linux"):
        raise BuildError(f"{script} runs on Linux only. On Windows, run it in WSL.")


def require_tools(*tools):
    missing = [tool for tool in tools if not shutil.which(tool)]
    if missing:
        raise BuildError("missing tools: " + ", ".join(missing))


def use_llvm_config():
    """Puts the clang and lld that belong to llvm-config's LLVM first on PATH: a plain clang can be another version."""
    if shutil.which("llvm-config"):
        os.environ["PATH"] = output("llvm-config", "--bindir") + os.pathsep + os.environ["PATH"]


# ---- Commands

_running = set()
_running_lock = threading.Lock()
_stopping = threading.Event()


def run(*command, log=None, cwd=None):
    """Runs a command, with its output going to log if given, and raises BuildError if it fails."""
    command = [str(part) for part in command]
    if log:
        log.flush()
    with _running_lock:
        if _stopping.is_set():
            raise BuildError("stopped")
        try:
            process = subprocess.Popen(command, cwd=cwd, stdout=log, stderr=subprocess.STDOUT if log else None)
        except FileNotFoundError:
            raise BuildError(f"missing tool: {command[0]}") from None
        _running.add(process)
    try:
        code = process.wait()
    finally:
        with _running_lock:
            _running.discard(process)
    if code != 0:
        raise BuildError(f"{Path(command[0]).name} failed with exit code {code}")


def output(*command):
    """The standard output of a command, without the newline at the end."""
    command = [str(part) for part in command]
    try:
        return subprocess.run(command, check=True, stdout=subprocess.PIPE, text=True).stdout.strip()
    except FileNotFoundError:
        raise BuildError(f"missing tool: {command[0]}") from None
    except subprocess.CalledProcessError as error:
        raise BuildError(f"{Path(command[0]).name} failed with exit code {error.returncode}") from None


def version(*compiler):
    return output(*compiler, "--version").splitlines()[0]


def _stop_all():
    with _running_lock:
        _stopping.set()
        for process in _running:
            process.terminate()


class Job:
    """One of the things run_parallel builds: a name, a log file and how many commands it may run at once."""

    def __init__(self, name, log, jobs):
        self.name, self.log, self.jobs = name, log, jobs

    def say(self, text):
        print(text, file=self.log, flush=True)

    def run(self, *command, **options):
        run(*command, log=self.log, **options)

    def run_all(self, commands):
        with ThreadPoolExecutor(self.jobs) as pool:
            for result in [pool.submit(self.run, *command) for command in commands]:
                result.result()

    def compile(self, sources, obj_dir, suffix, command):
        """Compiles the sources in parallel with command(source, object) and returns the objects."""
        remake_dir(obj_dir)
        objects = [obj_dir / (source.stem + suffix) for source in sources]
        self.run_all(command(source, obj) for source, obj in zip(sources, objects))
        return objects


def run_parallel(build, names, logs):
    """Calls build(Job) for every name at once, each with a log in the logs folder, and reports how they went."""
    logs.mkdir(parents=True, exist_ok=True)
    jobs = max(2, -(-cpu_count() // len(names)))

    def build_one(name):
        start = time.monotonic()
        with open(logs / f"{name}.log", "w", encoding="utf-8") as log:
            job = Job(name, log, jobs)
            try:
                build(job)
            except BuildError as error:
                job.say(error)
                return None
        return time.monotonic() - start

    failed = False
    with ThreadPoolExecutor(len(names)) as pool:
        try:
            results = [(name, pool.submit(build_one, name)) for name in names]
            for name, result in results:
                seconds = result.result()
                if seconds is not None:
                    print(f"{name}: finished in {seconds:.1f}s", flush=True)
                    continue
                failed = True
                path = logs / f"{name}.log"
                tail = path.read_text(encoding="utf-8", errors="replace").splitlines()[-25:]
                print(f"{name} FAILED, the end of {path}:", *tail, sep="\n", flush=True)
        except BaseException:
            _stop_all()
            raise
    if failed:
        raise BuildError("build failed")


# ---- Building only what changed

def digest(*parts):
    """A key that changes when any of the parts does. The content of a Path counts, not its name."""
    result = hashlib.sha256()
    for part in parts:
        data = part.read_bytes() if isinstance(part, Path) else repr(part).encode()
        result.update(len(data).to_bytes(8, "little") + data)
    return result.hexdigest()


def is_current(stamp, key, *outputs):
    """True if the outputs exist and the stamp file says they were built with this key."""
    return stamp.is_file() and stamp.read_text().strip() == key and all(path.exists() for path in outputs)


# ---- Files

def remove(path):
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path)
    else:
        path.unlink(missing_ok=True)


def remake_dir(path):
    remove(path)
    path.mkdir(parents=True)


def copy(sources, folder):
    folder.mkdir(parents=True, exist_ok=True)
    for source in sources:
        shutil.copy(source, folder)


def find(folder, pattern):
    """The first file in the folder or below it that matches the pattern."""
    found = sorted(folder.rglob(pattern))
    if not found:
        raise BuildError(f"no {pattern} in {folder}")
    return found[0]


def newest(folder):
    """The subfolder with the highest version in its name, or None."""
    folders = [path for path in folder.glob("*") if path.is_dir()]
    return max(folders, key=lambda path: [int(n) for n in re.findall(r"\d+", path.name)], default=None)


# ---- Downloads

def download(url, path):
    path.parent.mkdir(parents=True, exist_ok=True)
    part = path.with_name(path.name + ".part")
    for attempt in range(1, DOWNLOAD_ATTEMPTS + 1):
        try:
            with urllib.request.urlopen(url, timeout=60) as response, open(part, "wb") as file:
                shutil.copyfileobj(response, file, 1 << 20)
                expected = response.headers.get("Content-Length")
                if expected and file.tell() != int(expected):
                    raise OSError("the connection closed early")
            break
        except OSError as error:
            if attempt == DOWNLOAD_ATTEMPTS or getattr(error, "code", 500) < 500:
                raise BuildError(f"could not download {url}: {error}") from None
            time.sleep(attempt)
    part.replace(path)


def git_clone(repository, folder, tag):
    try:
        run("git", "-c", "advice.detachedHead=false", "clone", "--quiet", "--depth", "1", "--branch", tag,
            "--recurse-submodules", "--shallow-submodules", f"https://github.com/{repository}.git", folder)
    except BaseException:
        remove(folder)  # half a clone would count as cloned
        raise


def extract(tar, folder):
    folder.mkdir(parents=True, exist_ok=True)
    options = {"filter": "tar"} if hasattr(tarfile, "tar_filter") else {}
    tar.extractall(folder, **options)


def _deb_data(deb):
    """The data.tar inside a .deb, which is an ar archive."""
    content = deb.read_bytes()
    position = 8
    while position < len(content):
        name = content[position:position + 16].decode().strip().rstrip("/")
        size = int(content[position + 48:position + 58])
        position += 60
        if name.startswith("data.tar"):
            return tarfile.open(fileobj=io.BytesIO(content[position:position + size]))
        position += size + size % 2
    raise BuildError(f"no data.tar in {deb}")


def fetch_debs(arch, release, packages, work, root):
    """Downloads Debian packages, given as name or name@release, and unpacks them into root."""
    indexes = {}
    for entry in packages:
        package, _, package_release = entry.partition("@")
        package_release = package_release or release
        if package_release not in indexes:
            index = work / f"Packages-{package_release}.xz"
            download(f"{DEBIAN_MIRROR}/dists/{package_release}/main/binary-{arch}/Packages.xz", index)
            text = lzma.decompress(index.read_bytes()).decode()
            indexes[package_release] = dict(re.findall(r"^Package: (\S+)\n(?:.+\n)*?Filename: (\S+)", text, re.M))
        if package not in indexes[package_release]:
            raise BuildError(f"no Debian package {package} in {package_release} for {arch}")
        deb = work / f"{package}.deb"
        download(f"{DEBIAN_MIRROR}/{indexes[package_release][package]}", deb)
        with _deb_data(deb) as data:
            extract(data, root)
        deb.unlink()

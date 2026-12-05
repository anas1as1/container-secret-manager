"""Write and read secrets by descriptor in the client's private tmpfs."""

import os
from pathlib import Path
from secrets import token_hex
import stat
from contextlib import contextmanager, suppress


# Must match app.secrets.MAX_SECRET_BYTES.
MAX_VALUE = 8192
REQUIRED_MOUNT_OPTIONS = {"nodev", "nosuid", "noexec"}


class DeliveryError(Exception):
    pass


def verify_mount(directory, path):
    info = os.fstat(directory)
    if os.geteuid() == 0 or (stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid) != (
        0o700, os.geteuid(), os.getegid()
    ):
        raise DeliveryError("Для каталога секретов нужен непривилегированный владелец и права 0700.")

    fdinfo = Path(f"/proc/self/fdinfo/{directory}").read_text().splitlines()
    mount_id = next((line.split()[1] for line in fdinfo if line.startswith("mnt_id:")), None)
    with open("/proc/self/mountinfo") as mounts:
        for line in mounts:
            left, right = line.split(" - ", 1)
            fields = left.split()
            if fields[0] == mount_id:
                options = set(fields[5].split(","))
                if (fields[3] == "/" and fields[4] == str(path) and right.split()[0] == "tmpfs"
                        and {"rw", *REQUIRED_MOUNT_OPTIONS} <= options):
                    return
                break
    raise DeliveryError("Каталог секретов должен быть отдельной защищённой точкой монтирования tmpfs.")


@contextmanager
def secret_directory(destination):
    path = Path(destination)
    if not path.is_absolute() or path.name in {"", ".", ".."}:
        raise DeliveryError("Настрой абсолютный путь к файлу секрета.")
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        verify_mount(directory, path.parent)
        yield directory, path.name
    finally:
        os.close(directory)


def verify_file(info):
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_uid != os.geteuid() or info.st_gid != os.getegid()):
        raise DeliveryError("Небезопасный тип, владелец или права файла секрета.")


def replace_secret(directory, name, value):
    try:
        previous = os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        pass
    else:
        verify_file(previous)

    temporary = ".csm-" + token_hex(16)
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                 0o600, dir_fd=directory)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            verify_file(os.fstat(stream.fileno()))
            stream.write(value)
        os.replace(temporary, name, src_dir_fd=directory, dst_dir_fd=directory)
    finally:
        with suppress(FileNotFoundError):
            os.unlink(temporary, dir_fd=directory)

"""Container entrypoint: repair /data ownership, then drop privileges.

Named volumes inherit the image's /data ownership (ave), but a volume
created by an older/root run or a bind mount can arrive root-owned and
the unprivileged backend then cannot open its SQLite file. When we
start as root, chown /data to ave and setuid down before exec; when
we start unprivileged (plain `docker run --user`), just exec and let
the app report any permission problem itself.

Starting as root without an ``ave`` user is a broken image: fail
loudly instead of silently exec'ing the backend as root. Ownership
repair uses lchown and never follows symlinks, so a symlink planted
in /data cannot trick the root entrypoint into chown'ing files
outside the volume. Only /data is repaired -- the app code under
/app is root-owned read-only for ave on purpose.
"""
import os
import pwd
import sys

DATA_DIR = os.environ.get("AVE_DATA_DIR", "/data")


def _repair_ownership(uid: int, gid: int) -> None:
    os.makedirs(DATA_DIR, exist_ok=True)
    # os.walk does not descend into symlinked dirs (followlinks is
    # off); lchown changes the link itself, never its target.
    for root, dirs, files in os.walk(DATA_DIR):
        os.lchown(root, uid, gid)
        for name in dirs + files:
            os.lchown(os.path.join(root, name), uid, gid)


def main() -> None:
    if len(sys.argv) < 2:
        print("entrypoint: no command given", file=sys.stderr)
        raise SystemExit(2)
    if os.geteuid() == 0:
        try:
            ave = pwd.getpwnam("ave")
        except KeyError:
            print("entrypoint: user 'ave' does not exist; refusing to "
                  "run the backend as root", file=sys.stderr)
            raise SystemExit(1) from None
        try:
            _repair_ownership(ave.pw_uid, ave.pw_gid)
        except OSError as exc:
            print(f"entrypoint: could not chown {DATA_DIR}: {exc}",
                  file=sys.stderr)
        os.setgroups([])
        os.setgid(ave.pw_gid)
        os.setuid(ave.pw_uid)
        if not os.environ.get("HOME") or os.environ["HOME"] == "/root":
            os.environ["HOME"] = ave.pw_dir
    os.execvp(sys.argv[1], sys.argv[1:])


if __name__ == "__main__":
    main()

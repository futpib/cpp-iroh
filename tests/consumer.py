"""Build an unrelated FTLC program using only the installed public files."""

import argparse
import filecmp
import os
from pathlib import Path
import shlex
import shutil
import subprocess as sp
import sys
import tempfile


FILES = {
    "include/iroh.hpp": "include/iroh.hpp",
    "build/libiroh.a": "lib/libiroh.a",
    "build/cpp-iroh.pc": "lib/pkgconfig/cpp-iroh.pc",
    "build/NOTICES": "share/cpp-iroh/NOTICES",
}


def stage(tmp):
    prefix = Path(tmp, "prefix")
    sp.run(["make", "install", "DESTDIR=", f"PREFIX={prefix}"], check=True)
    prefix = prefix.rename(Path(tmp, "relocated"))
    for source, installed in FILES.items():
        if not filecmp.cmp(source, prefix / installed, shallow=False):
            raise RuntimeError(f"installed file differs from {source}")
    return prefix


def installed_interop(tmp, wrapper, flags, libs):
    # Copy only the consumers and the reference executable into the sandbox.
    reference = Path(tmp, "iroh-reference")
    shutil.copy2(os.environ["IROH_REFERENCE"], reference)
    Path(tmp, "build").mkdir()
    for app in ("peer", "relays", "discovery", "concurrency", "async"):
        shutil.copyfile(f"tests/{app}.cpp", Path(tmp, f"{app}.cpp"))
        sp.run([*wrapper, *flags, f"{app}.cpp", *libs, "-o", f"build/{app}"],
               cwd=tmp, check=True)
    for app in ("concurrency", "async"):
        sp.run([*wrapper, f"build/{app}"], cwd=tmp, check=True, timeout=90)
    suites = ("interop", "discovery", "relays")
    for module in (*suites, "proxy"):
        shutil.copyfile(f"tests/{module}.py", Path(tmp, f"{module}.py"))
    env = dict(os.environ, TMPDIR=tmp, IROH_REFERENCE=str(reference), IROH_TEST_BIN_DIR="build")
    for suite in suites:
        sp.run([*wrapper, sys.executable, "-Bu", f"{suite}.py"], cwd=tmp, env=env,
               check=True, timeout=300)
    print("Installed FTLC consumers and Rust interoperability OK")


def main():
    if not __debug__:
        raise SystemExit("The consumer tests require Python assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--full", action="store_true", help="also run the installed Rust interop suites")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        existing = os.getenv("IROH_TEST_PREFIX") if args.full else None
        prefix = Path(existing).resolve() if existing else stage(tmp)
        if existing:
            for installed in FILES.values():
                if not (prefix / installed).is_file():
                    raise RuntimeError(f"missing installed file {prefix / installed}")
        shutil.copyfile("examples/echo.cpp", Path(tmp, "app.cpp"))
        compiler = os.environ.get("FTLC", "ftlc")
        wrapper = []
        if args.full or os.getenv("IROH_TEST_HIDE_SOURCE"):
            # An existing archive might refer to the original checkout even
            # when verification is building from a temporary copy.
            hidden = [Path.cwd()]
            if original := os.getenv("IROH_TEST_ORIGINAL_SOURCE"):
                hidden.append(Path(original))
            wrapper = ["bwrap", "--unshare-user", "--unshare-net", "--ro-bind", "/", "/",
                       "--dev", "/dev", "--proc", "/proc"]
            for repo in hidden:
                wrapper.extend(["--tmpfs", str(repo)])
            wrapper.extend(["--bind", tmp, tmp, "--chdir", tmp, "--"])
            for repo in hidden:
                sp.run([*wrapper, "test", "!", "-e", repo / "include/iroh.hpp"], cwd=tmp, check=True)
        flags = [compiler, "-std=c++23", "-Wall", "-Wextra", "-Werror", f"-I{prefix}/include"]
        libs = [f"-L{prefix}/lib", "-liroh"]
        sp.run([*wrapper, *flags, "-g", "-O0", "app.cpp", *libs, "-o", "app"], cwd=tmp, check=True)
        with sp.Popen(["./app"], cwd=tmp, stdout=sp.PIPE, text=True) as server:
            try:
                ticket = server.stdout.readline().strip()
                output = sp.check_output(["build/echo", ticket, "from another project"],
                                         timeout=10, text=True)
                assert output == "from another project\n"
                assert server.wait(timeout=5) == 0
            finally:
                if server.poll() is None:
                    server.kill()

        if args.full or shutil.which("pkg-config"):
            pc = dict(os.environ, PKG_CONFIG_PATH="", PKG_CONFIG_LIBDIR=str(prefix / "lib/pkgconfig"))

            def query(option):
                return sp.check_output([*wrapper, "pkg-config", option, "cpp-iroh"],
                                       env=pc, cwd=tmp, text=True).strip()

            assert Path(query("--variable=prefix")).resolve() == prefix
            assert query("--variable=ftlc") == sp.check_output([compiler, "--version"], text=True).strip()
            flags = [compiler, "-Wall", "-Wextra", "-Werror", *shlex.split(query("--cflags"))]
            libs = shlex.split(query("--libs"))
            print(f"Verified cpp-iroh.pc in {prefix}")

        Path(tmp, "server.cpp").write_text("""#include <iroh.hpp>
iroh::Endpoint listen_local() {
    iroh::Endpoint server({"127.0.0.1", 0});
    server.listen({"consumer"});
    return server;
}
""")
        Path(tmp, "client.cpp").write_text("""#include <iroh.hpp>
#include <cassert>
iroh::Endpoint listen_local();
int main() {
    auto server = listen_local();
    iroh::Endpoint client({"127.0.0.1", 0});
    auto incoming = server.accept_async();
    auto c = client.connect_async(server.addr(), "consumer").get();
    auto d = incoming.get();
    auto closing = c.closed();
    auto handle = server.weak_handle();
    assert(handle.upgrade()->id() == server.id());
    c.send_datagram("from client.cpp");
    assert(d.read_datagram() == "from client.cpp");
    server.close(19);
    c.wait_closed();
    assert(c.close_code() == 19 && closing.get().code == 19);
}
""")
        sp.run([*wrapper, *flags, "-c", "server.cpp", "client.cpp"], cwd=tmp, check=True)
        sp.run([*wrapper, *flags, "client.o", "server.o", *libs, "-o", "client"], cwd=tmp, check=True)
        sp.run([*wrapper, "./client"], cwd=tmp, check=True, timeout=15)
        print("Standalone and multi-file FTLC consumers OK")
        if args.full:
            installed_interop(tmp, wrapper, flags, libs)


if __name__ == "__main__":
    main()

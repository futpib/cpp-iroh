"""Build an unrelated FTLC program using only the installed public files."""

import os
from pathlib import Path
import shlex
import shutil
import subprocess as sp
import tempfile


def main():
    with tempfile.TemporaryDirectory() as tmp:
        prefix = Path(tmp, "prefix")
        sp.run(["make", "install", "DESTDIR=", f"PREFIX={prefix}"], check=True)
        prefix = prefix.rename(Path(tmp, "relocated"))
        shutil.copyfile("examples/echo.cpp", Path(tmp, "app.cpp"))
        compiler = os.environ.get("FTLC", "ftlc")
        wrapper = []
        if os.getenv("IROH_TEST_HIDE_SOURCE"):
            repo = Path.cwd()
            wrapper = ["bwrap", "--unshare-user", "--unshare-net", "--ro-bind", "/", "/",
                       "--dev", "/dev", "--proc", "/proc", "--tmpfs", str(repo),
                       "--bind", tmp, tmp, "--chdir", tmp, "--"]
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

        if shutil.which("pkg-config"):
            pc = dict(os.environ, PKG_CONFIG_PATH=str(prefix / "lib/pkgconfig"))

            def query(option):
                return sp.check_output(["pkg-config", option, "cpp-iroh"], env=pc, text=True).strip()

            assert query("--variable=ftlc") == sp.check_output([compiler, "--version"], text=True).strip()
            flags = [compiler, "-Wall", "-Wextra", "-Werror", *shlex.split(query("--cflags"))]
            libs = shlex.split(query("--libs"))
            print("Relocated pkg-config package OK")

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


if __name__ == "__main__":
    main()

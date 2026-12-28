"""Build an unrelated FTLC program using only the installed public files."""

import os
from pathlib import Path
import shutil
import subprocess as sp
import tempfile


def main():
    with tempfile.TemporaryDirectory() as tmp:
        prefix = Path(tmp, "prefix")
        sp.run(["make", "install", "DESTDIR=", f"PREFIX={prefix}"], check=True)
        shutil.copyfile("examples/echo.cpp", Path(tmp, "app.cpp"))
        compiler = os.environ.get("FTLC", "ftlc")
        sp.run([compiler, "-std=c++23", "-Wall", "-Wextra", "-Werror", "-g", "-O0",
                f"-I{prefix}/include", "app.cpp", f"-L{prefix}/lib", "-liroh", "-o", "app"],
               cwd=tmp, check=True)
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
        print("Standalone FTLC consumer OK")


if __name__ == "__main__":
    main()

"""Generate clangd commands even when make has no object left to rebuild."""
import json
import pathlib
import shlex
import sys

root = pathlib.Path.cwd()
compiler, flags, *sdk = sys.argv[1:]
commands = []
for source in sorted(root.glob("src/*.c")):
    commands.append({"directory": str(root), "file": str(source),
                     "arguments": [compiler, *shlex.split(flags), "-c", str(source)]})
generated = root / "build/af_xdp_driver.c"
if generated.exists() and sdk:
    commands.append({"directory": str(root), "file": str(generated),
                     "arguments": [compiler, *shlex.split(flags),
                                   "-I" + str(pathlib.Path(sdk[0]) / "drivers/net/af_xdp"),
                                   "-c", str(generated)]})
generated = root / "build/packet_gso_driver.c"
if generated.exists():
    commands.append({"directory": str(root), "file": str(generated),
                     "arguments": [compiler, *shlex.split(flags), "-c", str(generated)]})
for source in sorted(root.glob("examples/*.c")):
    commands.append({"directory": str(root), "file": str(source),
                     "arguments": [compiler, "-D_GNU_SOURCE", "-DEXAMPLE_USE_USTACK", "-std=gnu11", "-Iinclude", "-c", str(source)]})
for source in sorted(root.glob("tests/*.c")):
    test_flags = shlex.split(flags) if source.name in ("test_io.c", "test_packet_gso.c", "roce_dpdk.c") else ["-D_GNU_SOURCE", "-std=gnu11", "-Iinclude", "-Isrc"]
    commands.append({"directory": str(root), "file": str(source),
                     "arguments": [compiler, *test_flags, "-c", str(source)]})
(root / "compile_commands.json").write_text(json.dumps(commands, indent=2) + "\n")

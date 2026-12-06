# QSL: QNX Subsystem for Linux

[![test](https://github.com/00aka00/QSL/actions/workflows/test.yml/badge.svg)](https://github.com/00aka00/QSL/actions/workflows/test.yml)

QSL runs Linux programs on QNX OS 8.0 as they are: no rebuild and no
virtual machine. The CPU executes the Linux code directly, and QSL carries
out each Linux system call with QNX services, the way WSL1 does on Windows.

QNX systems often need software that only exists for Linux: vendor SDKs,
Python packages with native code, databases, developer tools. QSL runs it
next to QNX processes, and QNX's own controls (priority caps, CPU masks,
abilities, security policies) keep it away from real-time work.

```sh
qsl --install debian                             # a distribution
qsl                                              # its shell
qsl --install docker:postgres:alpine --name pg   # a container image
qsl --run pg                                     # its entry point
```

## What works

Alpine, Debian, Ubuntu and Void with their package managers; GCC, make,
git, Go, Python, Node.js, Ruby, Perl; SQLite, Redis, nginx; tmux, `ps`,
`top`, `strace`; public arm64 container images from Docker Hub and other
registries. Static and dynamic programs, glibc and musl.

Not available: 32-bit programs, `gdb`, cgroups and Docker inside a
distribution, kernel modules, eBPF, packet capture, Linux graphics drivers.

On the Linux Test Project's system-call suite, 981 of 1552 tests pass, 347
do not apply, and most of the rest need a block device.
[Compatibility](docs/compatibility.md) has the details and performance
figures.

## Documentation

* [User guide](docs/guide.md): install, first distribution, container
  images, services, files, network, real-time limits, troubleshooting.
* [Compatibility](docs/compatibility.md): tested programs, differences
  from Linux, LTP results, performance.
* [Architecture](docs/architecture.md): how system calls are caught and
  carried out.
* [Development](docs/development.md): building, testing, the source tree.

## Building

On Linux with QNX SDP 8.0:

```sh
source ~/qnx800/qnxsdp-env.sh
make qnx                    # build/qnx-aarch64le/qsl and qsl-exec
make test                   # self-tests on Linux, aarch64 under qemu-user
make test-qnx               # self-tests on a QNX target over ssh
```

Copy `qsl` and `qsl-exec` to the same directory on the target. QSL needs
no driver, service or change to the system image, and no root.

## Requirements

QNX OS 8.0 on aarch64. Linux programs must be built for aarch64 (arm64).

## License

MIT, see [LICENSE](LICENSE).

# Installation

```shell
cargo install --locked ch4
```

`--locked` builds ch4 with the versions of its dependencies that the release
was tested with.

*ch4* uses the [tokio](https://github.com/tokio-rs/tokio) runtime by default.
To build it with [smol](https://github.com/smol-rs/smol) or with the blocking
sockets of std, pick the feature `net-smol` or `net-std` instead:

```shell
cargo install --locked ch4 --no-default-features --features net-smol
```

On Linux, the `socket2` feature adds the option `--bind-device` to the build
with tokio, which sends the queries from the network interface that it names,
e.g. `--bind-device eth0`:

```shell
cargo install --locked ch4 --features socket2
```

*ch4* currently doesn't provide pre-built binaries.
See [rustup.rs](https://rustup.rs) for installation of cargo and the Rust toolchain.

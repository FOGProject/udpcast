# CLAUDE.md

FOG Project's copy of udpcast: upstream 20250223 plus FOG's IPv6 port.
`README.md` describes the layout, the history, and the release.

## Build and test

```
./configure
make udp-sender udp-receiver
grep -aq 'No suitable IPv6 network interface found' udp-sender udp-receiver
```

`.github/workflows/build.yml` runs the same steps on every pull request, and
checks that `config.h` found `getifaddrs` and `if_nametoindex`.

## Rules

- `configure` is generated and committed. A change to `configure.ac` or
  `Makefile.in` regenerates it (`autoreconf -fi`) in the same commit. Both
  consumers build without autoconf.
- Keep IPv4 behavior byte for byte. A patched host must work with a stock
  udpcast host in both directions.
- A release is a tag `v<upstream>-fog.<n>` and the asset that `make-release.sh`
  builds from it. FOS and the fogproject installer pin the tag.

## Documentation

User docs live in [FOGProject/fog-docs](https://github.com/FOGProject/fog-docs).
Every pull request here ships with its docs decision, as a `Docs:` line in the
pull request body:

- `Docs: FOGProject/fog-docs#<n>` names the fog-docs pull request.
- `Docs: none — <reason>` is for a change that a user cannot see.

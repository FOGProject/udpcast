# udpcast for FOG Project

udpcast 20250223 by Alain Knaff (<https://www.udpcast.linux.lu/>), plus FOG
Project's IPv6 dual-stack port. FOG uses `udp-sender` on the server and
`udp-receiver` in FOS for multicast imaging.

## Why this repository exists

FOG needs IPv6 multicast, and upstream udpcast is IPv4 only. Until this
repository existed, FOG carried the port twice: as Buildroot patches in
FOGProject/fos and as a tarball in FOGProject/fogproject. Nothing kept the two
the same, and they drifted (FOGProject/fogproject#2181). Now both consumers
download the same release asset.

## Layout

The history starts with the pristine upstream source, then one commit per
change:

| Commit | Change |
|---|---|
| udpcast 20250223 pristine source | upstream, unmodified |
| Add IPv6 (dual-stack) to the socket layer and the protocol | the port |
| Default to a 1436 byte block size on IPv6 | fits the IPv6 minimum MTU with no fragmentation |
| Check for ifaddrs.h, getifaddrs, inet_ntop and if_nametoindex | `configure.ac`, with `configure` regenerated |
| Guard the IPv6 code, accept scoped addresses, share interface scoring | |
| Check IPv6 scopes against the interface and parse numeric scopes strictly | |
| Reject an out-of-range numeric scope where unsigned long is 32 bits | |

IPv4 does not change. An IPv4 session puts the same bytes on the wire as stock
udpcast. A patched host works with a stock host in both directions.

## Consumers

| Consumer | Pins | Builds |
|---|---|---|
| FOGProject/fos | `UDPCAST_VERSION` in `Buildroot/package/udpcast/udpcast.mk` | `udp-receiver`, `udp-sender`; Buildroot still applies its own musl patch |
| FOGProject/fogproject | `FOG_UDPCAST_VERSION` in `packages/web/src/Base/System.php` | `udp-sender`, in the installer's `configureUDPCast` |

## Release

```
git tag -a v20250223-fog.<n> -m "udpcast v20250223-fog.<n>"
git push origin v20250223-fog.<n>
./make-release.sh v20250223-fog.<n> /some/outdir
gh release create v20250223-fog.<n> --verify-tag \
    /some/outdir/udpcast-v20250223-fog.<n>.tar.gz \
    /some/outdir/udpcast-v20250223-fog.<n>.tar.gz.sha256
```

Then bump the pin in both consumers. In FOS, also update the sha256 in
`udpcast.hash`.

## License

Upstream's: BSD-2-Clause and GPL-2.0+. See `COPYING`.

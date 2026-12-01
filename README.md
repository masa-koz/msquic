# SEERA MsQuic

A fork of [MsQuic](https://github.com/microsoft/msquic), maintained by
[SEERA Networks](https://github.com/seera-networks).

It adds client-initiated connection migration and the QUIC extensions built on
top of it — multipath, NAT traversal, address discovery, server-initiated
migration — and QMux, which carries the same streams and datagrams over TLS on
TCP for networks that will not pass QUIC. None of this is available in upstream
MsQuic today.

Everything else is upstream MsQuic: same API, same build, same MIT license.

```sh
git clone --recursive https://github.com/seera-networks/msquic.git
```

That is the only change. Build instructions, API, and documentation are
[upstream's](https://github.com/microsoft/msquic/tree/main/docs).

## Why this fork exists

Upstream MsQuic does not implement client-initiated migration, and the multipath
extension is built on top of it. Both were submitted upstream by one of our
engineers — [#4218](https://github.com/microsoft/msquic/pull/4218) (migration)
and [#4724](https://github.com/microsoft/msquic/pull/4724) (multipath) — but the
changes are large and review has not progressed.

We need these features in production, so we maintain them in the open here
rather than in a private tree.

**We intend to retire this fork.** The goal is to get everything merged upstream.
If that happens, use upstream.

## Differences from upstream

| Feature | Specification | Upstream status |
| --- | --- | --- |
| Client Initiated Migration | [RFC 9000 §9](https://www.rfc-editor.org/rfc/rfc9000#section-9) | [PR #4218](https://github.com/microsoft/msquic/pull/4218), open |
| Multipath | [RFC 10069](https://www.rfc-editor.org/rfc/rfc10069.html) | [PR #4724](https://github.com/microsoft/msquic/pull/4724), open |
| Address Discovery | [draft-ietf-quic-address-discovery](https://tools.ietf.org/html/draft-ietf-quic-address-discovery/) | not upstream |
| Server Initiated Migration | [draft-kozuka-quic-server-migration](https://datatracker.ietf.org/doc/html/draft-kozuka-quic-server-migration/) | not upstream |
| NAT Traversal | [draft-kozuka-quic-stateless-punch](https://datatracker.ietf.org/doc/html/draft-kozuka-quic-stateless-punch/), with [draft-munizaga-quic-alternative-server-address](https://datatracker.ietf.org/doc/html/draft-munizaga-quic-alternative-server-address/) | not upstream |
| Peer Address Advertisement | [draft-seemann-quic-nat-traversal](https://datatracker.ietf.org/doc/html/draft-seemann-quic-nat-traversal/) | not upstream |
| QMux | [draft-ietf-quic-qmux](https://datatracker.ietf.org/doc/html/draft-ietf-quic-qmux/) | not upstream |

There are no other intentional behavioural differences. If you find one that is
not listed here, please open an issue — it is a bug.

### NAT traversal

NAT traversal is two extensions together, which is a change from what this
fork first implemented.

The server's reachable addresses come from
[draft-munizaga-quic-alternative-server-address](https://datatracker.ietf.org/doc/html/draft-munizaga-quic-alternative-server-address/):
one frame carries the whole advertised set, a newer frame replaces it, and
leaving an address out is how it is withdrawn. A client says it accepts the
list by advertising the transport parameter; a server never sends it.

The punch request is
[draft-kozuka-quic-stateless-punch](https://datatracker.ietf.org/doc/html/draft-kozuka-quic-stateless-punch/).
Its frame names both halves of a candidate pair -- the client's own endpoint
and the server endpoint the server advertised -- so the server keeps no
per-attempt state and needs no sequence number to look a request up by. Both
endpoints advertise the parameter, and a client must advertise the alternative
address parameter as well, since the candidate pairs are formed against the set
that frame carries.

That replaced the `PUNCH_ME_NOW` frames of
[draft-seemann-quic-nat-traversal](https://datatracker.ietf.org/doc/html/draft-seemann-quic-nat-traversal/),
which paired a request to an advertised address by a per-address sequence
number the single advertised set cannot express. Those codepoints are retired.
What remains of that draft here is `ADD_ADDRESS` and `REMOVE_ADDRESS`, which is
how a peer's addresses arrive when the alternative address extension was not
negotiated -- with server-initiated migration, for instance, where the server
drives path creation and a client has no business adding paths of its own.

Which of it a connection uses is one setting, `AddAddressMode`: `AUTO` tracks
both ends' addresses and manages paths to match, `NAT_TRAVERSAL` opens a path
only where a candidate was configured and punches first, and `MANUAL` reports
every change and touches nothing. See
[docs/Settings.md](docs/Settings.md).

### QMux

QMux gives an application the stream and datagram operations of QUIC over a
reliable byte stream instead of UDP: QUIC frames, carried in length-delimited
records, over TLS on TCP. It is for the networks that drop or throttle QUIC,
where the alternative is a second protocol stack and a second set of stream
semantics.

Three entry points open one — `ConnectionQmuxOpen`,
`ConnectionQmuxOpenInPartition` and `ListenerQmuxOpen` — and everything after
that is the API you already use: the same streams, datagrams, settings and
events. Nothing about a UDP connection changes.

It needs TCP from the datapath, which only the epoll (Linux) and Windows
user-mode datapaths provide, so QMux is unavailable on macOS, on io_uring and
in kernel mode.

<!-- TODO: usage guides for the multipath, NAT traversal and QMux extensions -->

## Interoperability and testing

Multipath interoperability has been verified against
[noq](https://github.com/n0-computer/noq).

Stateless punch is the one mechanism a single host cannot test: with both
endpoints on one machine the direct path works whether or not a punch packet
was ever sent. `scripts/nat-punch-test.sh` builds Linux network namespaces with
real NATs in the path and runs the endpoints inside them; see
[docs/nat-punch-testing.md](docs/nat-punch-testing.md). It is deliberately not
a CI job.

CI is upstream's, minus the jobs that require Microsoft-internal resources, plus
tests covering each of the extensions above.

## Keeping up with upstream

The fork lives on the `seera-main` branch. We merge upstream `main` into it
roughly once a month. Because the diff is confined to path handling, upstream
churn in that area is low and the merges have been uneventful so far.

We do not currently publish builds tracking upstream release tags. If you need
one, open an issue and tell us which release.

## Who uses it

SEERA MsQuic is the QUIC implementation behind
<!-- TODO: link to ISEKAI link --> ISEKAI link, our MASQUE-based relay, where
the migration and multipath extensions are used to move connections from a relay
path onto a direct peer-to-peer path.

## Contributing

Issues, pull requests, and discussions are welcome.

- Bugs in the extensions listed above → here.
- Bugs in core MsQuic → please file them
  [upstream](https://github.com/microsoft/msquic/issues) so everyone benefits.

## License

MIT, same as upstream MsQuic.

## Protocol features

Inherited from upstream, in addition to the extensions above:

[![](https://img.shields.io/static/v1?label=RFC&message=9000&color=brightgreen)](https://tools.ietf.org/html/rfc9000)
[![](https://img.shields.io/static/v1?label=RFC&message=9001&color=brightgreen)](https://tools.ietf.org/html/rfc9001)
[![](https://img.shields.io/static/v1?label=RFC&message=9002&color=brightgreen)](https://tools.ietf.org/html/rfc9002)
[![](https://img.shields.io/static/v1?label=RFC&message=9221&color=brightgreen)](https://tools.ietf.org/html/rfc9221)
[![](https://img.shields.io/static/v1?label=RFC&message=9287&color=brightgreen)](https://tools.ietf.org/html/rfc9287)
[![](https://img.shields.io/static/v1?label=RFC&message=9368&color=brightgreen)](https://tools.ietf.org/html/rfc9368)
[![](https://img.shields.io/static/v1?label=RFC&message=9369&color=brightgreen)](https://tools.ietf.org/html/rfc9369)
[![](https://img.shields.io/static/v1?label=Draft&message=Load%20Balancers&color=blue)](https://tools.ietf.org/html/draft-ietf-quic-load-balancers)
[![](https://img.shields.io/static/v1?label=Draft&message=ACK%20Frequency&color=blue)](https://tools.ietf.org/html/draft-ietf-quic-ack-frequency)
[![](https://img.shields.io/static/v1?label=Draft&message=ReliableReset&color=blue)](https://tools.ietf.org/html/draft-ietf-quic-reliable-stream-reset/)
[![](https://img.shields.io/static/v1?label=Draft&message=Disable%20Encryption&color=blueviolet)](https://tools.ietf.org/html/draft-banks-quic-disable-encryption)
[![](https://img.shields.io/static/v1?label=Draft&message=Performance&color=blueviolet)](https://tools.ietf.org/html/draft-banks-quic-performance)
[![](https://img.shields.io/static/v1?label=Draft&message=CIBIR&color=blueviolet)](https://tools.ietf.org/html/draft-banks-quic-cibir)
[![](https://img.shields.io/static/v1?label=Draft&message=Timestamps&color=blueviolet)](https://tools.ietf.org/html/draft-huitema-quic-ts)

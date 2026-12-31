## v0.22.3 (unreleased, crimson-knight/crystal-mysql release/0.22)

* Closing a prepared statement now frees it on the server
  (`COM_STMT_CLOSE`). Before, every statement stayed there until its connection
  closed, also one that a statement cache with a limit had dropped, and at
  `max_prepared_stmt_count` (16,382 by default) the server refused the next
  statement of every connection with error 1461.
* A closed statement leaves its connection's statement cache at once, so the
  same SQL is prepared anew. A closed statement that is run again is prepared
  for that run and freed after it.
* With `prepared_statements_cache=false`, a statement is closed after its one
  use: after a query, an `exec`, a `scalar` and a failed one, on a connection and
  on a pool. Before, only a result set on a connection closed its statement.
  One limit remains: on a connection that you hold, a statement made by
  `connection.prepared.exec`, `.scalar`, `.query`, `.query_one` or `.query_all`
  stays until that connection closes.
* A command that cannot be sent because the server has ended the connection
  raises `DB::ConnectionLost`, so a pool runs it on another connection. Before,
  it raised `IO::Error`, or `Beryl::TLS::ConnectionClosed` over TLS. That error
  is now the `cause`.
* Upgrade note: with `prepared_statements_cache=false` each statement sends one
  more small packet, which the server does not answer. The driver sets
  `TCP_NODELAY` on its TCP connections, plain and with TLS, so the next command
  goes out at once; without it, that command waited about 40 ms on Linux.

## v0.22.2 (2026-12-27, crimson-knight/crystal-mysql release/0.22)

* The driver now requires [Beryl 0.2.14](https://github.com/amberframework/beryl/releases/tag/v0.2.14).
  This release includes Beryl's certificate verification fixes.

## v0.22.1 (2026-12-23, crimson-knight/crystal-mysql release/0.22)

* A server error in the middle of a result set now raises. When the server
  ends a query after some rows (`KILL QUERY`, `max_execution_time`), the
  driver reads the error packet, ends the result set and raises
  `MySql::Connection::PacketError`; the connection stays usable. Before, the
  next read waited forever.
* `MySql::Connection::PacketError#code` holds the server's error number
  (`UInt16`), or `nil` when the driver itself raised the error.
* Upgrade note: every server error message now begins with `Error <code>: `,
  for example `Error 1317: Query execution was interrupted`. Code that compares
  a whole message needs that prefix; better, it compares `#code`.
* A row whose first byte is `0xFE` in a packet of nine bytes or more is read as
  data. Before, it ended the results early.

## v0.22.0 (2026-12-09, crimson-knight/crystal-mysql release-0.20)

* crystal-db 0.15.0 (ec7b045), pinned exactly, as Grant pins it. crystal-db
  0.15 makes `DB::Connection#driver_name` abstract and adds `#server_name` and
  `#server_version`. `MySql::Connection` implements all three as upstream
  crystal-mysql 0.18.0 does: `driver_name` is `"mysql"`, `server_version` is
  the version string the server sends in its handshake, and `server_name` is
  `"MariaDB"` when that string contains `MariaDB`, otherwise `"MySQL"`
  (`MySql::Connection.server_name_for`).
* `MySql::Protocol::HandshakeV10` keeps the server version it reads
  (`#server_version`); its constructor takes it as a fifth argument.
* An app on crystal-db 0.14 (Grant 0.31.x) stays on v0.21.1.

## v0.21.1 (2026-12-08, crimson-knight/crystal-mysql release-0.20)

* Beryl 0.2.10 (9a21a4b), the release the coming Grant 0.31.1 and Amber
  2.0.0-beta.20 depend on, so an app resolves one Beryl. See the
  [Beryl 0.2.10 release notes](https://github.com/amberframework/beryl/releases/tag/v0.2.10).
* No API change from v0.21.0. An app on Amber 2.0.0-beta.19 (Beryl 0.2.9)
  stays on v0.21.0.

## v0.21.0 (2026-12-07, crimson-knight/crystal-mysql release-0.20)

* Beryl 0.2.9 (edb9f6d), the release Grant 0.31.0 and Amber 2.0.0-beta.19
  depend on, so an app resolves one Beryl. Beryl 0.2.8 and 0.2.9 add ML-DSA
  certificates and signatures, ML-KEM-1024 and a CNSA 2.0 profile, all
  opt-in, and `Socket#flush` takes its write lock once. A MySQL client
  configured as before negotiates as it did on 0.2.7.
* From Beryl 0.2.7 (3565fd8), which no crystal-mysql release carried: the TLS
  client now offers X25519MLKEM768 (post-quantum hybrid) first and sends an
  X25519 share beside it, so a MySQL server built on an OpenSSL without ML-KEM
  still completes in one round trip; each handshake flight goes out in one
  write.
* No API change from v0.20.0. An app on Amber 2.0.0-beta.18 (Beryl 0.2.6)
  stays on v0.20.0.

## v0.20.0 (2026-12-04, crimson-knight/crystal-mysql release-0.20)

* Beryl 0.2.6 (d3c04cf), the release Grant and Amber 2.0.0-beta.18 depend
  on, so an app resolves one Beryl (0.2.6 adds TLS `close_write`; nothing
  here calls it).

## v0.19.0 (2026-11-29, crimson-knight/crystal-mysql pr-123)

* Beryl is the only TLS backend. The `-Duse_openssl` opt-out, kept for one
  release after v0.18.0, is removed: `MySql::TLS` always runs on Beryl
  (TLS 1.3 only, in Crystal, no OpenSSL linked), and a build that still passes
  `-Duse_openssl` gets Beryl. A server that cannot speak TLS 1.3 gets the
  error that names TLS 1.3 (MySQL 8.0.16 or later with `tls_version =
  TLSv1.3`), or is reached with `ssl-mode=disabled` on a trusted network.
* CI drops the `-Duse_openssl` spec run and checks that a `-Duse_openssl`
  build links no OpenSSL.
* Beryl 0.2.5 (cc0948fd): faster TLS 1.3 on x86-64 (AES-GCM,
  ChaCha20-Poly1305, SHA-512, RSA, P-256, X25519 and Ed25519 from 0.2.4, MD5
  on AMD Zen from 0.2.5). Beryl 0.2.4 changed what a failed AEAD
  `decrypt(..., into:)` leaves in the buffer; crystal-mysql makes no such call.

## v0.18.2 (2026-11-25, crimson-knight/crystal-mysql pr-123)

* Client certificates (mutual TLS) on Beryl, the default TLS stack: `ssl-cert`
  and `ssl-key` are presented when the server asks for a certificate, in every
  `ssl-mode`, so accounts created with `REQUIRE X509`, `REQUIRE SUBJECT` or
  `REQUIRE ISSUER` log in with no `-Duse_openssl` build. Giving only one of
  the two raises `MySql::Connection::PacketError` naming the missing one.
* Beryl 0.2.3 (357b10ad): client certificates (mutual TLS).

## v0.18.1 (2026-11-25, crimson-knight/crystal-mysql pr-123)

* Beryl 0.2.1 (6afec738): a server certificate from a private CA whose
  certificates carry no authority key identifier now verifies, as with Go and
  OpenSSL. For the Amber stack's Beryl-adoption release.
* Without `ssl-ca`, the server is checked against the system roots; on macOS
  that is now /etc/ssl/cert.pem joined with Beryl's pinned Mozilla roots, since
  macOS 27.2.1's file lacks roots the keychain trusts.

## v0.17.0 (2025-09-05)

* Add support for unix socket connection. ([#115](https://github.com/crystal-lang/crystal-mysql/pull/115), thanks @bcardiff)
* Add ssl support. ([#117](https://github.com/crystal-lang/crystal-mysql/pull/117), thanks @bcardiff)
* Update to crystal-db ~> 0.14.0. ([#118](https://github.com/crystal-lang/crystal-mysql/pull/118), thanks @bcardiff)
* CI and spec maintenance ([#114](https://github.com/crystal-lang/crystal-mysql/pull/114), thanks @bcardiff)
* Update formatting ([#116](https://github.com/crystal-lang/crystal-mysql/pull/116), thanks @straight-shoota)

## v0.16.0 (2023-12-21)

* Update to crystal-db ~> 0.13.1. ([#112](https://github.com/crystal-lang/crystal-mysql/pull/112))

## v0.15.0 (2023-06-23)

* Update to crystal-db ~> 0.12.0. ([#107](https://github.com/crystal-lang/crystal-mysql/pull/107))
* Configure collation/charset using connection query params. ([#100](https://github.com/crystal-lang/crystal-mysql/pull/100), thanks @Dakad)

## v0.14.0 (2021-01-27)

* Update to crystal-db ~> 0.11.0. ([#101](https://github.com/crystal-lang/crystal-mysql/pull/101))
* Migrate CI to GitHub Actions. ([#102](https://github.com/crystal-lang/crystal-mysql/pull/102), thanks @bcardiff)

This release requires Crystal 1.0.0 or later.

## v0.13.0 (2021-01-26)

* Add `UUID` support. ([#76](https://github.com/crystal-lang/crystal-mysql/pull/76), thanks @kalinon)

## v0.12.0 (2020-09-30)

* Update to crystal-db ~> 0.10.0. ([#95](https://github.com/crystal-lang/crystal-mysql/pull/95))

This release requires Crystal 0.35.0 or later.

## v0.11.2 (2020-06-19)

* Fix compatibility issues for Crystal 0.35.1. ([#92](https://github.com/crystal-lang/crystal-mysql/pull/92), thanks @bcardiff)

## v0.11.1 (2020-06-09)

* Fix compatibility issues for Crystal 0.35.0. ([#90](https://github.com/crystal-lang/crystal-mysql/pull/90), thanks @bcardiff)

## v0.11.0 (2020-04-06)

* Update to crystal-db ~> 0.9.0. ([#88](https://github.com/crystal-lang/crystal-mysql/pull/88), thanks @bcardiff)
* Fix readme sample. ([#87](https://github.com/crystal-lang/crystal-mysql/pull/87), thanks @drum445)

## v0.10.0 (2019-12-11)

* Update to crystal-db ~> 0.8.0. ([#85](https://github.com/crystal-lang/crystal-mysql/pull/85))

## v0.9.0 (2019-09-20)

This release requires Crystal >= 0.30.0

* Update to crystal-db ~> 0.7.0

## v0.8.0 (2019-08-02)

* Fix compatibility issues for Crystal 0.30.0. ([#80](https://github.com/crystal-lang/crystal-mysql/pull/80), thanks @bcardiff)

## v0.7.0 (2019-07-03)

* Support implicit conversion from integer types to Bool ([#78](https://github.com/crystal-lang/crystal-mysql/pull/78), thanks @Blacksmoke16)
* Improve docs. ([#71](https://github.com/crystal-lang/crystal-mysql/pull/71), thanks @fernandes)

## v0.6.0 (2019-04-18)

* Fix compatibility issues for crystal 0.28.0 ([#73](https://github.com/crystal-lang/crystal-mysql/pull/73))
* Fix connection to IPv6 hosts ([#69](https://github.com/crystal-lang/crystal-mysql/pull/69), thanks @j8r)

## v0.5.1 (2018-11-06)

* Fix `read_lenenc_int` return `UInt64`.
* Add missing `IO#read_fully` when reading slice. ([#45](https://github.com/crystal-lang/crystal-mysql/pull/45), thanks @pacuum).

## v0.5.0 (2018-06-15)

* Fix compatibility issues for crystal 0.25.0 ([#60](https://github.com/crystal-lang/crystal-mysql/pull/60))
  * All the time instances are translated to UTC before saving them in the db
* Send quit packet before closing connection ([#61](https://github.com/crystal-lang/crystal-mysql/pull/61), thanks @liuyang1204)

## v0.4.0 (2017-12-29)

* Update to crystal-db ~> 0.5.0
* Fix compatibility issues for crystal 0.24.1 (thanks @lipanski)
  * Drop support for zero dates

## v0.3.3 (2017-11-08)

* Fix release connection. (see [#35](https://github.com/crystal-lang/crystal-mysql/pull/35) and [#38](https://github.com/crystal-lang/crystal-mysql/pull/38), thanks @benoist)
* Fix unprepared queries creation. ([#37](https://github.com/crystal-lang/crystal-mysql/pull/37), thanks @benoist)
* Fix use read_fully when reading slice. (see [#25](https://github.com/crystal-lang/crystal-mysql/issues/25))
* Add support for Date, Time and Mediumint. (see [#31](https://github.com/crystal-lang/crystal-mysql/pull/31) and [#41](https://github.com/crystal-lang/crystal-mysql/pull/41), thanks @crisward)

## v0.3.2 (2017-03-21)

* Update to crystal-db ~> 0.4.0

## v0.3.1 (2016-12-24)

* Update to crystal-db ~> 0.3.3
* Fix compatibility issues for crystal 0.20.3
* Add support for Timestamp

## v0.3.0 (2016-12-15)

* Update to crystal-db ~> 0.3.1
* Add support for unprepared statements using TextProtocol. This means only argless commands/query can be executed in unprepared fashion.
* Add support for Bool (stored as BOOL/TINYINT(1))

## v0.2.2 (2016-12-07)

* Remove restriction to use only DB::Any in some cases

## v0.2.1 (2016-12-07)

* Add support for TinyInt as Int8 and SmallInt as Int16. (thanks @crisward)
* Update to crystal 0.20.0 (thanks @tbrand)

## v0.2.0 (2016-10-20)

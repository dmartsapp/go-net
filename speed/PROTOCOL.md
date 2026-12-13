# The speed protocol, version 1

go-net's own protocol for [speed](README.md) tests. It is small on purpose, and it is not iperf3's: a go-net client talks to a go-net server only. Everything is on one port: TCP for the control connection and the TCP data, and UDP on the same port number while a UDP test runs.

## Connections

Every TCP connection to the server starts with a preamble, so one listening port serves both kinds:

| Kind | Bytes |
|---|---|
| Control | `GNSPEED` (7 bytes), `C`, the protocol version (1 byte: 1) |
| Data | `GNSPEED`, `D`, the test's token (16 bytes), the direction (1 byte: 0 upload, 1 download), the stream (2 bytes, big-endian, from 1) |

The server closes a connection that sends no preamble within 5 seconds, one whose preamble is not one of these, and a data connection that does not belong to the test in progress. A data connection belongs to the test when its token is the test's, it comes from the same IP address as the test's control connection, its direction is one the test has, its stream is in range, and no other connection has that direction and stream already.

## Control messages

After the preamble, the control connection carries JSON objects, one per line (`\n`), at most 16 MiB each. Each has exactly one of these fields:

| Field | From | Meaning |
|---|---|---|
| `hello` | client | The test asked for: `version`, `udp`, `direction` (`"upload"`, `"download"` or `"both"`), `streams`, `duration_ms`, `interval_ms`, `omit_ms`, `bitrate` (bits per second in each direction; 0 = unpaced TCP), `block` (TCP write size or UDP payload size, in bytes). |
| `accept` | server | Yes: `token` (32 hex digits) and, for UDP, `udp_port`. |
| `refuse` | server | No, and why, in words. The connection closes. |
| `ready` | server | The data paths are open: the test starts now. |
| `interval` | server | One interval of the upload, as the server counted it (go-net's `Interval`, durations in nanoseconds). |
| `sent` | either | What this side sent once its sending ended: `direction`, `bytes` and, for UDP, `packets`, each a list with one number per stream. |
| `result` | either | The receiver's totals for one direction (go-net's `Flow`). |
| `abort` | either | This side gives up, and why. |

## A test

1. The client connects, sends the control preamble and `hello`.
2. The server checks it against the protocol (a version it speaks, values in range: a UDP test must have a bitrate) and its own limits (duration, streams, the bitrate of a paced test, one test at a time), and answers `refuse` or `accept`.
3. The client opens the data paths, within 5 seconds:
   - **TCP:** one data connection per stream in each direction, each with its data preamble.
   - **UDP:** one socket per stream in each direction, connected to the server's `udp_port`, from which it sends an *open* datagram every 50 ms until the test starts: the token (16 bytes), the direction (1) and the stream (2, big-endian). The server takes a stream's port from its first open datagram that has the token and comes from the control connection's IP address.
4. The server sends `ready` and starts its clock; the client starts its clock when it reads `ready`.
5. For `duration_ms`, each sender sends:
   - **TCP:** blocks of random data, then it closes the connection.
   - **UDP:** datagrams of `block` bytes at its share of `bitrate`, each starting with a 27-byte header: the token's first 8 bytes, a sequence number (8 bytes, from 0), the time it was sent in nanoseconds since the sender's clock started (8), the stream (2) and the direction (1). The rest is random data.
6. Each receiver counts what arrives, by interval. The server sends each upload `interval` as it ends.
7. Each sender, when it has sent all, sends `sent`. Each receiver, once its streams have ended (TCP) or its datagrams have arrived after `sent` (UDP, waiting at most a second), sends `result`.
8. Each side waits for the other's `result` for what it sent, at most 10 seconds past the duration, and the connection closes.

## Counting

- **Bytes** are what the receiving program read: for UDP, each datagram's whole payload, its header included.
- **Intervals** are cut on the receiver's clock. The last interval ends when the last data arrived, or at the duration, whichever is later.
- **Omitted** intervals (those starting before `omit_ms`) are reported, and left out of the totals.
- **UDP loss** in an interval is the sequence numbers the stream advanced by, less the datagrams that arrived. In the totals it is what the sender sent less what arrived, so datagrams lost at the very end, which leave no gap to see, count too.
- **Out of order** is a datagram whose sequence number is lower than one already seen.
- **Jitter** is RFC 3550's running estimate (section 6.4.1): J += (|D| − J) / 16, with D the change in transit time between consecutive datagrams. The two clocks' offset cancels out.

## Safety

The server only ever sends to the client of the test it is running: over TCP connections that client opened, or over UDP to ports whose open datagrams came from the control connection's IP address. It cannot be used to send to a third party. It runs one test at a time, refuses tests over its limits, closes connections that say nothing, and ends every test at most 10 seconds past its duration whatever the client does.

# xmip-core-transport-secs-gem

SECS/GEM transport (SEMI Equipment Communications Standard and Generic Equipment Model), how semiconductor equipment talks to the factory host: SECS-II messages (SEMI E5) over High-Speed SECS Message Services (HSMS, SEMI E37) on TCP, conventionally port 5000. Each data message is one Stream, addressed by stream and function — S1F13 establishes communication, S6F11 reports an event, S2F41 sends a remote command — with a wait bit that says a reply is expected under the next function up. A Receive Location is the passive side: it listens, accepts each equipment's select and hands each data message up. A Send Location is the active side: it connects and selects, then sends each message as the stream and function its target names. A technology of [xmip-core-transport](https://github.com/xmip-io/xmip-core-transport).

## Sessions and the target

A selected HSMS session is meant to persist, and both ends keep it. A Send Location connects and selects once per equipment (`transport::Pool`), sends message after message on the session, and separates when the session is let go. A Receive Location keeps its listener, bound as its transport is opened (`Configured::listening`), and its equipment's sessions beside it (`transport::serving::Serving`, `src/peer.rs`): the select the first turn on each, a linktest one of its own, and every data message one receive's turn, from whichever equipment sends first.

A target is `secs-gem://host:5000?stream=6&function=11&wait=1`, S6F11 without a query, or a bare `host:port`; a stream over 127, more than its seven bits hold, is refused. It is read by `net::Target` in [xmip-core-library-net](https://github.com/xmip-io/xmip-core-library-net), its query decoded there. The origin URI carries what the header knew: `secs-gem://peer?session=1&stream=6&function=11`. `item` reads and writes the SECS-II bodies.

## Acknowledgement

A primary with the wait bit set is answered after the whole receive cycle, on
the connection it came on. On Accepted the reply goes under the next function
up with `<B 0>`, the accepted code SECS-II's acknowledge items share (ACKC5,
ACKC6, ACKC10, HCACK); on Refused it goes there with `<B 1>`, *error, not
accepted* (SEMI E5 section 10, the data item dictionary), so the equipment
does not send it again; on Failed the reply is `SxF0`, the abort SEMI E5
(section 9.2, function 0) gives a receiver that will not complete the
transaction, so the equipment sends it again. The session takes no next
message until the reply is written: what the equipment sends meanwhile waits
in its socket. A message without the wait bit expects nothing back, so
acceptance is at-most-once there. Each message arrives whole, one a receive.
A send that is answered `SxF0` fails as retryable; one answered a single
non-zero acknowledge code fails as permanent; the session is kept either way.

## Security

- **The wire.** In the clear on receive and on send. A Receive Location listens without the node's guard, Xmip's mutual TLS (Transport Layer Security), which the tcp technology's Receive Location takes.
- **What it presents.** Nothing. A Location naming a secret is refused as its node starts.
- **Not spoken yet.** Nothing in HSMS's standard, which defines no protection; the node's guard on the listener is not taken yet (open problem 278).

## The declaration

`src/declaration.rs` declares the settings and the scheme `secs-gem`, which `Configured` reads; the crate builds with its `declaration` feature alone, as the capability's guide says: [The declaration](https://github.com/xmip-io/xmip-core-transport/blob/main/doc/adding-a-transport.md#the-declaration). The session id `session` defaults to, `ANY_SESSION`, is declared there too, and the code reads it from there.

| setting | side | default | what it sets |
| --- | --- | --- | --- |
| `session` | send | `0xffff` | the session id, the device id, a select is made under |
| `wait` | send | optional | whether a send sets the wait bit and takes the reply |
| `timeout` | both | optional | how long a stalled or silent peer is waited on |

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.

//! Probe engine for MTR-NG
//!
//! Sends ICMP or ICMPv6 echo requests, UDP datagrams, or TCP SYN segments, with a
//! chosen TTL or hop limit and delivers the replies, each timestamped by a dedicated
//! receive thread the moment it arrives. Matching replies to probes and deciding
//! when a probe is lost happen in `tracer`.

use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, UdpSocket},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

use crate::args::ProbeProtocol;
use crate::icmp_ext::{extensions, extensions_v6, Extensions};

#[cfg(windows)]
mod icmp_api;
#[cfg(target_os = "linux")]
mod ping_socket;
#[cfg(unix)]
mod recvmsg;
use anyhow::{anyhow, Result};
#[cfg(windows)]
pub use icmp_api::IcmpApi;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::sync::mpsc;

/// Maximum MTU size for network packets
const MAX_MTU: usize = 1500;

/// Starting sequence number for probe packets
const INITIAL_SEQUENCE: u16 = 32768;

/// Maximum sequence number before wrapping back to initial
const MAX_SEQUENCE: u16 = 60999;

/// How often blocked receive threads check whether the engine was dropped
const RECEIVE_POLL: Duration = Duration::from_millis(100);

/// Flows a trace can use. Flow `f` probes carry identifier `base + f` and a
/// checksum fixed per flow (see `echo_request`).
pub const MAX_FLOWS: u16 = 64;

/// Checksum of every probe in flow 0; flow `f` uses `FLOW_CHECKSUM + f`. Any
/// value works if the range avoids 0x0000 and 0xffff, the two one's-complement zeros.
const FLOW_CHECKSUM: u16 = 0x2c00;

const ECHO_REQUEST: u8 = 8;
const ECHO_REQUEST_V6: u8 = 128;

/// Destination port of UDP probes in flow 0; flow `f` uses `UDP_PORT + f`.
/// traceroute's base port, unlikely to have a listener.
const UDP_PORT: u16 = 33434;

/// UDP probe payload after the two bytes that set the checksum
const UDP_PAYLOAD: &[u8] = b"mtr-ng";

/// Transport protocol numbers, for the checksum's pseudo-header
const UDP_PROTOCOL: u8 = 17;
const TCP_PROTOCOL: u8 = 6;

/// TCP flag bits (RFC 9293)
const TCP_FLAG_SYN: u8 = 0x02;
const TCP_FLAG_RST: u8 = 0x04;
const TCP_FLAG_ACK: u8 = 0x10;

/// First source port of our TCP probes, below the ephemeral range (32768 and up)
/// so the kernel's own sockets rarely hold one; flow `f` uses `base + f` and the
/// max-TTL canary uses `base + MAX_FLOWS`, so a round's target hop probe and its
/// canary never share a TCP 4-tuple. `open_tcp_sender` picks a base in this range.
const TCP_SOURCE_PORT: u16 = 24000;
const TCP_SOURCE_PORT_END: u16 = 32768 - MAX_FLOWS - 1;

/// Source port offset of the TCP canary, just past the flows' ports. Keeping it
/// separate stops a target from treating the canary's SYN as a duplicate of the
/// target hop's probe in the same round and dropping it.
const TCP_CANARY_PORT_OFFSET: u16 = MAX_FLOWS;

/// Types of responses we care about
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IcmpResponseType {
    EchoReply,
    TimeExceeded,
    /// The target's port is closed: a UDP probe arrived
    PortUnreachable,
    DestinationUnreachable,
    /// A router could not forward the probe without fragmenting it (Fragmentation
    /// Needed, Packet Too Big); its next link takes `mtu` bytes, 0 if it didn't say
    TooBig {
        mtu: u16,
    },
    /// The target answered a TCP SYN probe: SYN-ACK (port open) or RST (closed)
    TcpReply {
        syn_ack: bool,
    },
}

/// What a NAT on the way did to a probe, as the router that answered quotes it.
/// Most NATs, Linux's among them, translate the quote back, and are not seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Nat {
    /// The probe went on from this address, and the quote was left that way
    Source(IpAddr),
    /// The quote has this machine's address and identifier back, but the
    /// checksum the NAT changed with the identifier (IPv4 echo requests)
    Checksum,
}

/// Information about a probe response
#[derive(Debug, Clone)]
pub struct ProbeResponse {
    pub hop: usize,
    /// Which probe to this hop it answers (see `HopStats::increment_sent`)
    pub ordinal: Option<u64>,
    /// The round that sent the probe, held across a path reopen
    pub round: u64,
    pub source_addr: IpAddr,
    pub icmp_type: IcmpResponseType,
    pub rtt: Duration,
    /// TTL or hop limit of the reply as it arrived
    pub reply_ttl: Option<u8>,
    /// What the router appended to its error
    pub ext: Extensions,
    /// What a NAT did to the probe, if the router's quote shows it
    pub nat: Option<Nat>,
}

/// A reply to one of our probes, timestamped when it was received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub kind: IcmpResponseType,
    pub source: IpAddr,
    pub seq: u16,
    pub received_at: Instant,
    /// TTL or hop limit of the reply as it arrived
    pub ttl: Option<u8>,
    /// What the router appended to a Time Exceeded or Destination Unreachable
    pub ext: Extensions,
    /// What a NAT did to the probe, if the quote shows it
    pub nat: Option<Nat>,
}

/// Sends probes and delivers replies. Implementations only move packets;
/// matching replies to probes and timeouts are the tracer's job.
pub trait Prober: Send {
    /// Send one probe with the given TTL (IPv4) or hop limit (IPv6) in `flow`
    /// (below `MAX_FLOWS`), padded to `size` bytes with the IP header, though
    /// never smaller than its headers and what tells it apart.
    /// Probes in one flow look alike to load balancers, so they follow one path.
    /// Returns its sequence number and the time it was sent.
    fn send(&mut self, dst: IpAddr, ttl: u8, flow: u16, size: u16) -> io::Result<(u16, Instant)>;

    /// Send the max-TTL canary that checks the target is reachable. Defaults to
    /// `send`; protocols whose probes carry state (TCP) override it to put the
    /// canary on its own port, apart from the target's hop probe in the same round.
    fn send_canary(
        &mut self,
        dst: IpAddr,
        ttl: u8,
        flow: u16,
        size: u16,
    ) -> io::Result<(u16, Instant)> {
        self.send(dst, ttl, flow, size)
    }

    /// The stream of replies. Can be taken once.
    fn take_replies(&mut self) -> Option<mpsc::UnboundedReceiver<Reply>>;
}

/// Fields of an ICMP message that may answer one of our probes.
#[derive(Debug, Clone, PartialEq, Eq)]
struct IcmpReply {
    kind: IcmpResponseType,
    source: IpAddr,
    probe: Quoted,
    /// The rest of the quote, in an error
    quote: Option<Quote>,
    ttl: Option<u8>,
    ext: Extensions,
}

/// The probe an ICMP message answers, as far as it shows it
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Quoted {
    /// An echo request, quoted in an error or answered by an echo reply
    Echo { id: u16, seq: u16 },
    /// The UDP header of a datagram, quoted in an error
    Udp {
        src_port: u16,
        dst_port: u16,
        checksum: u16,
    },
    /// The first 8 bytes of a TCP header, quoted in an error (src port, dst port,
    /// sequence number); the probe's identity is the sequence number
    Tcp {
        src_port: u16,
        dst_port: u16,
        seq: u16,
    },
}

/// What an error quotes of a probe besides what identifies it, which shows a
/// NAT that changed the probe and didn't change the quote back
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Quote {
    /// Source address in the quoted IP header
    source: IpAddr,
    /// Destination address in the quoted IP header
    destination: IpAddr,
    /// Checksum of the quoted echo request or UDP header
    checksum: u16,
}

/// Source and destination ports of our TCP SYN probes
#[derive(Debug, Clone, Copy)]
struct TcpPorts {
    /// Source port of flow 0; flow `f` uses `first_src_port + f` and the canary
    /// uses `first_src_port + MAX_FLOWS`
    first_src_port: u16,
    /// Destination port of every probe
    dst_port: u16,
}

/// Source port of a TCP probe in `flow`; the canary has its own port next to the
/// flows' range.
fn tcp_source_port(first_src_port: u16, flow: u16, canary: bool) -> u16 {
    let offset = flow + if canary { TCP_CANARY_PORT_OFFSET } else { 0 };
    first_src_port + offset
}

/// Whether `port` is a source port of one of our TCP probes: a flow's or the
/// canary's.
fn is_our_tcp_source_port(ports: TcpPorts, port: u16) -> bool {
    let offset = port.wrapping_sub(ports.first_src_port);
    offset < MAX_FLOWS || offset == TCP_CANARY_PORT_OFFSET
}

/// Which quoted probes are ours, and their sequence numbers
#[derive(Debug, Clone)]
struct Ours {
    /// Identifier of flow 0's echo requests
    packet_id: u16,
    /// The address we are tracing, which replies must name or come from
    target: IpAddr,
    /// Source port of our UDP probes, when probing with UDP
    udp_port: Option<u16>,
    /// Ports of our TCP probes, when probing with TCP
    tcp: Option<TcpPorts>,
    /// The address probes leave from, if known
    source: Option<IpAddr>,
    /// Quoted sources other than `source` that are this machine's all the same
    /// (an IPv6 temporary address that took over), and those that aren't
    local: HashMap<IpAddr, bool>,
}

impl Ours {
    fn new(packet_id: u16, target: IpAddr, udp_port: Option<u16>, source: Option<IpAddr>) -> Self {
        Self {
            packet_id,
            target,
            udp_port,
            tcp: None,
            source,
            local: HashMap::new(),
        }
    }

    /// Whether `reply` answers a probe for our target. Raw ICMP sockets see
    /// every ICMP packet on the host, so another mtr-ng process's reply can
    /// carry identifiers in our flow range and a sequence number in flight.
    fn for_target(&self, reply: &IcmpReply) -> bool {
        match reply.kind {
            IcmpResponseType::EchoReply => reply.source == self.target,
            // An error quotes the probe's IP header. A ping socket hands back
            // the probe without a quote, but the kernel scopes those errors to
            // the socket that sent the probe.
            _ => reply
                .quote
                .is_none_or(|quote| quote.destination == self.target),
        }
    }

    /// The sequence number of `probe` if it is ours, and what a NAT did to it.
    fn seq(&mut self, probe: Quoted, quote: Option<Quote>) -> Option<(u16, Option<Nat>)> {
        match probe {
            Quoted::Echo { id, seq } if self.udp_port.is_none() && self.tcp.is_none() => {
                let flow = id.wrapping_sub(self.packet_id);
                if flow >= MAX_FLOWS {
                    return None;
                }
                let nat = match (self.translated(quote), quote) {
                    (Some(from), _) => Some(Nat::Source(from)),
                    // An ICMPv6 checksum covers the addresses, so only IPv4's is
                    // known in advance.
                    (None, Some(quote))
                        if quote.source.is_ipv4() && quote.checksum != FLOW_CHECKSUM + flow =>
                    {
                        Some(Nat::Checksum)
                    }
                    _ => None,
                };
                Some((seq, nat))
            }
            Quoted::Udp {
                src_port,
                dst_port,
                checksum,
            } if self.udp_port.is_some() => {
                let port = self.udp_port?;
                if dst_port.wrapping_sub(UDP_PORT) >= MAX_FLOWS {
                    return None;
                }
                match self.translated(quote).zip(self.source) {
                    None => (src_port == port).then_some((checksum, None)),
                    // The NAT changed the checksum, which is the sequence number,
                    // with the address and port; change it back.
                    Some((from, source)) => {
                        let seq = untranslated_checksum(checksum, (from, src_port), (source, port));
                        Some((seq, Some(Nat::Source(from))))
                    }
                }
            }
            Quoted::Tcp {
                src_port,
                dst_port,
                seq,
            } => {
                let tcp = self.tcp?;
                if dst_port != tcp.dst_port || !is_our_tcp_source_port(tcp, src_port) {
                    return None;
                }
                // An error quotes only the TCP header's first 8 bytes, not its
                // checksum, so only the quoted source can reveal a NAT.
                let nat = self.translated(quote).map(Nat::Source);
                Some((seq, nat))
            }
            _ => None,
        }
    }

    /// The address a NAT gave the probe, if the quote kept it.
    fn translated(&mut self, quote: Option<Quote>) -> Option<IpAddr> {
        let from = quote?.source;
        if self.source.is_none_or(|source| source == from) {
            return None;
        }
        let local = *self.local.entry(from).or_insert_with(|| is_local(from));
        (!local).then_some(from)
    }
}

/// The checksum of a UDP datagram before a NAT changed its source address and
/// port from `original` to `translated`, given the checksum after: the NAT
/// added the difference of each 16-bit word (RFC 1624), so take it off again.
fn untranslated_checksum(checksum: u16, translated: (IpAddr, u16), original: (IpAddr, u16)) -> u16 {
    let words = |(addr, port): (IpAddr, u16)| {
        let octets = match addr {
            IpAddr::V4(v4) => v4.octets().to_vec(),
            IpAddr::V6(v6) => v6.octets().to_vec(),
        };
        let mut words: Vec<u16> = octets
            .chunks(2)
            .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
            .collect();
        words.push(port);
        words
    };
    // ~HC' + Σ(~m' + m) = ~HC, with m the original words and m' the translated
    let sum = words(translated)
        .into_iter()
        .zip(words(original))
        .fold(!checksum, |sum, (after, before)| {
            ones_complement_add(ones_complement_add(sum, !after), before)
        });
    !sum
}

/// What kind of ICMP socket the engine probes through
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SocketKind {
    /// Needs root or CAP_NET_RAW; sees every ICMP packet, IP header included
    Raw,
    /// macOS without privileges; behaves like a raw socket for traceroute
    Datagram,
    /// Linux without privileges: the kernel sets the identifier, and errors arrive
    /// on the error queue (see `ping_socket`)
    #[cfg(target_os = "linux")]
    Ping,
}

/// Prober for one address family. Sends ICMP echo requests, UDP datagrams or TCP
/// SYN segments and reads the answers from an ICMP socket: raw, or without
/// privileges an unprivileged datagram socket (macOS) or a ping socket (Linux,
/// ICMP only). A TCP probe's own answers come from the target on a raw TCP socket.
pub struct ProbeEngine {
    next_seq: u16,
    socket: Arc<Socket>,
    ipv6: bool,
    packet_id: u16,
    /// A ping socket sets the identifier itself
    #[cfg(target_os = "linux")]
    kind: SocketKind,
    udp: Option<UdpSender>,
    tcp: Option<TcpSender>,
    replies: Option<mpsc::UnboundedReceiver<Reply>>,
    stop: Arc<AtomicBool>,
}

/// The socket UDP probes leave from, bound to the address and port their
/// checksums are computed for
struct UdpSender {
    socket: Socket,
    source: IpAddr,
    port: u16,
}

/// The raw socket TCP SYN probes leave from, which also receives the target's
/// SYN-ACK or RST, and the ports that tell our probes apart
struct TcpSender {
    socket: Arc<Socket>,
    source: IpAddr,
    /// Source port of flow 0; flow `f` uses `source_port + f` and the canary
    /// uses `source_port + MAX_FLOWS`
    source_port: u16,
    dest_port: u16,
}

impl ProbeEngine {
    /// Open the sockets for probing `target` with `protocol` (and TCP port `port`)
    /// and start receiving.
    pub fn new(target: IpAddr, protocol: ProbeProtocol, port: u16) -> Result<Self> {
        let ipv6 = target.is_ipv6();
        // TCP needs raw sockets for both the routers' errors and the target's answer
        let raw_icmp = protocol == ProbeProtocol::Tcp;
        let (socket, kind, kernel_ident) = open_icmp_socket(ipv6, raw_icmp)?;
        tracing::info!(
            "Using a {kind:?} ICMP{} socket",
            if ipv6 { "v6" } else { "" }
        );
        if ipv6 {
            set_ipv6_options(&socket, kind);
        }
        let udp = match protocol {
            ProbeProtocol::Icmp => None,
            ProbeProtocol::Udp => Some(open_udp_sender(target, kind)?),
            ProbeProtocol::Tcp => None,
        };
        let tcp = match protocol {
            ProbeProtocol::Tcp => Some(open_tcp_sender(target, port)?),
            _ => None,
        };

        // A ping socket's probes all carry the identifier the kernel gave it.
        // Raw and datagram sockets pick a random base: using the PID lets
        // concurrent instances with neighbouring PIDs share a flow range.
        let packet_id = kernel_ident.unwrap_or_else(rand::random::<u16>);
        let source = match (&udp, &tcp) {
            (Some(udp), _) => Some(udp.source),
            (_, Some(tcp)) => Some(tcp.source),
            _ => source_address(target).ok(),
        };
        let mut ours = Ours::new(packet_id, target, udp.as_ref().map(|udp| udp.port), source);
        ours.tcp = tcp.as_ref().map(|tcp| TcpPorts {
            first_src_port: tcp.source_port,
            dst_port: tcp.dest_port,
        });
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::unbounded_channel();
        let socket = Arc::new(socket);
        spawn_receiver(Arc::clone(&socket), kind, ipv6, ours, tx.clone(), &stop)?;
        if let Some(tcp) = &tcp {
            spawn_tcp_receiver(
                Arc::clone(&tcp.socket),
                ipv6,
                tcp.source_port,
                tcp.dest_port,
                target,
                tx,
                &stop,
            )?;
        }

        Ok(Self {
            // Random start so concurrent instances don't walk the same sequence numbers.
            next_seq: rand::random_range(INITIAL_SEQUENCE..=MAX_SEQUENCE),
            socket,
            ipv6,
            packet_id,
            #[cfg(target_os = "linux")]
            kind,
            udp,
            tcp,
            replies: Some(rx),
            stop,
        })
    }

    /// Set Don't Fragment on every probe, so that a router whose next link is too
    /// narrow answers instead of fragmenting. Linux is told to ignore the path MTU
    /// it has cached, which would refuse larger probes before they leave.
    pub fn set_dont_fragment(&self) -> Result<()> {
        let sockets = std::iter::once(&*self.socket)
            .chain(self.udp.as_ref().map(|udp| &udp.socket))
            .chain(self.tcp.as_ref().map(|tcp| &*tcp.socket));
        for socket in sockets {
            if let Err(e) = dont_fragment(socket, self.ipv6) {
                if self.ipv6 && self.udp.is_none() {
                    // Routers never fragment IPv6, and probes are never larger than the
                    // interface's MTU, so only a path MTU cached here would interfere.
                    tracing::debug!("cannot set IPV6_DONTFRAG: {e}");
                } else {
                    return Err(anyhow!("cannot set Don't Fragment: {e}"));
                }
            }
        }
        Ok(())
    }

    fn alloc_seq(&mut self) -> u16 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        if self.next_seq > MAX_SEQUENCE {
            self.next_seq = INITIAL_SEQUENCE;
        }
        seq
    }

    fn send_probe(
        &mut self,
        dst: IpAddr,
        ttl: u8,
        flow: u16,
        size: u16,
        canary: bool,
    ) -> io::Result<(u16, Instant)> {
        debug_assert!(flow < MAX_FLOWS);
        debug_assert_eq!(dst.is_ipv6(), self.ipv6, "one engine probes one family");
        let seq = self.alloc_seq();
        // TCP probes carry their identity in the sequence number; size is ignored,
        // since a SYN with a payload is unusual and can be dropped.
        if let Some(tcp) = &self.tcp {
            let src_port = tcp_source_port(tcp.source_port, flow, canary);
            let packet = tcp_syn(tcp.source, dst, src_port, tcp.dest_port, seq);
            if self.ipv6 {
                tcp.socket.set_unicast_hops_v6(ttl.into())?;
            } else {
                tcp.socket.set_ttl_v4(ttl.into())?;
            }
            let to: SocketAddr = match dst {
                IpAddr::V4(_) => SocketAddr::new(dst, 0),
                IpAddr::V6(v6) => labelled(v6, flow_label(self.packet_id, flow)).into(),
            };
            let sent_at = Instant::now();
            tcp.socket.send_to(&packet, &to.into())?;
            tracing::debug!(
                "Sent TCP SYN probe to {dst}:{}: ttl={ttl}, flow={flow}, src_port={src_port}, seq={seq}",
                tcp.dest_port
            );
            return Ok((seq, sent_at));
        }
        // Bytes after the IP header and the ICMP or UDP header
        let ip_header = if self.ipv6 { 40 } else { 20 };
        let padded = |minimum: usize| usize::from(size).saturating_sub(ip_header + 8).max(minimum);
        let socket = self.udp.as_ref().map_or(&*self.socket, |udp| &udp.socket);
        if self.ipv6 {
            socket.set_unicast_hops_v6(ttl.into())?;
        } else {
            socket.set_ttl_v4(ttl.into())?;
        }
        if let Some(udp) = &self.udp {
            let port = UDP_PORT + flow;
            let len = padded(2 + UDP_PAYLOAD.len());
            let payload = udp_payload(udp.source, dst, udp.port, port, seq, len);
            let sent_at = Instant::now();
            udp.socket
                .send_to(&payload, &SocketAddr::new(dst, port).into())?;
            tracing::debug!("Sent UDP probe to {dst}:{port}: ttl={ttl}, flow={flow}, seq={seq}");
            return Ok((seq, sent_at));
        }
        // Flows differ in identifier and checksum, or on a ping socket, whose
        // identifier the kernel sets, in checksum alone.
        #[cfg(target_os = "linux")]
        let flow_id = if self.kind == SocketKind::Ping {
            0
        } else {
            flow
        };
        #[cfg(not(target_os = "linux"))]
        let flow_id = flow;
        let id = self.packet_id.wrapping_add(flow_id);
        let kind = if self.ipv6 {
            ECHO_REQUEST_V6
        } else {
            ECHO_REQUEST
        };
        let packet = echo_probe(kind, id, seq, FLOW_CHECKSUM + flow, padded(2));

        let to = match dst {
            IpAddr::V4(_) => SocketAddr::new(dst, 0),
            IpAddr::V6(v6) => labelled(v6, flow_label(self.packet_id, flow)).into(),
        };
        let sent_at = Instant::now();
        self.socket.send_to(&packet, &to.into())?;
        tracing::debug!("Sent ICMP probe to {dst}: ttl={ttl}, flow={flow}, seq={seq}");
        Ok((seq, sent_at))
    }
}

impl Prober for ProbeEngine {
    fn send(&mut self, dst: IpAddr, ttl: u8, flow: u16, size: u16) -> io::Result<(u16, Instant)> {
        self.send_probe(dst, ttl, flow, size, false)
    }

    fn send_canary(
        &mut self,
        dst: IpAddr,
        ttl: u8,
        flow: u16,
        size: u16,
    ) -> io::Result<(u16, Instant)> {
        self.send_probe(dst, ttl, flow, size, true)
    }

    fn take_replies(&mut self) -> Option<mpsc::UnboundedReceiver<Reply>> {
        self.replies.take()
    }
}

impl Drop for ProbeEngine {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// Start a thread that blocks on `socket`, timestamps each packet on arrival and
/// forwards the ones that answer our probes.
fn spawn_receiver(
    socket: Arc<Socket>,
    kind: SocketKind,
    ipv6: bool,
    mut ours: Ours,
    tx: mpsc::UnboundedSender<Reply>,
    stop: &Arc<AtomicBool>,
) -> Result<()> {
    socket.set_read_timeout(Some(RECEIVE_POLL))?;
    let stop = Arc::clone(stop);
    thread::Builder::new()
        .name(format!("mtr-ng-recv-v{}", if ipv6 { 6 } else { 4 }))
        .spawn(move || {
            #[cfg(target_os = "linux")]
            if kind == SocketKind::Ping {
                ping_socket::receive(&socket, ipv6, &stop, |reply, at| {
                    match ours.reply(reply, at) {
                        Some(reply) => tx.send(reply).is_ok(),
                        None => true,
                    }
                });
                return;
            }
            #[cfg(not(target_os = "linux"))]
            let _ = kind; // every other kind reads whole packets
            let mut buf = [0u8; MAX_MTU];
            let mut control = [0u64; 16];
            while !stop.load(Ordering::Relaxed) {
                match read_packet(&socket, &mut buf, &mut control) {
                    Ok(Some(packet)) => {
                        let received_at = Instant::now();
                        if let Some(reply) = decode(packet, ipv6, &mut ours, received_at) {
                            if tx.send(reply).is_err() {
                                break; // nobody listens any more
                            }
                        }
                    }
                    Ok(None) => {}
                    Err(e) => {
                        tracing::warn!("ICMP receive failed: {e}");
                        thread::sleep(RECEIVE_POLL);
                    }
                }
            }
        })?;
    Ok(())
}

/// Start a thread that reads the raw TCP socket for the target's answers to our
/// SYN probes: SYN-ACK (port open) or RST (closed). They come from the target,
/// addressed to one of the flow source ports, with ack = our sequence + 1.
fn spawn_tcp_receiver(
    socket: Arc<Socket>,
    ipv6: bool,
    first_src_port: u16,
    dst_port: u16,
    target: IpAddr,
    tx: mpsc::UnboundedSender<Reply>,
    stop: &Arc<AtomicBool>,
) -> Result<()> {
    socket.set_read_timeout(Some(RECEIVE_POLL))?;
    let stop = Arc::clone(stop);
    thread::Builder::new()
        .name(format!("mtr-ng-tcp-v{}", if ipv6 { 6 } else { 4 }))
        .spawn(move || {
            let mut buf = [0u8; MAX_MTU];
            let mut control = [0u64; 16];
            while !stop.load(Ordering::Relaxed) {
                match read_packet(&socket, &mut buf, &mut control) {
                    Ok(Some(packet)) => {
                        let received_at = Instant::now();
                        if let Some(reply) = parse_tcp_reply(
                            packet.bytes,
                            ipv6,
                            packet.from,
                            packet.hop_limit,
                            TcpPorts {
                                first_src_port,
                                dst_port,
                            },
                            target,
                            received_at,
                        ) {
                            if tx.send(reply).is_err() {
                                break;
                            }
                        }
                    }
                    Ok(None) => {}
                    Err(e) => {
                        tracing::warn!("TCP receive failed: {e}");
                        thread::sleep(RECEIVE_POLL);
                    }
                }
            }
        })?;
    Ok(())
}

/// The target's answer to one of our TCP SYN probes, if `buf` is one: a SYN-ACK
/// (port open) or RST (closed) addressed to a flow source port, whose
/// acknowledgment number is the probe's sequence number plus one.
fn parse_tcp_reply(
    buf: &[u8],
    ipv6: bool,
    from: Option<IpAddr>,
    hop_limit: Option<u8>,
    ports: TcpPorts,
    target: IpAddr,
    received_at: Instant,
) -> Option<Reply> {
    let (tcp, reply_ttl) = if ipv6 {
        (buf, hop_limit)
    } else {
        let ihl = usize::from(buf.first()? & 0x0f) * 4;
        if ihl < 20 || buf.len() < ihl + 20 {
            return None;
        }
        (&buf[ihl..], Some(buf[8]))
    };
    if tcp.len() < 20 || from.is_some_and(|from| from != target) {
        return None;
    }
    let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
    let dest_port = u16::from_be_bytes([tcp[2], tcp[3]]);
    // Only answers to one of our flows' or the canary's source ports, from the
    // target port
    if !is_our_tcp_source_port(ports, dest_port) || src_port != ports.dst_port {
        return None;
    }
    let flags = tcp[13];
    let syn_ack = flags & TCP_FLAG_SYN != 0 && flags & TCP_FLAG_ACK != 0;
    let rst = flags & TCP_FLAG_RST != 0 && flags & TCP_FLAG_ACK != 0;
    if !syn_ack && !rst {
        return None;
    }
    let ack_num = u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]);
    let seq = u16::try_from(ack_num.checked_sub(1)?).ok()?;
    Some(Reply {
        kind: IcmpResponseType::TcpReply { syn_ack },
        source: target,
        seq,
        received_at,
        ttl: reply_ttl,
        ext: Extensions::default(),
        nat: None,
    })
}

/// A packet from the ICMP socket
struct Packet<'a> {
    bytes: &'a [u8],
    from: Option<IpAddr>,
    /// The hop limit an IPv6 packet arrived with; IPv4 has its TTL in the header
    hop_limit: Option<u8>,
}

/// The next packet on `socket`, or None if none came within its read timeout.
#[cfg(unix)]
fn read_packet<'a>(
    socket: &Socket,
    buf: &'a mut [u8],
    control: &mut [u64],
) -> io::Result<Option<Packet<'a>>> {
    use std::os::fd::AsRawFd;
    let message = recvmsg::read(socket.as_raw_fd(), buf, control, 0)?;
    Ok(message.map(|message| Packet {
        bytes: message.data,
        from: message.from,
        hop_limit: message.ttl,
    }))
}

/// The next packet on `socket`, or None if none came within its read timeout.
#[cfg(not(unix))]
fn read_packet<'a>(
    socket: &Socket,
    buf: &'a mut [u8],
    _control: &mut [u64],
) -> io::Result<Option<Packet<'a>>> {
    use std::mem::MaybeUninit;
    // SAFETY: MaybeUninit<u8> has the layout of u8, and recv_from only writes to it.
    let uninit = unsafe { &mut *(std::ptr::from_mut(buf) as *mut [MaybeUninit<u8>]) };
    match socket.recv_from(uninit) {
        Ok((len, from)) => Ok(Some(Packet {
            bytes: &buf[..len],
            from: from.as_socket().map(|a| a.ip()),
            hop_limit: None,
        })),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
            ) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// Parse a received packet and keep it only if it answers one of our probes.
fn decode(packet: Packet, ipv6: bool, ours: &mut Ours, received_at: Instant) -> Option<Reply> {
    let reply = if ipv6 {
        parse_icmpv6(packet.bytes, packet.from?, packet.hop_limit)?
    } else {
        parse_icmpv4(packet.bytes)?
    };
    ours.reply(reply, received_at)
}

impl Ours {
    /// `reply` as a `Reply` if it answers one of our probes.
    fn reply(&mut self, reply: IcmpReply, received_at: Instant) -> Option<Reply> {
        if !self.for_target(&reply) {
            return None;
        }
        let (seq, nat) = self.seq(reply.probe, reply.quote)?;
        Some(Reply {
            kind: reply.kind,
            source: reply.source,
            seq,
            received_at,
            ttl: reply.ttl,
            ext: reply.ext,
            nat,
        })
    }
}

/// Raw ICMP and ICMPv6 sockets opened at startup, before privileges were given up
static RAW_SOCKETS: Mutex<[Option<Socket>; 2]> = Mutex::new([None, None]);

/// Raw TCP sockets opened at startup when probing with TCP, before privileges were
/// given up: one for sending SYNs and reading the target's answers, and (through
/// `RAW_SOCKETS`) the ICMP socket that reads the routers' errors.
static TCP_SOCKETS: Mutex<[Option<Socket>; 2]> = Mutex::new([None, None]);

/// Open the raw sockets the chosen protocol needs while this process may (as root,
/// with CAP_NET_RAW or setuid root), so that it can give those privileges up before
/// doing anything else (see `privileges`). The engine takes them later. ICMP and
/// UDP need raw ICMP sockets on Linux (not macOS, which probes without them); TCP
/// needs raw sockets on both for the routers' errors and the target's answer.
pub fn open_raw_sockets(protocol: ProbeProtocol) {
    if cfg!(windows) {
        return;
    }
    let tcp = protocol == ProbeProtocol::Tcp;
    let icmp_raw = tcp || !cfg!(target_os = "macos");
    if icmp_raw {
        let families = [
            (Domain::IPV4, Protocol::ICMPV4),
            (Domain::IPV6, Protocol::ICMPV6),
        ];
        let mut sockets = RAW_SOCKETS.lock().unwrap_or_else(|e| e.into_inner());
        for (slot, (domain, proto)) in sockets.iter_mut().zip(families) {
            *slot = Socket::new(domain, Type::RAW, Some(proto)).ok();
        }
    }
    if tcp {
        let families = [(Domain::IPV4, Protocol::TCP), (Domain::IPV6, Protocol::TCP)];
        let mut sockets = TCP_SOCKETS.lock().unwrap_or_else(|e| e.into_inner());
        for (slot, (domain, proto)) in sockets.iter_mut().zip(families) {
            *slot = Socket::new(domain, Type::RAW, Some(proto)).ok();
        }
    }
}

/// Open the ICMP or ICMPv6 socket, and say what kind it is and, for a Linux ping
/// socket, which identifier the kernel gave it.
///
/// On macOS an unprivileged datagram socket works for traceroute (it receives
/// Time Exceeded too, for IPv4 with the IP header included), so it comes first.
/// On Linux a raw socket comes first because it keeps the MPLS labels routers
/// quote, and a ping socket is the fallback without privileges. With `raw_only`
/// (TCP probes) only a raw socket works, since a ping or datagram ICMP socket
/// doesn't deliver errors about TCP probes.
fn open_icmp_socket(ipv6: bool, raw_only: bool) -> Result<(Socket, SocketKind, Option<u16>)> {
    let (domain, protocol, name) = match ipv6 {
        false => (Domain::IPV4, Protocol::ICMPV4, "ICMP"),
        true => (Domain::IPV6, Protocol::ICMPV6, "ICMPv6"),
    };
    if cfg!(target_os = "macos") && !raw_only {
        if let Ok(socket) = Socket::new(domain, Type::DGRAM, Some(protocol)) {
            return Ok((socket, SocketKind::Datagram, None));
        }
    }
    let opened = RAW_SOCKETS.lock().unwrap_or_else(|e| e.into_inner())[usize::from(ipv6)].take();
    if let Some(socket) = opened {
        return Ok((socket, SocketKind::Raw, None));
    }
    let raw_error = match Socket::new(domain, Type::RAW, Some(protocol)) {
        Ok(socket) => return Ok((socket, SocketKind::Raw, None)),
        Err(e) => e,
    };
    #[cfg(target_os = "linux")]
    if !raw_only && raw_error.kind() == io::ErrorKind::PermissionDenied {
        match ping_socket::open(ipv6) {
            Ok((socket, ident)) => return Ok((socket, SocketKind::Ping, Some(ident))),
            Err(e) => tracing::debug!("no ping socket either: {e}"),
        }
    }
    if raw_only {
        return Err(anyhow!(
            "TCP probes need raw sockets to read the routers' answers: cannot open an \
             {name} socket: {raw_error}. {}",
            raw_privilege_hint(&raw_error)
        ));
    }
    Err(anyhow!(
        "cannot open an {name} socket: {raw_error}. {}",
        privilege_hint(&raw_error)
    ))
}

/// Whether this machine has a route to `addr`.
pub fn routable(addr: IpAddr) -> bool {
    source_address(addr).is_ok()
}

/// Set Don't Fragment on `socket`.
#[cfg(target_os = "linux")]
fn dont_fragment(socket: &Socket, ipv6: bool) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let (level, name, value) = match ipv6 {
        false => (
            libc::IPPROTO_IP,
            libc::IP_MTU_DISCOVER,
            libc::IP_PMTUDISC_PROBE,
        ),
        true => (
            libc::IPPROTO_IPV6,
            libc::IPV6_MTU_DISCOVER,
            libc::IPV6_PMTUDISC_PROBE,
        ),
    };
    recvmsg::set_int_option(socket.as_raw_fd(), level, name, value)
}

/// Set Don't Fragment on `socket`.
#[cfg(all(unix, not(target_os = "linux")))]
fn dont_fragment(socket: &Socket, ipv6: bool) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let (level, name) = match ipv6 {
        false => (libc::IPPROTO_IP, libc::IP_DONTFRAG),
        true => (libc::IPPROTO_IPV6, libc::IPV6_DONTFRAG),
    };
    recvmsg::set_option(socket.as_raw_fd(), level, name)
}

/// Set Don't Fragment on `socket`.
#[cfg(not(unix))]
fn dont_fragment(_socket: &Socket, _ipv6: bool) -> io::Result<()> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

/// Whether sending failed because the packet is larger than this machine will
/// send to the target.
pub fn is_too_big(e: &io::Error) -> bool {
    #[cfg(unix)]
    return e.raw_os_error() == Some(libc::EMSGSIZE);
    #[cfg(not(unix))]
    return e.raw_os_error() == Some(10040); // WSAEMSGSIZE
}

/// MTU of the interface packets to `target` leave from.
pub fn interface_mtu(target: IpAddr) -> Option<u16> {
    let source = source_address(target).ok()?;
    #[cfg(unix)]
    return recvmsg::interface_mtu(source);
    #[cfg(not(unix))]
    {
        let _ = source;
        None
    }
}

/// Whether `addr` is this machine: packets to it never leave.
pub fn is_local(addr: IpAddr) -> bool {
    addr.is_loopback() || source_address(addr).is_ok_and(|source| source == addr)
}

/// The address packets to `addr` leave from. Connecting a UDP socket consults the
/// routing table without sending anything.
fn source_address(addr: IpAddr) -> io::Result<IpAddr> {
    let any = match addr {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    let socket = UdpSocket::bind((any, 0))?;
    socket.connect((addr, UDP_PORT))?;
    Ok(socket.local_addr()?.ip())
}

/// Open the socket UDP probes to `target` leave from. Their answers come to the
/// ICMP socket, which must see errors about other sockets' packets: a ping
/// socket only sees its own pings.
fn open_udp_sender(target: IpAddr, kind: SocketKind) -> Result<UdpSender> {
    #[cfg(target_os = "linux")]
    if kind == SocketKind::Ping {
        return Err(anyhow!(
            "UDP probes need a raw ICMP socket on Linux to read the routers' answers. \
             Run with sudo, or grant the capability once: sudo setcap cap_net_raw+ep $(which mtr-ng)"
        ));
    }
    #[cfg(not(target_os = "linux"))]
    let _ = kind;
    let source = source_address(target)?;
    let domain = if target.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    socket.bind(&SocketAddr::new(source, 0).into())?;
    let port = socket
        .local_addr()?
        .as_socket()
        .map_or(0, |addr| addr.port());
    Ok(UdpSender {
        socket,
        source,
        port,
    })
}

/// Open the raw TCP socket TCP probes leave from, and pick their source ports.
/// Only raw sockets can send a SYN with a chosen sequence number and read the
/// target's SYN-ACK or RST; a normal socket would complete or reset a connection.
fn open_tcp_sender(target: IpAddr, dst_port: u16) -> Result<TcpSender> {
    let ipv6 = target.is_ipv6();
    let domain = if ipv6 { Domain::IPV6 } else { Domain::IPV4 };
    let opened = TCP_SOCKETS.lock().unwrap_or_else(|e| e.into_inner())[usize::from(ipv6)].take();
    let socket = match opened {
        Some(socket) => socket,
        None => Socket::new(domain, Type::RAW, Some(Protocol::TCP)).map_err(|e| {
            let family = if ipv6 { "TCPv6" } else { "TCP" };
            anyhow!(
                "TCP probes need raw sockets: cannot open a raw {family} socket: {e}. {}",
                raw_privilege_hint(&e)
            )
        })?,
    };
    let source = source_address(target)?;
    #[cfg(unix)]
    if ipv6 {
        use std::os::fd::AsRawFd;
        let fd = socket.as_raw_fd();
        if let Err(e) = recvmsg::set_option(fd, libc::IPPROTO_IPV6, libc::IPV6_RECVHOPLIMIT) {
            tracing::debug!("cannot read IPv6 hop limits on the TCP socket: {e}");
        }
        #[cfg(target_os = "linux")]
        if let Err(e) = recvmsg::set_option(fd, libc::IPPROTO_IPV6, libc::IPV6_FLOWINFO_SEND) {
            tracing::debug!("cannot set IPv6 flow labels on the TCP socket: {e}");
        }
    }
    #[cfg(not(unix))]
    let _ = ipv6;
    Ok(TcpSender {
        socket: Arc::new(socket),
        source,
        source_port: tcp_source_port_base(dst_port),
        dest_port: dst_port,
    })
}

/// Pick the source port of flow 0 for TCP probes: a random base a flow's worth
/// (plus the canary port) below the ephemeral range, whose ports don't include
/// the target port.
fn tcp_source_port_base(dst_port: u16) -> u16 {
    loop {
        let base = rand::random_range(TCP_SOURCE_PORT..=TCP_SOURCE_PORT_END);
        if !(base..=base + TCP_CANARY_PORT_OFFSET).contains(&dst_port) {
            return base;
        }
    }
}

/// A TCP SYN segment from `src:src_port` to `dst:dst_port` whose sequence number
/// is `seq`, carrying its checksum over the pseudo-header (the kernel doesn't
/// fill a raw TCP socket's checksum in).
fn tcp_syn(src: IpAddr, dst: IpAddr, src_port: u16, dst_port: u16, seq: u16) -> Vec<u8> {
    let mut tcp = vec![0u8; 20];
    tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    tcp[4..8].copy_from_slice(&u32::from(seq).to_be_bytes());
    tcp[12] = 5 << 4; // data offset: 5 32-bit words, no options
    tcp[13] = TCP_FLAG_SYN;
    tcp[14..16].copy_from_slice(&64240u16.to_be_bytes());
    let pseudo = pseudo_header(src, dst, tcp.len(), TCP_PROTOCOL);
    let checksum = calculate_icmp_checksum(&[pseudo, tcp.clone()].concat());
    tcp[16..18].copy_from_slice(&checksum.to_be_bytes());
    tcp
}

/// Ask the kernel for each reply's hop limit, which an ICMPv6 socket doesn't show
/// in the packet, and on Linux to send the flow label in each destination address
/// (it ignores it otherwise; elsewhere the label is always sent). Routers balance
/// IPv6 on the flow label, so each flow sets its own. A raw or datagram ICMPv6
/// socket also gets a filter for the types a trace reads; a ping socket only
/// sees its own echo replies anyway.
fn set_ipv6_options(socket: &Socket, kind: SocketKind) {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let fd = socket.as_raw_fd();
        if matches!(kind, SocketKind::Raw | SocketKind::Datagram) {
            if let Err(e) = recvmsg::filter_icmpv6(fd) {
                tracing::debug!("cannot filter ICMPv6 types: {e}");
            }
        }
        if let Err(e) = recvmsg::set_option(fd, libc::IPPROTO_IPV6, libc::IPV6_RECVHOPLIMIT) {
            tracing::debug!("cannot read IPv6 hop limits: {e}");
        }
        #[cfg(target_os = "linux")]
        if let Err(e) = recvmsg::set_option(fd, libc::IPPROTO_IPV6, libc::IPV6_FLOWINFO_SEND) {
            tracing::debug!("cannot set IPv6 flow labels: {e}");
        }
    }
    #[cfg(not(unix))]
    let _ = (socket, kind);
}

/// `addr` with flow label `label`. sin6_flowinfo is in network byte order, and
/// std passes the value on as it is.
fn labelled(addr: Ipv6Addr, label: u32) -> SocketAddrV6 {
    SocketAddrV6::new(addr, 0, label.to_be(), 0)
}

/// The IPv6 flow label of `flow`: fixed per flow, different between flows, never
/// zero (no label), and in the range Linux keeps for stateless labels (RFC 6437),
/// which needs no registration.
fn flow_label(packet_id: u16, flow: u16) -> u32 {
    0x80000 | (u32::from(packet_id) << 6 | u32::from(flow)) & 0x7ffff
}

fn privilege_hint(e: &io::Error) -> &'static str {
    if e.kind() != io::ErrorKind::PermissionDenied {
        return "";
    }
    if cfg!(target_os = "linux") {
        "Run with sudo, grant the capability once (sudo setcap cap_net_raw+ep $(which mtr-ng)), \
         or let your group send pings: sudo sysctl -w net.ipv4.ping_group_range=\"0 2147483647\""
    } else if cfg!(windows) {
        "Run from an Administrator terminal"
    } else {
        "Run with sudo"
    }
}

/// Like `privilege_hint`, for sockets that only root or CAP_NET_RAW can open;
/// an unprivileged ping socket doesn't help.
fn raw_privilege_hint(e: &io::Error) -> &'static str {
    if e.kind() != io::ErrorKind::PermissionDenied {
        return "";
    }
    if cfg!(target_os = "linux") {
        "Run with sudo, or grant the capability once: sudo setcap cap_net_raw+ep $(which mtr-ng)"
    } else if cfg!(windows) {
        "Run from an Administrator terminal"
    } else {
        "Run with sudo"
    }
}

/// Parse an IPv4 ICMP packet including its IP header (raw sockets, and datagram
/// sockets on macOS, deliver it). Errors only count if they quote an echo request
/// or a UDP datagram.
fn parse_icmpv4(buf: &[u8]) -> Option<IcmpReply> {
    let ihl = usize::from(buf.first()? & 0x0f) * 4;
    if ihl < 20 || buf.len() < ihl + 8 {
        return None;
    }
    let source = Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]);
    let icmp = &buf[ihl..];
    let kind = match (icmp[0], icmp[1]) {
        (0, _) => IcmpResponseType::EchoReply,
        (11, _) => IcmpResponseType::TimeExceeded,
        (3, 3) => IcmpResponseType::PortUnreachable,
        // RFC 1191: the next link's MTU in the second half of the unused word
        (3, 4) => IcmpResponseType::TooBig {
            mtu: u16::from_be_bytes([icmp[6], icmp[7]]),
        },
        (3, _) => IcmpResponseType::DestinationUnreachable,
        _ => return None,
    };
    let (probe, quote) = if kind == IcmpResponseType::EchoReply {
        (echo_fields(icmp.first_chunk()?), None)
    } else {
        // 8-byte ICMP header, then the quoted IP header and the first 8 bytes of our probe
        let inner = &icmp[8..];
        let inner_ihl = usize::from(inner.first()? & 0x0f) * 4;
        if inner_ihl < 20 || inner.len() < inner_ihl + 8 {
            return None;
        }
        let source = Ipv4Addr::new(inner[12], inner[13], inner[14], inner[15]);
        let destination = Ipv4Addr::new(inner[16], inner[17], inner[18], inner[19]);
        let probe = inner[inner_ihl..].first_chunk()?;
        quoted(
            inner[9],
            probe,
            ECHO_REQUEST,
            source.into(),
            destination.into(),
        )?
    };
    let ext = match kind {
        IcmpResponseType::EchoReply => Extensions::default(),
        _ => extensions(icmp),
    };
    Some(IcmpReply {
        kind,
        source: IpAddr::V4(source),
        probe,
        quote,
        ttl: Some(buf[8]),
        ext,
    })
}

/// Parse an ICMPv6 packet that came from `source` with `hop_limit` (ICMPv6
/// sockets deliver no IPv6 header). Errors only count if they quote an echo
/// request or a UDP datagram.
fn parse_icmpv6(buf: &[u8], source: IpAddr, hop_limit: Option<u8>) -> Option<IcmpReply> {
    if buf.len() < 8 {
        return None;
    }
    let kind = match (buf[0], buf[1]) {
        (129, _) => IcmpResponseType::EchoReply,
        (3, _) => IcmpResponseType::TimeExceeded,
        (1, 4) => IcmpResponseType::PortUnreachable,
        (1, _) => IcmpResponseType::DestinationUnreachable,
        (2, _) => IcmpResponseType::TooBig {
            mtu: u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]])
                .try_into()
                .unwrap_or(u16::MAX),
        },
        _ => return None,
    };
    let (probe, quote) = if kind == IcmpResponseType::EchoReply {
        (echo_fields(buf.first_chunk()?), None)
    } else {
        // 8-byte ICMPv6 header, then the 40-byte quoted IPv6 header and our probe
        let inner = buf.get(8..8 + 40 + 8)?;
        let source = <[u8; 16]>::try_from(&inner[8..24]).ok()?;
        let destination = <[u8; 16]>::try_from(&inner[24..40]).ok()?;
        let probe = inner[40..].first_chunk()?;
        quoted(
            inner[6],
            probe,
            ECHO_REQUEST_V6,
            Ipv6Addr::from(source).into(),
            Ipv6Addr::from(destination).into(),
        )?
    };
    let ext = match kind {
        IcmpResponseType::EchoReply => Extensions::default(),
        _ => extensions_v6(buf),
    };
    Some(IcmpReply {
        kind,
        source,
        probe,
        quote,
        ttl: hop_limit,
        ext,
    })
}

/// Identifier and sequence number of an echo request or reply
fn echo_fields(echo: &[u8; 8]) -> Quoted {
    Quoted::Echo {
        id: u16::from_be_bytes([echo[4], echo[5]]),
        seq: u16::from_be_bytes([echo[6], echo[7]]),
    }
}

/// The probe in the first 8 quoted bytes of a datagram of IP protocol `protocol`
/// from `source`: an echo request (`echo_request` is its ICMP type), a UDP
/// header, or a TCP header, and the rest of the quote. A TCP quote holds only the
/// ports and sequence number, not the checksum at offset 16.
fn quoted(
    protocol: u8,
    quoted: &[u8; 8],
    echo_request: u8,
    source: IpAddr,
    destination: IpAddr,
) -> Option<(Quoted, Option<Quote>)> {
    let word = |at: usize| u16::from_be_bytes([quoted[at], quoted[at + 1]]);
    let (probe, checksum) = match protocol {
        1 | 58 if quoted[0] == echo_request => (echo_fields(quoted), word(2)),
        UDP_PROTOCOL => {
            let udp = Quoted::Udp {
                src_port: word(0),
                dst_port: word(2),
                checksum: word(6),
            };
            (udp, word(6))
        }
        TCP_PROTOCOL => {
            let seq = u32::from_be_bytes([quoted[4], quoted[5], quoted[6], quoted[7]]);
            let tcp = Quoted::Tcp {
                src_port: word(0),
                dst_port: word(2),
                seq: u16::try_from(seq).ok()?,
            };
            (tcp, 0)
        }
        _ => return None,
    };
    Some((
        probe,
        Some(Quote {
            source,
            destination,
            checksum,
        }),
    ))
}

/// The `len`-byte payload of a UDP probe whose checksum, as the kernel will compute
/// it, is `seq`: two payload bytes absorb the rest (Paris traceroute's UDP).
/// Addresses, ports and length then stay fixed within a flow, so load balancers
/// route every probe of it alike, and routers that quote only the UDP header still
/// say which probe they answer.
fn udp_payload(
    src: IpAddr,
    dst: IpAddr,
    src_port: u16,
    dst_port: u16,
    seq: u16,
    len: usize,
) -> Vec<u8> {
    let mut payload = vec![0, 0];
    payload.extend_from_slice(UDP_PAYLOAD);
    payload.resize(len.max(payload.len()), 0);
    let datagram = udp_datagram(src_port, dst_port, 0, &payload);
    let sum = !calculate_icmp_checksum(
        &[
            pseudo_header(src, dst, datagram.len(), UDP_PROTOCOL),
            datagram,
        ]
        .concat(),
    );
    // The checksum is the complement of the sum, so the sum must come to !seq.
    let adjust = ones_complement_add(!seq, !sum);
    payload[..2].copy_from_slice(&adjust.to_be_bytes());
    payload
}

/// A UDP header with `checksum`, followed by `payload`
fn udp_datagram(src_port: u16, dst_port: u16, checksum: u16, payload: &[u8]) -> Vec<u8> {
    let len = (8 + payload.len()) as u16;
    [src_port, dst_port, len, checksum]
        .iter()
        .flat_map(|word| word.to_be_bytes())
        .chain(payload.iter().copied())
        .collect()
}

/// The pseudo-header a transport checksum covers besides the datagram or segment
/// (RFC 768, RFC 9293, RFC 8200), for protocol `protocol` (UDP or TCP)
fn pseudo_header(src: IpAddr, dst: IpAddr, len: usize, protocol: u8) -> Vec<u8> {
    match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => [
            &src.octets()[..],
            &dst.octets(),
            &[0, protocol],
            &(len as u16).to_be_bytes(),
        ]
        .concat(),
        _ => {
            let v6 = |addr: IpAddr| match addr {
                IpAddr::V6(v6) => v6.octets(),
                IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
            };
            [
                &v6(src)[..],
                &v6(dst),
                &(len as u32).to_be_bytes(),
                &[0, 0, 0, protocol],
            ]
            .concat()
        }
    }
}

/// An echo request of type `kind` whose checksum is `checksum` whatever `seq` is:
/// two payload bytes absorb the change (Paris traceroute, as scamper does it for
/// ICMP). Load balancers that hash the ICMP header then see one flow per
/// identifier and checksum, and route every probe of it the same way.
///
/// For ICMPv6 the kernel replaces the checksum with one that also covers both
/// addresses. Those don't change during a trace, and the rest of the message adds
/// up to the same for every probe of a flow, so the kernel's checksum is fixed per
/// flow as well.
fn echo_request(kind: u8, id: u16, seq: u16, checksum: u16) -> [u8; 10] {
    let mut packet = [0u8; 10];
    packet[0] = kind; // code 0
    packet[4..6].copy_from_slice(&id.to_be_bytes());
    packet[6..8].copy_from_slice(&seq.to_be_bytes());
    // With the checksum field zero the words must add up to !checksum, so the
    // payload is that minus what the header adds up to so far.
    let header_sum = !calculate_icmp_checksum(&packet);
    let payload = ones_complement_add(!checksum, !header_sum);
    packet[8..10].copy_from_slice(&payload.to_be_bytes());
    packet[2..4].copy_from_slice(&checksum.to_be_bytes());
    packet
}

/// An echo request with `payload` bytes after its header: the two that make the
/// checksum `checksum`, then zeros, which add nothing to it.
fn echo_probe(kind: u8, id: u16, seq: u16, checksum: u16, payload: usize) -> Vec<u8> {
    let mut packet = echo_request(kind, id, seq, checksum).to_vec();
    packet.resize(8 + payload.max(2), 0);
    packet
}

fn ones_complement_add(a: u16, b: u16) -> u16 {
    let sum = u32::from(a) + u32::from(b);
    ((sum & 0xffff) + (sum >> 16)) as u16
}

pub(crate) fn calculate_icmp_checksum(packet: &[u8]) -> u16 {
    !packet
        .chunks(2)
        .map(|pair| u16::from_be_bytes([pair[0], pair.get(1).copied().unwrap_or(0)]))
        .fold(0, ones_complement_add)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUTER: [u8; 4] = [10, 0, 0, 1];
    const TARGET: [u8; 4] = [192, 0, 2, 1];

    fn echo_of(id: u16, seq: u16) -> Quoted {
        Quoted::Echo { id, seq }
    }

    /// IPv4 header with the given header length (in bytes), protocol, source and destination.
    fn ipv4_header_to(ihl: usize, proto: u8, src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
        let mut h = vec![0u8; ihl];
        h[0] = 0x40 | (ihl / 4) as u8;
        h[8] = 57; // TTL
        h[9] = proto;
        h[12..16].copy_from_slice(&src);
        h[16..20].copy_from_slice(&dst);
        h
    }

    /// IPv4 header addressed to the test target.
    fn ipv4_header(ihl: usize, proto: u8, src: [u8; 4]) -> Vec<u8> {
        ipv4_header_to(ihl, proto, src, TARGET)
    }

    fn echo(kind: u8, id: u16, seq: u16) -> Vec<u8> {
        let mut e = vec![kind, 0, 0, 0];
        e.extend_from_slice(&id.to_be_bytes());
        e.extend_from_slice(&seq.to_be_bytes());
        e
    }

    /// Time Exceeded from ROUTER quoting `inner` (quoted IP header + first 8 bytes).
    fn time_exceeded(inner: &[u8]) -> Vec<u8> {
        let mut p = ipv4_header(20, 1, ROUTER);
        p.extend_from_slice(&[11, 0, 0, 0, 0, 0, 0, 0]);
        p.extend_from_slice(inner);
        p
    }

    #[test]
    fn parses_echo_reply() {
        let mut p = ipv4_header(20, 1, [1, 1, 1, 1]);
        p.extend(echo(0, 0x1234, 40000));
        let r = parse_icmpv4(&p).unwrap();
        assert_eq!(r.kind, IcmpResponseType::EchoReply);
        assert_eq!(r.source, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!((r.probe, r.ttl), (echo_of(0x1234, 40000), Some(57)));
        assert!(r.ext.mpls.is_empty());
    }

    #[test]
    fn parses_time_exceeded_quoting_our_echo() {
        let mut inner = ipv4_header(20, 1, [192, 168, 1, 2]);
        inner.extend(echo(8, 0x1234, 40001));
        let r = parse_icmpv4(&time_exceeded(&inner)).unwrap();
        assert_eq!(r.kind, IcmpResponseType::TimeExceeded);
        assert_eq!(r.source, IpAddr::V4(Ipv4Addr::from(ROUTER)));
        assert_eq!(r.probe, echo_of(0x1234, 40001));
    }

    #[test]
    fn an_error_shows_the_source_and_checksum_it_quotes() {
        let mut inner = ipv4_header(20, 1, [192, 168, 1, 2]);
        inner.extend(echo(8, 0x1234, 40001));
        inner[22..24].copy_from_slice(&0x2c01u16.to_be_bytes());
        let r = parse_icmpv4(&time_exceeded(&inner)).unwrap();
        let quote = Quote {
            source: IpAddr::from([192, 168, 1, 2]),
            destination: IpAddr::from(TARGET),
            checksum: 0x2c01,
        };
        assert_eq!(r.quote, Some(quote));

        let mut inner = ipv4_header(20, 17, [203, 0, 113, 9]);
        inner.extend_from_slice(&[0xec, 0x6f, 0x82, 0x9a, 0, 16, 0x9c, 0x41]);
        let r = parse_icmpv4(&time_exceeded(&inner)).unwrap();
        let quote = Quote {
            source: IpAddr::from([203, 0, 113, 9]),
            destination: IpAddr::from(TARGET),
            checksum: 0x9c41,
        };
        assert_eq!(r.quote, Some(quote), "UDP");

        let mut p = ipv4_header(20, 1, [1, 1, 1, 1]);
        p.extend(echo(0, 0x1234, 40000));
        assert_eq!(parse_icmpv4(&p).unwrap().quote, None, "an echo reply");
    }

    #[test]
    fn honours_quoted_header_with_ip_options() {
        let mut inner = ipv4_header(24, 1, [192, 168, 1, 2]);
        inner.extend(echo(8, 0x1234, 40002));
        let r = parse_icmpv4(&time_exceeded(&inner)).unwrap();
        assert_eq!(r.probe, echo_of(0x1234, 40002));
    }

    #[test]
    fn ignores_errors_about_other_protocols() {
        // GRE: not one of ours
        let mut inner = ipv4_header(20, 47, [192, 168, 1, 2]);
        inner.extend_from_slice(&[0x82, 0x9a, 0x00, 0x50, 0, 0, 0x9c, 0x41]);
        assert_eq!(parse_icmpv4(&time_exceeded(&inner)), None);
    }

    #[test]
    fn reads_the_tcp_header_an_error_quotes() {
        let mut inner = ipv4_header(20, TCP_PROTOCOL, [192, 168, 1, 2]);
        inner.extend_from_slice(&[0x5d, 0xc0, 0x01, 0xbb, 0, 0, 0x9c, 0x41]);
        let r = parse_icmpv4(&time_exceeded(&inner)).unwrap();
        assert_eq!(r.kind, IcmpResponseType::TimeExceeded);
        let tcp = Quoted::Tcp {
            src_port: 0x5dc0,
            dst_port: 443,
            seq: 0x9c41,
        };
        assert_eq!(r.probe, tcp);
    }

    #[test]
    fn tcp_probes_are_ours_by_ports_and_sequence_number() {
        let tcp = |src_port, dst_port, seq| Quoted::Tcp {
            src_port,
            dst_port,
            seq,
        };
        let mut ours = Ours::new(0x1234, TARGET.into(), None, None);
        ours.tcp = Some(TcpPorts {
            first_src_port: 24000,
            dst_port: 443,
        });
        let mut seq = |probe| ours.seq(probe, None).map(|(seq, _)| seq);
        assert_eq!(seq(tcp(24000, 443, 40000)), Some(40000));
        assert_eq!(seq(tcp(24000 + MAX_FLOWS - 1, 443, 40001)), Some(40001));
        assert_eq!(
            seq(tcp(24000 + TCP_CANARY_PORT_OFFSET, 443, 40002)),
            Some(40002),
            "the canary's own source port"
        );
        assert_eq!(
            seq(tcp(24000 + TCP_CANARY_PORT_OFFSET + 1, 443, 40003)),
            None,
            "past the canary port"
        );
        assert_eq!(seq(tcp(24000, 80, 40004)), None, "another port");
        assert_eq!(seq(echo_of(0x1234, 40005)), None, "not probing with ICMP");
    }

    #[test]
    fn the_tcp_canary_uses_its_own_source_port() {
        let base = 24000;
        for flow in [0, 1, MAX_FLOWS - 1] {
            let hop_port = tcp_source_port(base, flow, false);
            let canary_port = tcp_source_port(base, flow, true);
            assert_eq!(hop_port, base + flow);
            assert_eq!(canary_port, base + flow + MAX_FLOWS);
            assert_ne!(
                hop_port, canary_port,
                "the hop probe and canary in flow {flow} don't share a 4-tuple"
            );
            assert!(
                canary_port < 32768,
                "the canary port stays below the ephemeral range"
            );
        }
        let ports = TcpPorts {
            first_src_port: base,
            dst_port: 443,
        };
        assert!(is_our_tcp_source_port(
            ports,
            tcp_source_port(base, 0, true)
        ));
        assert!(!is_our_tcp_source_port(
            ports,
            tcp_source_port(base, 0, true) + 1
        ));
    }

    #[test]
    fn a_tcp_syn_checksums_to_its_pseudo_header() {
        let pairs: [(IpAddr, IpAddr); 2] = [
            ([192, 168, 1, 2].into(), [1, 1, 1, 1].into()),
            (
                "2001:db8::2".parse().unwrap(),
                "2606:4700:4700::1111".parse().unwrap(),
            ),
        ];
        for (src, dst) in pairs {
            let seq = 40000;
            let packet = tcp_syn(src, dst, 24000, 443, seq);
            assert_eq!(packet.len(), 20);
            assert_eq!(packet[0..2], 24000u16.to_be_bytes());
            assert_eq!(packet[2..4], 443u16.to_be_bytes());
            assert_eq!(packet[4..8], u32::from(seq).to_be_bytes());
            assert_eq!(packet[13], TCP_FLAG_SYN);
            // With the checksum in place the whole adds up to 0
            let pseudo = pseudo_header(src, dst, packet.len(), TCP_PROTOCOL);
            assert_eq!(calculate_icmp_checksum(&[pseudo, packet].concat()), 0);
        }
    }

    #[test]
    fn a_tcp_syn_ack_answers_the_probe_that_acknowledges_it() {
        let now = Instant::now();
        let target: IpAddr = [1, 1, 1, 1].into();
        let ports = TcpPorts {
            first_src_port: 24000,
            dst_port: 443,
        };
        let mut segment = vec![0u8; 20];
        segment[0..2].copy_from_slice(&443u16.to_be_bytes());
        segment[2..4].copy_from_slice(&24000u16.to_be_bytes());
        segment[8..12].copy_from_slice(&40001u32.to_be_bytes()); // ack = seq + 1
        segment[13] = TCP_FLAG_SYN | TCP_FLAG_ACK;
        let mut ip = ipv4_header(20, TCP_PROTOCOL, [1, 1, 1, 1]);
        ip.extend_from_slice(&segment);
        let reply =
            parse_tcp_reply(&ip, false, Some(target), None, ports, target, now).expect("a SYN-ACK");
        assert_eq!(reply.kind, IcmpResponseType::TcpReply { syn_ack: true });
        assert_eq!(
            (reply.seq, reply.source, reply.ttl),
            (40000, target, Some(57))
        );

        // A RST from a closed port: flags change, it answers the same probe
        segment[13] = TCP_FLAG_RST | TCP_FLAG_ACK;
        ip.truncate(20);
        ip.extend_from_slice(&segment);
        let reply =
            parse_tcp_reply(&ip, false, Some(target), None, ports, target, now).expect("a RST");
        assert_eq!(reply.kind, IcmpResponseType::TcpReply { syn_ack: false });

        // The canary's answer comes back to its own source port
        segment[2..4]
            .copy_from_slice(&(ports.first_src_port + TCP_CANARY_PORT_OFFSET).to_be_bytes());
        segment[13] = TCP_FLAG_SYN | TCP_FLAG_ACK;
        ip.truncate(20);
        ip.extend_from_slice(&segment);
        assert!(
            parse_tcp_reply(&ip, false, Some(target), None, ports, target, now).is_some(),
            "a SYN-ACK to the canary's source port"
        );

        // Restore the flow port for the negative checks below
        segment[2..4].copy_from_slice(&ports.first_src_port.to_be_bytes());
        segment[13] = TCP_FLAG_RST | TCP_FLAG_ACK;
        ip.truncate(20);
        ip.extend_from_slice(&segment);

        // Not from the target, wrong port, or a non-answer is ignored
        assert!(parse_tcp_reply(
            &ip,
            false,
            Some([1, 1, 1, 2].into()),
            None,
            ports,
            target,
            now
        )
        .is_none());
        let other_port = TcpPorts {
            dst_port: 80,
            ..ports
        };
        assert!(parse_tcp_reply(&ip, false, Some(target), None, other_port, target, now).is_none());
        segment[13] = TCP_FLAG_ACK;
        ip.truncate(20);
        ip.extend_from_slice(&segment);
        assert!(parse_tcp_reply(&ip, false, Some(target), None, ports, target, now).is_none());
    }

    #[test]
    fn reads_the_udp_header_an_error_quotes() {
        let mut inner = ipv4_header(20, 17, [192, 168, 1, 2]);
        inner.extend_from_slice(&[0xec, 0x6f, 0x82, 0x9a, 0, 16, 0x9c, 0x41]);
        let r = parse_icmpv4(&time_exceeded(&inner)).unwrap();
        assert_eq!(r.kind, IcmpResponseType::TimeExceeded);
        let udp = Quoted::Udp {
            src_port: 0xec6f,
            dst_port: UDP_PORT,
            checksum: 0x9c41,
        };
        assert_eq!(r.probe, udp);

        let mut unreachable = time_exceeded(&inner);
        unreachable[20..22].copy_from_slice(&[3, 3]);
        let r = parse_icmpv4(&unreachable).unwrap();
        assert_eq!(r.kind, IcmpResponseType::PortUnreachable, "the target");
        unreachable[21] = 13;
        let r = parse_icmpv4(&unreachable).unwrap();
        assert_eq!(r.kind, IcmpResponseType::DestinationUnreachable, "filtered");
    }

    #[test]
    fn udp_probes_are_ours_by_source_port_and_flow_ports() {
        let udp = |src_port, dst_port| Quoted::Udp {
            src_port,
            dst_port,
            checksum: 40000,
        };
        let mut ours = Ours::new(0x1234, TARGET.into(), Some(0xec6f), None);
        let mut seq = |probe| ours.seq(probe, None).map(|(seq, _)| seq);
        assert_eq!(seq(udp(0xec6f, UDP_PORT)), Some(40000));
        assert_eq!(seq(udp(0xec6f, UDP_PORT + MAX_FLOWS - 1)), Some(40000));
        assert_eq!(seq(udp(0xec6f, UDP_PORT + MAX_FLOWS)), None, "no such flow");
        assert_eq!(seq(udp(0xec70, UDP_PORT)), None, "another socket");
        assert_eq!(seq(echo_of(0x1234, 40000)), None, "not probing with ICMP");
        let mut icmp = Ours::new(0x1234, TARGET.into(), None, None);
        let mut seq = |probe| icmp.seq(probe, None).map(|(seq, _)| seq);
        assert_eq!(seq(udp(0xec6f, UDP_PORT)), None, "not probing with UDP");
        assert_eq!(seq(echo_of(0x1234, 40000)), Some(40000));
    }

    #[test]
    fn a_quote_from_another_address_or_with_another_checksum_shows_a_nat() {
        let home: IpAddr = [192, 168, 1, 2].into();
        let public: IpAddr = [203, 0, 113, 9].into();
        let mut ours = Ours::new(0x1234, TARGET.into(), None, Some(home));
        let quote = |source, checksum| {
            Some(Quote {
                source,
                destination: TARGET.into(),
                checksum,
            })
        };
        let flow_1 = echo_of(0x1235, 40000);
        assert_eq!(
            ours.seq(flow_1, quote(home, FLOW_CHECKSUM + 1)),
            Some((40000, None)),
            "as sent"
        );
        assert_eq!(
            ours.seq(flow_1, quote(public, FLOW_CHECKSUM + 1)),
            Some((40000, Some(Nat::Source(public))))
        );
        assert_eq!(
            ours.seq(flow_1, quote(home, 0xbeef)),
            Some((40000, Some(Nat::Checksum))),
            "identifier back, checksum not"
        );
        assert_eq!(ours.seq(flow_1, None), Some((40000, None)), "an echo reply");

        let home6: IpAddr = "2001:db8::2".parse().unwrap();
        let mut ours6 = Ours::new(0x1234, TARGET.into(), None, Some(home6));
        assert_eq!(
            ours6.seq(flow_1, quote(home6, 0xbeef)),
            Some((40000, None)),
            "an ICMPv6 checksum covers the addresses, so it isn't known"
        );
        let unknown = Ours::new(0x1234, TARGET.into(), None, None)
            .seq(flow_1, quote(public, FLOW_CHECKSUM + 1));
        assert_eq!(unknown, Some((40000, None)), "no source to compare");
    }

    #[test]
    fn a_nat_s_change_to_a_udp_checksum_is_undone() {
        let pairs: [(IpAddr, IpAddr, IpAddr); 2] = [
            (
                [192, 168, 1, 2].into(),
                [203, 0, 113, 9].into(),
                [198, 51, 100, 1].into(),
            ),
            (
                "fd00:1::2".parse().unwrap(),
                "2001:db8:77::9".parse().unwrap(),
                "2001:db8::1".parse().unwrap(),
            ),
        ];
        for (home, public, dst) in pairs {
            for (seq, public_port) in [(40000, 0xec6f), (32768, 1024), (60999, 65535)] {
                let payload = udp_payload(home, dst, 0xec6f, UDP_PORT, seq, 8);
                // The checksum the datagram has once its source is public
                let datagram = udp_datagram(public_port, UDP_PORT, 0, &payload);
                let header = pseudo_header(public, dst, datagram.len(), UDP_PROTOCOL);
                let translated = calculate_icmp_checksum(&[header, datagram].concat());
                let probe = Quoted::Udp {
                    src_port: public_port,
                    dst_port: UDP_PORT,
                    checksum: translated,
                };
                let quote = Some(Quote {
                    source: public,
                    destination: dst,
                    checksum: translated,
                });
                let mut ours = Ours::new(0x1234, dst, Some(0xec6f), Some(home));
                assert_eq!(
                    ours.seq(probe, quote),
                    Some((seq, Some(Nat::Source(public)))),
                    "{public}:{public_port}"
                );
            }
        }
    }

    #[test]
    fn a_udp_probe_checksums_to_its_sequence_number() {
        let pairs: [(IpAddr, IpAddr); 2] = [
            ([192, 168, 1, 2].into(), [1, 1, 1, 1].into()),
            (
                "2001:db8::2".parse().unwrap(),
                "2606:4700:4700::1111".parse().unwrap(),
            ),
        ];
        for (src, dst) in pairs {
            for (flow, len) in [(0, 0), (MAX_FLOWS - 1, 0), (1, 1001), (2, 1452)] {
                for seq in [INITIAL_SEQUENCE, 40000, MAX_SEQUENCE] {
                    let payload = udp_payload(src, dst, 0xec6f, UDP_PORT + flow, seq, len);
                    assert_eq!(payload[2..8], *UDP_PAYLOAD);
                    assert_eq!(payload.len(), len.max(8), "same length every time");
                    // As sent: the checksum field holds seq, and the whole adds up.
                    let datagram = udp_datagram(0xec6f, UDP_PORT + flow, seq, &payload);
                    let pseudo = pseudo_header(src, dst, datagram.len(), UDP_PROTOCOL);
                    assert_eq!(
                        calculate_icmp_checksum(&[pseudo, datagram].concat()),
                        0,
                        "{dst} flow {flow} seq {seq}"
                    );
                }
            }
        }
    }

    #[test]
    fn each_flow_has_its_own_stateless_flow_label() {
        let labels: Vec<u32> = (0..MAX_FLOWS).map(|f| flow_label(0xffff, f)).collect();
        assert!(labels.iter().all(|&l| (0x80000..=0xfffff).contains(&l)));
        let mut unique = labels.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), labels.len());
        assert_eq!(flow_label(0x1234, 3), flow_label(0x1234, 3));
    }

    #[test]
    fn the_flow_label_reaches_the_kernel_in_network_byte_order() {
        let addr = socket2::SockAddr::from(labelled(Ipv6Addr::LOCALHOST, 0x812c3));
        // SAFETY: as_ptr points at len() bytes of a sockaddr_in6.
        let bytes =
            unsafe { std::slice::from_raw_parts(addr.as_ptr().cast::<u8>(), addr.len() as usize) };
        // sin6_flowinfo follows family and port on Linux, and length, family and
        // port on the BSDs: bytes 4 to 8 either way.
        assert_eq!(bytes[4..8], [0x00, 0x08, 0x12, 0xc3]);
    }

    #[test]
    fn rejects_truncated_packets() {
        let mut inner = ipv4_header(20, 1, [192, 168, 1, 2]);
        inner.extend(echo(8, 0x1234, 40003));
        let full = time_exceeded(&inner);
        for len in 0..full.len() {
            assert_eq!(parse_icmpv4(&full[..len]), None, "length {len}");
        }
    }

    #[test]
    fn time_exceeded_carries_mpls_labels() {
        let mut inner = ipv4_header(20, 1, [192, 168, 1, 2]);
        inner.extend(echo(8, 0x1234, 40005));
        inner.resize(128, 0);
        let mut p = time_exceeded(&inner);
        p[20 + 5] = 32; // RFC 4884 length: 128 bytes quoted
        let entry: u32 = 24005 << 12 | 1 << 8 | 1;
        p.extend_from_slice(&[0x20, 0, 0, 0, 0, 8, 1, 1]);
        p.extend_from_slice(&entry.to_be_bytes());
        let r = parse_icmpv4(&p).unwrap();
        assert_eq!(r.probe, echo_of(0x1234, 40005));
        let labels: Vec<_> = r
            .ext
            .mpls
            .iter()
            .map(|l| (l.label, l.bottom, l.ttl))
            .collect();
        assert_eq!(labels, [(24005, true, 1)]);
    }

    #[test]
    fn replies_for_another_target_are_ignored() {
        let now = Instant::now();
        let home = [192, 168, 1, 2];
        let target: IpAddr = TARGET.into();
        let other = [203, 0, 113, 9];

        // Echo replies must come from the target itself.
        let mut ours = Ours::new(0x1234, target, None, Some(home.into()));
        let mut from_other = ipv4_header(20, 1, other);
        from_other.extend(echo(0, 0x1234, 40000));
        let packet = Packet {
            bytes: &from_other,
            from: None,
            hop_limit: None,
        };
        assert!(decode(packet, false, &mut ours, now).is_none());
        let mut from_target = ipv4_header(20, 1, TARGET);
        from_target.extend(echo(0, 0x1234, 40000));
        let packet = Packet {
            bytes: &from_target,
            from: None,
            hop_limit: None,
        };
        assert!(decode(packet, false, &mut ours, now).is_some());

        // An error quotes the probe's destination in its inner IP header.
        let quote_error = |dst| {
            let mut inner = ipv4_header_to(20, 1, home, dst);
            inner.extend(echo(8, 0x1234, 40001));
            time_exceeded(&inner)
        };
        let wrong = quote_error(other);
        let packet = Packet {
            bytes: &wrong,
            from: None,
            hop_limit: None,
        };
        assert!(decode(packet, false, &mut ours, now).is_none());
        let right = quote_error(TARGET);
        let packet = Packet {
            bytes: &right,
            from: None,
            hop_limit: None,
        };
        assert!(decode(packet, false, &mut ours, now).is_some());
    }

    #[test]
    fn errors_must_quote_our_target_for_every_protocol() {
        let now = Instant::now();
        let home: [u8; 4] = [192, 168, 1, 2];
        let target: IpAddr = TARGET.into();
        let other = [203, 0, 113, 9];
        let udp_header = [0xec, 0x6f, 0x82, 0x9a, 0, 16, 0x9c, 0x41];
        let tcp_header = [0x5d, 0xc0, 0x01, 0xbb, 0, 0, 0x9c, 0x41];
        let echo_request = echo(8, 0x1234, 40000);
        let cases: [(u8, &[u8]); 3] = [
            (1, &echo_request),
            (UDP_PROTOCOL, &udp_header),
            (TCP_PROTOCOL, &tcp_header),
        ];
        for (protocol, payload) in cases {
            let mut ours = match protocol {
                1 => Ours::new(0x1234, target, None, Some(home.into())),
                UDP_PROTOCOL => Ours::new(0x1234, target, Some(0xec6f), Some(home.into())),
                TCP_PROTOCOL => {
                    let mut ours = Ours::new(0x1234, target, None, Some(home.into()));
                    ours.tcp = Some(TcpPorts {
                        first_src_port: 24000,
                        dst_port: 443,
                    });
                    ours
                }
                _ => unreachable!(),
            };
            for (dst, expected) in [(other, false), (TARGET, true)] {
                let mut inner = ipv4_header_to(20, protocol, home, dst);
                inner.extend_from_slice(payload);
                let packet_bytes = time_exceeded(&inner);
                let packet = Packet {
                    bytes: &packet_bytes,
                    from: None,
                    hop_limit: None,
                };
                let got = decode(packet, false, &mut ours, now);
                assert_eq!(got.is_some(), expected, "protocol {protocol} to {dst:?}");
            }
        }
    }

    #[test]
    fn ping_socket_errors_without_a_quote_are_ours() {
        let target: IpAddr = TARGET.into();
        let mut ours = Ours::new(0x1234, target, None, Some([192, 168, 1, 2].into()));
        let reply = IcmpReply {
            kind: IcmpResponseType::TimeExceeded,
            source: ROUTER.into(),
            probe: echo_of(0x1234, 40000),
            quote: None,
            ttl: Some(62),
            ext: Extensions::default(),
        };
        assert!(ours.reply(reply, Instant::now()).is_some());
    }

    #[test]
    fn decode_keeps_only_our_identifiers() {
        let now = Instant::now();
        let reply_with_id = |id| {
            let mut p = ipv4_header(20, 1, [1, 1, 1, 1]);
            p.extend(echo(0, id, 40000));
            let mut ours = Ours::new(0x1234, [1, 1, 1, 1].into(), None, None);
            let packet = Packet {
                bytes: &p,
                from: None,
                hop_limit: None,
            };
            decode(packet, false, &mut ours, now)
        };
        assert_eq!(reply_with_id(0x9999), None, "another process's ping");
        assert_eq!(
            reply_with_id(0x1234 + MAX_FLOWS),
            None,
            "past our last flow"
        );
        assert!(
            reply_with_id(0x1234 + MAX_FLOWS - 1).is_some(),
            "our last flow"
        );
        let reply = reply_with_id(0x1234).unwrap();
        assert_eq!(reply.kind, IcmpResponseType::EchoReply);
        assert_eq!((reply.seq, reply.received_at), (40000, now));
    }

    #[test]
    fn a_flow_keeps_its_checksum_whatever_the_sequence_number() {
        for id in [0, 0x1234, 0xffff] {
            for flow in [0, 1, MAX_FLOWS - 1] {
                let checksum = FLOW_CHECKSUM + flow;
                for seq in 0..=u16::MAX {
                    let packet = echo_request(ECHO_REQUEST, id, seq, checksum);
                    assert_eq!(packet[2..4], checksum.to_be_bytes());
                    assert_eq!(packet[6..8], seq.to_be_bytes());
                    assert_eq!(
                        calculate_icmp_checksum(&packet),
                        0,
                        "id {id:#x} flow {flow} seq {seq}: invalid checksum"
                    );
                }
            }
        }
    }

    #[test]
    fn padding_keeps_the_checksum_and_never_cuts_the_sequence_bytes() {
        let checksum = FLOW_CHECKSUM + 5;
        // 64 bytes with the IP header, mtr's size, and 30, the least there is
        for (payload, len) in [(64 - 20 - 8, 44), (0, 10), (2, 10)] {
            let packet = echo_probe(ECHO_REQUEST, 0x1234, 40000, checksum, payload);
            assert_eq!(packet.len(), len);
            assert_eq!(packet[2..4], checksum.to_be_bytes());
            assert_eq!(calculate_icmp_checksum(&packet), 0, "{payload} bytes");
        }
    }

    #[test]
    fn an_icmpv6_flow_adds_up_alike_whatever_the_sequence_number() {
        // The kernel's checksum depends on everything but the checksum field.
        let sum_without_checksum = |flow, seq| {
            let mut packet = echo_request(ECHO_REQUEST_V6, 0x1234, seq, FLOW_CHECKSUM + flow);
            assert_eq!((packet[0], packet[1]), (128, 0));
            packet[2..4].fill(0);
            calculate_icmp_checksum(&packet)
        };
        let flow_3 = sum_without_checksum(3, 0);
        assert!((1..=u16::MAX).all(|seq| sum_without_checksum(3, seq) == flow_3));
        assert_ne!(sum_without_checksum(4, 0), flow_3, "flows differ");
    }

    #[test]
    fn parses_icmpv6_time_exceeded() {
        let mut p = vec![3, 0, 0, 0, 0, 0, 0, 0];
        let mut inner = vec![0u8; 40];
        inner[6] = 58;
        let home: Ipv6Addr = "2001:db8:1::2".parse().unwrap();
        let target: Ipv6Addr = "2001:db8:1::1".parse().unwrap();
        inner[8..24].copy_from_slice(&home.octets());
        inner[24..40].copy_from_slice(&target.octets());
        p.extend(inner);
        p.extend(echo(128, 0x1234, 40004));
        let src: IpAddr = "2001:db8::1".parse().unwrap();
        let r = parse_icmpv6(&p, src, Some(62)).unwrap();
        assert_eq!(r.kind, IcmpResponseType::TimeExceeded);
        assert_eq!((r.probe, r.source), (echo_of(0x1234, 40004), src));
        assert_eq!(r.ttl, Some(62), "the hop limit from the control message");
        let quote = r.quote.unwrap();
        assert_eq!(quote.source, IpAddr::from(home));
        assert_eq!(quote.destination, IpAddr::from(target));
        let mut ours = Ours::new(0x1234, target.into(), None, Some(home.into()));
        assert!(ours.reply(r, Instant::now()).is_some());
        let other: Ipv6Addr = "2001:db8:1::9".parse().unwrap();
        let mut ours = Ours::new(0x1234, other.into(), None, Some(home.into()));
        let p = p.clone();
        let r = parse_icmpv6(&p, src, Some(62)).unwrap();
        assert!(ours.reply(r, Instant::now()).is_none());
    }
}

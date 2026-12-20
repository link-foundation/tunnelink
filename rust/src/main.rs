//! Native fixed-destination data plane. Configuration arrives on stdin so that
//! addresses do not appear in argv. Reject options outside the wire contract.
use std::{
    io::{self, Read},
    net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};
mod generated;

struct Cidr {
    base: IpAddr,
    prefix: u32,
}

impl Cidr {
    fn parse(value: &str) -> Option<Self> {
        let (base, prefix) = value.split_once('/')?;
        let base: IpAddr = base.parse().ok()?;
        let prefix: u32 = prefix.parse().ok()?;
        (prefix <= if base.is_ipv4() { 32 } else { 128 }).then_some(Self { base, prefix })
    }

    fn matches(&self, ip: IpAddr) -> bool {
        match (self.base, ip.to_canonical()) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                (u32::from(a) ^ u32::from(b)).leading_zeros() >= self.prefix
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                (u128::from(a) ^ u128::from(b)).leading_zeros() >= self.prefix
            }
            _ => false,
        }
    }
}

struct Config {
    listen: SocketAddr,
    target: SocketAddr,
    timeout: Duration,
    udp: bool,
    allow: Vec<Cidr>,
    deny: Vec<Cidr>,
}

fn parse(input: &str) -> Option<Config> {
    let mut lines = input.lines();
    let udp = match lines.next()? {
        "tcp" => false,
        "udp" => true,
        _ => return None,
    };
    let listen: SocketAddr = lines.next()?.parse().ok()?;
    let target: SocketAddr = lines.next()?.parse().ok()?;
    let ms = lines.next()?.parse().ok()?;
    if listen.port() == 0 || target.port() == 0 || !(1..=120000).contains(&ms) {
        return None;
    }
    let mut allow = vec![];
    let mut deny = vec![];
    for line in lines {
        let (action, value) = line.split_once(' ')?;
        let rules = match action {
            "allow" => &mut allow,
            "deny" => &mut deny,
            _ => return None,
        };
        rules.push(Cidr::parse(value)?);
    }
    (!allow.is_empty()).then_some(Config {
        listen,
        target,
        timeout: Duration::from_millis(ms),
        udp,
        allow,
        deny,
    })
}

fn pump(mut from: TcpStream, mut to: TcpStream) {
    if io::copy(&mut from, &mut to).is_err() {
        let _ = from.shutdown(Shutdown::Both);
        let _ = to.shutdown(Shutdown::Both);
    } else {
        let _ = to.shutdown(Shutdown::Write);
    }
}

fn relay(client: TcpStream, config: &Config) -> io::Result<()> {
    let upstream = TcpStream::connect_timeout(&config.target, config.timeout)?;
    let incoming = upstream.try_clone()?;
    let outgoing = client.try_clone()?;
    let reader = worker().spawn(move || pump(incoming, outgoing))?;
    pump(client, upstream);
    let _ = reader.join();
    Ok(())
}
fn worker() -> thread::Builder {
    thread::Builder::new().stack_size(256 * 1024)
}

fn tcp(config: Arc<Config>) -> io::Result<()> {
    let listener = TcpListener::bind(config.listen)?;
    let active = Arc::new(AtomicUsize::new(0));
    for connection in listener.incoming() {
        let client = connection?;
        if active.load(Ordering::Relaxed) >= 128
            || !generated::allowed(&config, client.peer_addr()?.ip())
        {
            continue;
        }
        let count = active.clone();
        let config = config.clone();
        count.fetch_add(1, Ordering::Relaxed);
        worker().spawn(move || {
            let _ = relay(client, &config);
            count.fetch_sub(1, Ordering::Relaxed);
        })?;
    }
    Ok(())
}

fn udp(config: &Config) -> io::Result<()> {
    use std::collections::HashMap;
    let listener = UdpSocket::bind(config.listen)?;
    listener.set_read_timeout(Some(Duration::from_millis(5)))?;
    let mut buf = [0; 65535];
    let mut peers: HashMap<SocketAddr, (UdpSocket, Instant)> = HashMap::new();
    loop {
        match listener.recv_from(&mut buf) {
            Ok((n, peer)) if generated::allowed(config, peer.ip()) => {
                if peers.len() < 1024 && !peers.contains_key(&peer) {
                    let socket = UdpSocket::bind(if config.target.is_ipv4() {
                        "0.0.0.0:0"
                    } else {
                        "[::]:0"
                    })?;
                    socket.connect(config.target)?;
                    socket.set_nonblocking(true)?;
                    peers.insert(peer, (socket, Instant::now()));
                }
                if let Some((socket, last)) = peers.get_mut(&peer) {
                    *last = Instant::now();
                    let _ = socket.send(&buf[..n]);
                }
            }
            Err(e)
                if !matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Err(e)
            }
            _ => {}
        }
        peers.retain(|peer, (socket, last)| {
            for _ in 0..16 {
                let Ok(n) = socket.recv(&mut buf) else { break };
                let _ = listener.send_to(&buf[..n], peer);
            }
            last.elapsed() < config.timeout
        });
    }
}
fn main() -> io::Result<()> {
    let mut input = String::new();
    io::stdin().take(65537).read_to_string(&mut input)?;
    let config = parse(&input)
        .filter(|_| input.len() <= 65536)
        .ok_or(io::ErrorKind::InvalidInput)?;
    if config.udp {
        udp(&config)
    } else {
        tcp(Arc::new(config))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn policy() {
        for line in include_str!("../../tests/fixtures/policy.tsv").lines() {
            let row: Vec<_> = line.split('\t').collect();
            let config = parse(&format!(
                "tcp\n127.0.0.1:80\n127.0.0.1:81\n1000\nallow {}\ndeny {}",
                row[0], row[1]
            ))
            .unwrap();
            assert_eq!(
                generated::allowed(&config, row[2].parse().unwrap()),
                row[3] == "allow"
            );
        }
    }
    #[test]
    fn refuse_unknown_or_missing_policy() {
        let base = "udp\n127.0.0.1:80\n127.0.0.1:81\n1000\n";
        for suffix in [
            "",
            "allow 0.0.0.0/33",
            "allow ::/129",
            "allow ::/0\nproxy x",
        ] {
            assert!(parse(&format!("{base}{suffix}")).is_none());
        }
    }
}

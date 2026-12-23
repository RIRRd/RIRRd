//! Anonymous passive FTP (RFC 959, 2428) for one binary file. The server chooses
//! only a port: data comes from the address of the control connection, whatever
//! `PASV` names, and a file counts only once the server confirms its end.
use super::{Budget, Failure, Result};
use std::{
    io::{ErrorKind, Read, Write},
    net::{SocketAddr, TcpStream, ToSocketAddrs},
    sync::mpsc,
    time::{Duration, Instant},
};
use ureq::http::Uri;

const CONNECT: Duration = Duration::from_secs(10);
const IDLE: Duration = Duration::from_secs(30);
/// How soon a waiting read notices that the daemon stops.
const POLL: Duration = Duration::from_millis(500);
const MAX_REPLY: usize = 64 * 1024;

/// A path which cannot carry a second command, option or directory listing.
pub(super) fn valid(uri: &Uri) -> bool {
    let path = uri.path();
    uri.query().is_none()
        && path.len() > 1
        && path[1..]
            .split('/')
            .all(|part| !part.is_empty() && !matches!(part, "." | ".."))
        && path.bytes().all(|b| b.is_ascii_graphic() && b != b'%')
}

fn transport<E>(_: E) -> Failure {
    Failure::new("transport", true)
}

fn protocol() -> Failure {
    Failure::new("protocol", false)
}

/// The system resolver has no deadline of its own, so it gets a thread which a
/// stop or the deadline leaves behind.
fn resolve(host: &str, port: u16, budget: &Budget) -> Result<Vec<SocketAddr>> {
    let (sender, receiver) = mpsc::channel();
    let host = host.to_owned();
    std::thread::Builder::new()
        .name("ftp-resolve".into())
        .spawn(move || {
            let _ = sender.send(
                (host.as_str(), port)
                    .to_socket_addrs()
                    .map(|found| found.collect()),
            );
        })
        .map_err(|_| Failure::new("internal", false))?;
    let start = Instant::now();
    loop {
        budget.remaining()?;
        match receiver.recv_timeout(POLL) {
            Ok(found) => return found.map_err(transport),
            Err(mpsc::RecvTimeoutError::Timeout) if start.elapsed() < IDLE => {}
            Err(error) => return Err(transport(error)),
        }
    }
}

fn connect(address: &SocketAddr, budget: &Budget) -> Result<TcpStream> {
    let stream =
        TcpStream::connect_timeout(address, CONNECT.min(budget.remaining()?)).map_err(transport)?;
    stream.set_read_timeout(Some(POLL)).map_err(transport)?;
    stream.set_write_timeout(Some(IDLE)).map_err(transport)?;
    Ok(stream)
}

fn read(mut stream: &TcpStream, buffer: &mut [u8], budget: &Budget) -> Result<usize> {
    let start = Instant::now();
    loop {
        budget.remaining()?;
        match stream.read(buffer) {
            Ok(read) => return Ok(read),
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e)
                if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)
                    && start.elapsed() < IDLE => {}
            Err(e) => return Err(transport(e)),
        }
    }
}

struct Reply {
    code: u16,
    text: String,
}

impl Reply {
    fn failure(&self) -> Failure {
        // 421: too many connections. 530: no anonymous login, often for now.
        let refused = matches!(self.code, 421 | 530);
        let mut failure = Failure::new(
            if refused { "refused" } else { "ftp_status" },
            (400..500).contains(&self.code),
        );
        failure.refused = refused;
        failure.retry_after_seconds = refused.then_some(60);
        failure
    }

    fn expect(self, codes: &[u16]) -> Result<Self> {
        if codes.contains(&self.code) {
            Ok(self)
        } else {
            Err(self.failure())
        }
    }
}

struct Control {
    stream: TcpStream,
    pending: Vec<u8>,
}

impl Control {
    fn line(&mut self, budget: &Budget, room: &mut usize) -> Result<String> {
        loop {
            if let Some(end) = self.pending.iter().position(|b| *b == b'\n') {
                *room = room.checked_sub(end + 1).ok_or_else(protocol)?;
                let line: Vec<_> = self.pending.drain(..=end).collect();
                return Ok(String::from_utf8_lossy(&line).trim_end().to_owned());
            }
            if self.pending.len() > *room {
                return Err(protocol());
            }
            let mut buffer = [0; 4096];
            match read(&self.stream, &mut buffer, budget)? {
                0 => return Err(Failure::new("transport", true)),
                read => self.pending.extend_from_slice(&buffer[..read]),
            }
        }
    }

    fn reply(&mut self, budget: &Budget) -> Result<Reply> {
        let mut room = MAX_REPLY;
        let text = self.line(budget, &mut room)?;
        let digits = text
            .get(..3)
            .filter(|code| code.bytes().all(|b| b.is_ascii_digit()))
            .ok_or_else(protocol)?;
        let code = digits.parse().map_err(|_| protocol())?;
        match text.as_bytes().get(3) {
            None | Some(b' ') => {}
            Some(b'-') => {
                let last = format!("{digits} ");
                loop {
                    let line = self.line(budget, &mut room)?;
                    if line.starts_with(&last) || line == digits {
                        break;
                    }
                }
            }
            Some(_) => return Err(protocol()),
        }
        Ok(Reply { code, text })
    }

    fn command(&mut self, command: &str, budget: &Budget) -> Result<Reply> {
        budget.remaining()?;
        self.stream
            .write_all(format!("{command}\r\n").as_bytes())
            .map_err(transport)?;
        self.reply(budget)
    }

    /// The port for the data connection; never the address from the reply.
    fn passive(&mut self, budget: &Budget) -> Result<u16> {
        let extended = self.command("EPSV", budget)?;
        let port = match extended.code {
            229 => extended_port(&extended.text),
            code if code >= 500 => {
                passive_port(&self.command("PASV", budget)?.expect(&[227])?.text)
            }
            _ => return Err(extended.failure()),
        };
        port.filter(|port| *port >= 1024).ok_or_else(protocol)
    }
}

/// `229 Entering Extended Passive Mode (|||6446|)`, with any delimiter.
fn extended_port(text: &str) -> Option<u16> {
    let inner = text.rsplit_once('(')?.1.split_once(')')?.0;
    let delimiter = inner.chars().next()?;
    let mut fields = inner.split(delimiter);
    let port = fields.nth(3)?.parse().ok()?;
    (fields.next() == Some("") && fields.next().is_none()).then_some(port)
}

/// `227 Entering Passive Mode (h1,h2,h3,h4,p1,p2)`; some leave out the brackets.
fn passive_port(text: &str) -> Option<u16> {
    let start = text.get(4..)?.find(|c: char| c.is_ascii_digit())? + 4;
    let numbers = text[start..]
        .split(|c: char| !c.is_ascii_digit() && c != ',')
        .next()?
        .split(',')
        .map(|number| number.parse::<u8>().ok())
        .collect::<Option<Vec<_>>>()?;
    match numbers[..] {
        [_, _, _, _, high, low] => Some(u16::from_be_bytes([high, low])),
        _ => None,
    }
}

pub(super) struct Transfer {
    control: Control,
    data: TcpStream,
    /// What the server announced, if it supports `SIZE`.
    pub(super) size: Option<u64>,
}

impl Transfer {
    pub(super) fn start(uri: &Uri, budget: &Budget) -> Result<Self> {
        let host = uri.host().unwrap_or_default().trim_matches(['[', ']']);
        let addresses = resolve(host, uri.port_u16().unwrap_or(21), budget)?;
        let mut result = Err(Failure::new("transport", true));
        for address in addresses {
            result = connect(&address, budget);
            if result.is_ok() {
                break;
            }
        }
        let mut control = Control {
            stream: result?,
            pending: Vec::new(),
        };
        control.reply(budget)?.expect(&[220])?;
        if control
            .command("USER anonymous", budget)?
            .expect(&[230, 331])?
            .code
            == 331
        {
            control
                .command("PASS rirrd@", budget)?
                .expect(&[230, 202])?;
        }
        control.command("TYPE I", budget)?.expect(&[200])?;
        // Relative to the login directory (RFC 1738 section 3.2.2).
        let path = &uri.path()[1..];
        let size = control.command(&format!("SIZE {path}"), budget)?;
        let size = (size.code == 213)
            .then(|| size.text.get(4..)?.trim().parse().ok())
            .flatten();
        let port = control.passive(budget)?;
        let mut address = control.stream.peer_addr().map_err(transport)?;
        address.set_port(port);
        let data = connect(&address, budget)?;
        control
            .command(&format!("RETR {path}"), budget)?
            .expect(&[125, 150])?;
        Ok(Self {
            control,
            data,
            size,
        })
    }

    pub(super) fn read(&mut self, buffer: &mut [u8], budget: &Budget) -> Result<usize> {
        read(&self.data, buffer, budget)
    }

    /// A closed data connection alone may be a transfer cut short.
    pub(super) fn finish(mut self, bytes: u64, budget: &Budget) -> Result<()> {
        // Servers wait for this, some for ten seconds, before they answer.
        drop(self.data);
        let reply = self.control.reply(budget)?;
        if !matches!(reply.code, 226 | 250) || self.size.is_some_and(|size| size != bytes) {
            return Err(Failure::new("transport", true));
        }
        let _ = self.control.stream.write_all(b"QUIT\r\n");
        Ok(())
    }
}

#[cfg(test)]
#[path = "ftp_tests.rs"]
mod tests;

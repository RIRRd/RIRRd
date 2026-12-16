//! Single-message SMTP handoff to a trusted local MTA. All addresses come
//! from a checked envelope. Do not expose arbitrary headers or log replies.
use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use std::{
    io::{BufRead, BufReader},
    net::TcpStream,
    time::Instant,
};
use time::{OffsetDateTime, format_description::well_known::Rfc2822};

struct Client {
    stream: BufReader<TcpStream>,
    deadline: Instant,
}

impl Client {
    fn remaining(&self) -> Result<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .context("local SMTP timeout")
    }
    fn write(&mut self, bytes: &[u8]) -> Result<()> {
        self.stream
            .get_ref()
            .set_write_timeout(Some(self.remaining()?))?;
        self.stream.get_mut().write_all(bytes)?;
        Ok(())
    }
    fn response(&mut self) -> Result<u16> {
        let mut code = None;
        for _ in 0..32 {
            let mut line = Vec::new();
            loop {
                self.stream
                    .get_ref()
                    .set_read_timeout(Some(self.remaining()?))?;
                let bytes = self.stream.fill_buf()?;
                ensure!(!bytes.is_empty(), "local SMTP closed");
                let take = bytes
                    .iter()
                    .position(|b| *b == b'\n')
                    .map_or(bytes.len(), |i| i + 1);
                ensure!(line.len() + take <= 512, "oversize local SMTP reply");
                line.extend_from_slice(&bytes[..take]);
                self.stream.consume(take);
                if line.ends_with(b"\n") {
                    break;
                }
            }
            ensure!(
                line.len() >= 5
                    && line.ends_with(b"\r\n")
                    && line[..3].iter().all(u8::is_ascii_digit),
                "invalid SMTP reply"
            );
            let n = std::str::from_utf8(&line[..3])?.parse::<u16>()?;
            ensure!(
                code.replace(n).is_none_or(|old| old == n),
                "mixed SMTP reply"
            );
            if line[3] == b'-' {
                continue;
            }
            ensure!(
                line[3] == b' ' || line.len() == 5,
                "invalid SMTP continuation"
            );
            return Ok(n);
        }
        bail!("too many SMTP response lines")
    }
}

fn message(options: &Options, m: &Envelope) -> Result<Vec<u8>> {
    let (_, domain) = options
        .from
        .split_once('@')
        .context("missing sender domain")?;
    let date = OffsetDateTime::now_utc().format(&Rfc2822)?;
    let mut out = Vec::with_capacity(1024 + m.text.len() * 2);
    write!(
        out,
        "From: {}\r\nTo: {}\r\nDate: {date}\r\nMessage-ID: <{}@{domain}>\r\nSubject: {}\r\nAuto-Submitted: auto-generated\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n",
        options.from, m.to, m.id, m.subject
    )?;
    let body = m
        .text
        .replace("\r\n", "\n")
        .replace('\r', "\n")
        .replace('\n', "\r\n");
    for block in body.as_bytes().chunks(57) {
        write!(out, "{}\r\n", STANDARD.encode(block))?;
    }
    out.extend_from_slice(b".\r\n");
    Ok(out)
}

pub(super) fn submit(
    options: &Options,
    m: &Envelope,
    before_data: impl FnOnce() -> Result<()>,
) -> Result<Status> {
    let bytes = message(options, m)?;
    let stream = TcpStream::connect_timeout(&options.relay, Duration::from_secs(5))?;
    let mut client = Client {
        stream: BufReader::new(stream),
        deadline: Instant::now() + Duration::from_secs(25),
    };
    for (cmd, codes) in [
        (String::new(), &[220][..]),
        ("EHLO [127.0.0.1]\r\n".to_string(), &[250][..]),
        (format!("MAIL FROM:<{}>\r\n", options.from), &[250][..]),
        (format!("RCPT TO:<{}>\r\n", m.to), &[250, 251, 252][..]),
        ("DATA\r\n".to_string(), &[354][..]),
    ] {
        if !cmd.is_empty() {
            client.write(cmd.as_bytes())?;
        }
        let code = client.response()?;
        if (500..600).contains(&code) {
            return Ok(Status::Rejected);
        }
        if !codes.contains(&code) {
            return Ok(Status::Pending);
        }
    }
    before_data()?;
    client.write(&bytes)?;
    let result = match client.response()? {
        250 => Status::Accepted,
        400..=499 => Status::Pending,
        500..=599 => Status::Rejected,
        _ => Status::Uncertain,
    };
    let _ = client.write(b"QUIT\r\n");
    Ok(result)
}

//! Passive TCP sessions. No client connection path, route export, or kernel API.
use super::{
    Settings,
    view::{BgpView, Lease, State},
    wire::{self, Message},
};
use anyhow::{Context, Result, bail};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::{Instant, sleep, timeout},
};
use tokio_util::sync::CancellationToken;

pub(super) struct Server {
    listeners: Vec<TcpListener>,
    settings: Arc<Settings>,
    pub(super) view: BgpView,
}

impl Server {
    #[cfg(test)]
    pub(super) fn address(&self) -> std::net::SocketAddr {
        self.listeners[0].local_addr().unwrap()
    }

    pub(super) fn bind(settings: Settings) -> Result<Self> {
        // Bind everything first. If any socket fails, no accept loop survives.
        let mut listeners = Vec::new();
        for address in &settings.listen {
            let tcp = std::net::TcpListener::bind(address).context("binding BGP collector")?;
            tcp.set_nonblocking(true)?;
            listeners.push(TcpListener::from_std(tcp)?);
        }
        Ok(Self {
            listeners,
            view: BgpView::new(&settings),
            settings: Arc::new(settings),
        })
    }
    pub(super) fn run(self, stop: CancellationToken) {
        for socket in self.listeners {
            tokio::spawn(accept(
                socket,
                self.settings.clone(),
                self.view.clone(),
                stop.clone(),
            ));
        }
    }
}

async fn accept(
    listener: TcpListener,
    config: Arc<Settings>,
    view: BgpView,
    stop: CancellationToken,
) {
    let mut tasks = JoinSet::new();
    loop {
        let incoming = tokio::select! {
            biased;
            _ = stop.cancelled() => break,
            Some(_) = tasks.join_next(), if !tasks.is_empty() => continue,
            conn = listener.accept() => conn,
        };
        let Ok((stream, remote)) = incoming else {
            tokio::select! {
                _ = stop.cancelled() => break,
                _ = sleep(Duration::from_millis(200)) => continue,
            }
        };
        let Some(index) = config
            .neighbors
            .iter()
            .position(|peer| peer.address == remote.ip().to_canonical())
        else {
            continue;
        };
        let Some(lease) = view.reserve(index) else {
            continue;
        };
        let config = config.clone();
        tasks.spawn(async move {
            if let Err(reason) = session(stream, &config, index, lease).await {
                tracing::debug!(neighbor = %config.neighbors[index].name, %reason, "BGP session ended");
            }
        });
    }
    drop(listener);
    tasks.shutdown().await;
}

async fn receive(input: &mut (impl AsyncRead + Unpin), four: bool) -> Result<Message> {
    let mut buf = [0u8; wire::MAX_MSG_LEN];
    input.read_exact(&mut buf[..wire::HEADER]).await?;
    let len = wire::length(&buf[..wire::HEADER])?;
    input.read_exact(&mut buf[wire::HEADER..len]).await?;
    wire::decode(&buf[..len], four)
}

async fn send(output: &mut (impl AsyncWrite + Unpin), frame: &[u8]) -> Result<()> {
    timeout(Duration::from_secs(2), output.write_all(frame)).await??;
    Ok(())
}

async fn end(output: &mut (impl AsyncWrite + Unpin), code: u8, reason: u8) -> Result<()> {
    send(output, &wire::frame(3, &[code, reason])).await
}

async fn session(stream: TcpStream, config: &Settings, index: usize, lease: Lease) -> Result<()> {
    stream.set_nodelay(true)?;
    let (mut input, mut output) = stream.into_split();
    send(
        &mut output,
        &wire::hello(config.local_as, config.router_id, config.hold_time),
    )
    .await?;
    let hello = match timeout(Duration::from_secs(15), receive(&mut input, false)).await {
        Ok(Ok(Message::Open(hello))) => hello,
        Ok(Ok(Message::Notification)) => return Ok(()),
        _ => return end(&mut output, 2, 0).await,
    };
    if hello.asn != config.neighbors[index].remote_as {
        return end(&mut output, 2, 2).await;
    }
    lease.set(State::OpenConfirm);
    let keepalive = wire::frame(4, &[]);
    send(&mut output, &keepalive).await?;
    let hold = Duration::from_secs(u64::from(hello.hold.min(config.hold_time)));
    let confirm_wait = if hold.is_zero() {
        Duration::from_secs(15)
    } else {
        hold
    };
    match timeout(confirm_wait, receive(&mut input, hello.four_octet)).await {
        Ok(Ok(Message::Keepalive)) => {}
        Ok(Ok(Message::Notification)) => return Ok(()),
        Err(_) => return end(&mut output, 4, 0).await,
        _ => return end(&mut output, 5, 0).await,
    }
    lease.set(State::Established);
    let mut next_keep = Instant::now() + hold / 3;
    loop {
        // Never cancel a partially read frame for a local KEEPALIVE. Only
        // a complete incoming message renews the negotiated hold timer.
        let frame = receive(&mut input, hello.four_octet);
        tokio::pin!(frame);
        let message = if hold.is_zero() {
            frame.await
        } else {
            let deadline = Instant::now() + hold;
            loop {
                tokio::select! {
                    biased;
                    _=tokio::time::sleep_until(deadline) => return end(&mut output,4,0).await,
                    _=tokio::time::sleep_until(next_keep) => {
                        send(&mut output,&keepalive).await?;
                        next_keep=Instant::now()+hold/3;
                    }
                    message=&mut frame => break message,
                }
            }
        };
        match message {
            Ok(Message::Notification) => return Ok(()),
            Ok(Message::Keepalive) => {}
            Ok(Message::Open(_)) => return end(&mut output, 5, 0).await,
            Ok(Message::Update(update)) => {
                if update.ipv6 && !hello.ipv6 {
                    return end(&mut output, 3, 0).await;
                }
                if lease.apply(update, config).is_err() {
                    return end(&mut output, 6, 1).await;
                }
            }
            Err(_) => {
                let _ = end(&mut output, 3, 0).await;
                bail!("BGP read ended or invalid message")
            }
        }
        // Continuous buffered input must not starve the listener on shutdown.
        tokio::task::consume_budget().await;
    }
}

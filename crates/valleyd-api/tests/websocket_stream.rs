//! Integration tests for live WebSocket `/api/v1/stream`: authentication (`Authorization` and
//! browser-safe `Sec-WebSocket-Protocol`), topic filtering, lag resilience, Ping/Pong, and
//! concurrent connection caps (`FR-09.1`, `NFR 4.1`, `NFR 4.3`).

mod common;

use std::time::Duration;

use valleyd_api::{
    ApiConfig, StreamEvent, StreamServerFrame, StreamTopic, WS_AUTH_PROTOCOL_PREFIX, WS_SUBPROTOCOL,
};

use common::{
    RunningApi, TestResult, VIEWER_TOKEN, WsConnectOutcome, WsFrame, WsTestClient,
    standard_auth_config,
};

async fn read_server_frame(ws: &mut WsTestClient) -> TestResult<StreamServerFrame> {
    let frame = tokio::time::timeout(Duration::from_secs(2), ws.read_frame()).await??;
    match frame {
        WsFrame::Text(txt) => Ok(serde_json::from_str(&txt)?),
        other => Err(format!("expected Text WS frame, got {other:?}").into()),
    }
}

#[tokio::test]
async fn websocket_stream_enforces_auth_topic_filtering_and_subprotocol_security() -> TestResult {
    let (api, _rx) = RunningApi::spawn(ApiConfig::default(), standard_auth_config()?).await?;

    // 1. Unauthenticated upgrade rejected with 401.
    let unauth = WsTestClient::connect(api.addr, "/api/v1/stream", &[]).await?;
    match unauth {
        WsConnectOutcome::Rejected(resp) => assert_eq!(resp.status, 401),
        WsConnectOutcome::Connected(_) => return Err("expected 401 on unauthenticated WS".into()),
    }

    // 2. Invalid topic token rejected with 400.
    let bearer = format!("Bearer {VIEWER_TOKEN}");
    let bad_topic = WsTestClient::connect(
        api.addr,
        "/api/v1/stream?topics=chat,nonexistent",
        &[("Authorization", &bearer)],
    )
    .await?;
    match bad_topic {
        WsConnectOutcome::Rejected(resp) => assert_eq!(resp.status, 400),
        WsConnectOutcome::Connected(_) => return Err("expected 400 on invalid topic".into()),
    }

    // 3. Authenticated Bearer stream with `?topics=chat,players` filters out unrelated topics.
    let WsConnectOutcome::Connected(mut ws) = WsTestClient::connect(
        api.addr,
        "/api/v1/stream?topics=chat,players",
        &[("Authorization", &bearer)],
    )
    .await?
    else {
        return Err("expected 101 Switching Protocols for valid Bearer WS".into());
    };

    let subscribed = read_server_frame(&mut ws).await?;
    assert_eq!(
        subscribed,
        StreamServerFrame::Subscribed {
            topics: vec![StreamTopic::Chat, StreamTopic::Players],
        }
    );

    // Publish a filtered-out Log event followed by a matching Chat event and PlayerJoin event.
    api.stream.publish(StreamEvent::Log {
        timestamp_ms: 1,
        level: "info".to_owned(),
        target: "valleyd".to_owned(),
        message: "filtered out".to_owned(),
    });
    api.stream.publish(StreamEvent::Chat {
        timestamp_ms: 2,
        farmer_id: Some(101),
        sender: "Иван".to_owned(),
        message: "Привет всем!".to_owned(),
    });
    api.stream.publish(StreamEvent::PlayerJoin {
        timestamp_ms: 3,
        session_id: 1,
        farmer_id: 101,
        name: "Иван".to_owned(),
        location_id: "Farm".to_owned(),
    });

    let first = read_server_frame(&mut ws).await?;
    assert!(matches!(
        first,
        StreamServerFrame::Event {
            event: StreamEvent::Chat { ref sender, ref message, .. }
        } if sender == "Иван" && message == "Привет всем!"
    ));
    let second = read_server_frame(&mut ws).await?;
    assert!(matches!(
        second,
        StreamServerFrame::Event {
            event: StreamEvent::PlayerJoin { farmer_id: 101, .. }
        }
    ));

    // Ping -> Pong roundtrip works cleanly.
    ws.send_ping(b"hb").await?;
    let pong = tokio::time::timeout(Duration::from_secs(2), ws.read_frame()).await??;
    assert_eq!(pong, WsFrame::Pong(b"hb".to_vec()));

    // 4. Browser-safe `Sec-WebSocket-Protocol` authentication never echoes the token back.
    let proto_hdr = format!("{WS_SUBPROTOCOL}, {WS_AUTH_PROTOCOL_PREFIX}{VIEWER_TOKEN}");
    let WsConnectOutcome::Connected(mut ws_browser) = WsTestClient::connect(
        api.addr,
        "/api/v1/stream?topics=audit",
        &[("Sec-WebSocket-Protocol", &proto_hdr)],
    )
    .await?
    else {
        return Err("expected 101 for Sec-WebSocket-Protocol auth".into());
    };
    let echoed = ws_browser
        .response_headers
        .get("sec-websocket-protocol")
        .map(String::as_str);
    assert_eq!(echoed, Some(WS_SUBPROTOCOL));
    assert!(
        !echoed.unwrap_or("").contains(VIEWER_TOKEN),
        "token must never be echoed in Sec-WebSocket-Protocol response"
    );
    let sub2 = read_server_frame(&mut ws_browser).await?;
    assert_eq!(
        sub2,
        StreamServerFrame::Subscribed {
            topics: vec![StreamTopic::Audit],
        }
    );

    ws.send_close().await?;
    ws_browser.send_close().await?;
    api.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn websocket_stream_reports_lag_without_blocking_and_enforces_connection_cap() -> TestResult {
    let cfg = ApiConfig {
        stream_capacity: 16,
        max_ws_connections: 2,
        ..ApiConfig::default()
    };
    let (api, _rx) = RunningApi::spawn(cfg, standard_auth_config()?).await?;
    let bearer = format!("Bearer {VIEWER_TOKEN}");

    let WsConnectOutcome::Connected(mut ws1) = WsTestClient::connect(
        api.addr,
        "/api/v1/stream?topics=logs",
        &[("Authorization", &bearer)],
    )
    .await?
    else {
        return Err("ws1 connect failed".into());
    };
    let _ = read_server_frame(&mut ws1).await?;

    let WsConnectOutcome::Connected(mut ws2) = WsTestClient::connect(
        api.addr,
        "/api/v1/stream?topics=logs",
        &[("Authorization", &bearer)],
    )
    .await?
    else {
        return Err("ws2 connect failed".into());
    };
    let _ = read_server_frame(&mut ws2).await?;
    assert_eq!(api.state.active_ws_connections(), 2);

    // Third concurrent WS connection rejected with 429 Too Many Requests.
    let ws3 = WsTestClient::connect(
        api.addr,
        "/api/v1/stream?topics=logs",
        &[("Authorization", &bearer)],
    )
    .await?;
    match ws3 {
        WsConnectOutcome::Rejected(resp) => assert_eq!(resp.status, 429),
        WsConnectOutcome::Connected(_) => {
            return Err("expected 429 when max_ws_connections=2 is reached".into());
        }
    }

    // Burst 64 events into capacity-16 broadcast ring buffer: producer never blocks, slow
    // subscriber receives Lagged or subsequent events cleanly.
    for i in 0..64u64 {
        api.stream.publish(StreamEvent::Log {
            timestamp_ms: i,
            level: "info".to_owned(),
            target: "burst".to_owned(),
            message: format!("msg-{i}"),
        });
    }
    let mut saw_lagged_or_recent = false;
    for _ in 0..20 {
        match read_server_frame(&mut ws1).await? {
            StreamServerFrame::Lagged { skipped } if skipped > 0 => {
                saw_lagged_or_recent = true;
                break;
            }
            StreamServerFrame::Event {
                event: StreamEvent::Log { timestamp_ms, .. },
            } if timestamp_ms >= 48 => {
                saw_lagged_or_recent = true;
                break;
            }
            _ => {}
        }
    }
    assert!(saw_lagged_or_recent);

    // Closing ws2 releases its semaphore permit so a new WS client can connect.
    ws2.send_close().await?;
    drop(ws2);
    for _ in 0..25 {
        if api.state.active_ws_connections() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(api.state.active_ws_connections(), 1);

    let WsConnectOutcome::Connected(mut ws4) = WsTestClient::connect(
        api.addr,
        "/api/v1/stream?topics=logs",
        &[("Authorization", &bearer)],
    )
    .await?
    else {
        return Err("expected ws4 to succeed after ws2 closed".into());
    };
    let _ = read_server_frame(&mut ws4).await?;

    ws1.send_close().await?;
    ws4.send_close().await?;
    api.shutdown().await?;
    Ok(())
}

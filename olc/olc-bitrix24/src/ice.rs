// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! The ICE servers of a join and what is said of the path (`ice.go`).

use std::sync::LazyLock;

use olc_net::stream::parse_url;
use olc_rtc::turn::{servers_with, TurnServer};
use regex::Regex;

use crate::codec::IceServer;

/// The servers of a join a peer connection keeps at most (the service names
/// one TURN host, twice).
pub(crate) const MAX_SERVERS: usize = 8;

const SITE_OTHER: &str = "other";

static SITE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|-)([a-z]{2}[0-9]{2})-[0-9]{3}(?:-|$)").expect("a literal pattern")
});

/// The TURN servers of the join, the `turns:` URLs left out (`withoutTURNS`).
/// The service names `<host>:443` as TURN over TLS, but all five hosts asked
/// from two networks on 12-24 answered a TURN Allocate there with HTTP 400:
/// a web server, no relay.
pub(crate) fn turn_servers(servers: &[IceServer]) -> Vec<TurnServer> {
    servers
        .iter()
        .take(MAX_SERVERS)
        .flat_map(|s| servers_with(&s.urls, &s.username, &s.credential, false))
        .collect()
}

/// The service's site a media server's address names, the only part of the
/// host that is ever said (`siteOf`).
pub(crate) fn site_of(media_url: &str) -> String {
    let Ok(target) = parse_url(media_url) else {
        return SITE_OTHER.to_owned();
    };
    let host = target.host.to_ascii_lowercase();
    let label = host.split('.').next().unwrap_or("");
    SITE.captures(label)
        .map_or_else(|| SITE_OTHER.to_owned(), |c| c[1].to_owned())
}

#[cfg(test)]
mod tests {
    use olc_rtc::turn::TurnTransport;

    use super::*;

    fn server(urls: &[&str]) -> IceServer {
        IceServer {
            urls: urls.iter().map(|u| (*u).to_owned()).collect(),
            username: "u1".into(),
            credential: "c1".into(),
        }
    }

    /// `TestTurnsServersAreDropped`.
    #[test]
    fn turns_servers_are_dropped_and_turn_over_udp_kept() {
        let got = turn_servers(&[
            server(&[
                "turn:192.0.2.10:3478?transport=udp",
                "turns:turn.example.test:443?transport=tcp",
            ]),
            server(&["TURNS:turn.example.test:443?transport=tcp"]),
        ]);
        assert_eq!(got.len(), 1);
        assert_eq!(
            (got[0].host.as_str(), got[0].port, got[0].transport),
            ("192.0.2.10", 3478, TurnTransport::Udp)
        );
    }

    #[test]
    fn the_site_is_the_only_part_of_the_host_said() {
        for (url, site) in [
            ("wss://media-a-ru02-001.example.test/rtc", "ru02"),
            ("wss://media-a-ru01-001.bitrix24.tech/rtc", "ru01"),
            ("wss://MEDIA-B-RU02-007.example.test/rtc", "ru02"),
            ("wss://media.example.test/rtc", "other"),
            ("not a url", "other"),
        ] {
            assert_eq!(site_of(url), site, "{url}");
        }
    }
}

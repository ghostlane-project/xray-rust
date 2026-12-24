// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! The join at the service's load balancer (`slb.go`), the same for every
//! portal.
// Portions adapted from kulikov0/whitelist-bypass (MIT), its Bitrix24 relay.

use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

/// `SLBJoinURL`.
pub(crate) const SLB_JOIN_URL: &str = "https://slb.bitrix24.tech/v2/join";

/// Names this process to the load balancer in every join (`instanceID`).
pub(crate) fn instance_id() -> &'static str {
    static ID: OnceLock<String> = OnceLock::new();
    ID.get_or_init(|| uuid::Uuid::new_v4().to_string())
}

/// The join's body (`lbBody`); the field order is the web client's.
#[derive(Serialize)]
pub(crate) struct JoinBody<'a> {
    #[serde(rename = "userToken")]
    user_token: &'a str,
    #[serde(rename = "isOneToOne")]
    is_one_to_one: bool,
    #[serde(rename = "clientVersion")]
    client_version: &'a str,
    #[serde(rename = "clientPlatform")]
    client_platform: &'a str,
    #[serde(rename = "callType")]
    call_type: u8,
    #[serde(rename = "roomType")]
    room_type: u8,
    #[serde(rename = "instanceId")]
    instance_id: &'a str,
    #[serde(rename = "callToken")]
    call_token: &'a str,
    provider: &'a str,
    #[serde(rename = "isVideo")]
    is_video: bool,
    #[serde(rename = "callUUID")]
    call_uuid: &'a str,
}

/// `lbRequest`.
pub(crate) fn join_body<'a>(
    user_token: &'a str,
    call_token: &'a str,
    call_uuid: &'a str,
    instance: &'a str,
) -> JoinBody<'a> {
    JoinBody {
        user_token,
        is_one_to_one: false,
        client_version: "1.0.0",
        client_platform: "web",
        call_type: 2,
        room_type: 1,
        instance_id: instance,
        call_token,
        provider: "Bitrix",
        is_video: true,
        call_uuid,
    }
}

/// What a join gives (`lbAnswer`): the media server and the join data.
#[derive(Default, Deserialize)]
#[serde(default)]
pub(crate) struct JoinAnswer {
    #[serde(rename = "roomData")]
    pub(crate) room_data: Option<String>,
    #[serde(rename = "mediaServerUrl")]
    pub(crate) media_url: Option<String>,
}

/// The answer's result; a refusal need not be JSON.
pub(crate) fn read_answer(body: &[u8]) -> JoinAnswer {
    #[derive(Default, Deserialize)]
    struct Answer {
        #[serde(default)]
        result: Option<JoinAnswer>,
    }
    serde_json::from_slice::<Answer>(body)
        .ok()
        .and_then(|a| a.result)
        .unwrap_or_default()
}

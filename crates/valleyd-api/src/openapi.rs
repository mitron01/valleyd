//! `OpenAPI` `3.1.0` specification document for `valleyd-api` v0.1 (`FR-09.1`).

use serde_json::{Value, json};

/// All HTTP endpoints exposed by `valleyd-api` v0.1 (`(path, lowercase_method)`).
///
/// Verified by integration tests to stay in lockstep with both the Axum router and
/// [`openapi_document`].
pub const DOCUMENTED_ENDPOINTS: &[(&str, &str)] = &[
    ("/api/v1/health", "get"),
    ("/api/v1/openapi.json", "get"),
    ("/metrics", "get"),
    ("/api/v1/auth/login", "post"),
    ("/api/v1/auth/logout", "post"),
    ("/api/v1/auth/me", "get"),
    ("/api/v1/status", "get"),
    ("/api/v1/players", "get"),
    ("/api/v1/players/{id}/kick", "post"),
    ("/api/v1/world", "get"),
    ("/api/v1/world/time", "post"),
    ("/api/v1/world/save", "post"),
    ("/api/v1/commands", "post"),
    ("/api/v1/plugins", "get"),
    ("/api/v1/plugins/{id}/reload", "post"),
    ("/api/v1/stream", "get"),
];

/// Builds the canonical `OpenAPI` `3.1.0` JSON specification for `valleyd-api` v0.1.
#[must_use]
pub fn openapi_document() -> Value {
    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "valleyd Control API",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "Isolated non-blocking HTTP REST + WebSocket Control API for the valleyd Stardew Valley 1.6.15 dedicated server engine.",
            "license": {
                "name": "MIT"
            }
        },
        "servers": [
            {
                "url": "http://127.0.0.1:8080",
                "description": "Default loopback Control API bind address"
            }
        ],
        "paths": build_paths(),
        "components": {
            "securitySchemes": {
                "bearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                    "bearerFormat": "valleyd session (`vd_<id>.<secret>`), hashed static (`vt_<id>.<secret>`), or plaintext static token",
                    "description": "Present `Authorization: Bearer <token>`. For browser WebSocket upgrades on `/api/v1/stream`, `Sec-WebSocket-Protocol: valleyd.v1, valleyd.auth.<token>` is also accepted alongside an allowed `Origin`."
                }
            },
            "schemas": build_schemas()
        }
    })
}

fn build_paths() -> Value {
    let mut paths = serde_json::Map::new();
    insert_public_and_auth_paths(&mut paths);
    insert_status_and_player_paths(&mut paths);
    insert_world_and_plugin_paths(&mut paths);
    insert_stream_path(&mut paths);
    Value::Object(paths)
}

fn insert_public_and_auth_paths(paths: &mut serde_json::Map<String, Value>) {
    paths.insert(
        "/api/v1/health".to_owned(),
        json!({
            "get": {
                "summary": "Liveness and control-channel readiness check",
                "operationId": "getHealth",
                "x-valleyd-min-role": "public",
                "responses": {
                    "200": json_response("Server health status", "HealthResponse")
                }
            }
        }),
    );
    paths.insert(
        "/api/v1/openapi.json".to_owned(),
        json!({
            "get": {
                "summary": "OpenAPI 3.1.0 JSON specification",
                "operationId": "getOpenApi",
                "x-valleyd-min-role": "public",
                "responses": {
                    "200": { "description": "OpenAPI 3.1.0 JSON document" },
                    "404": error_response("OpenAPI endpoint disabled in config")
                }
            }
        }),
    );
    paths.insert(
        "/metrics".to_owned(),
        json!({
            "get": {
                "summary": "Prometheus text exposition metrics",
                "operationId": "getMetrics",
                "x-valleyd-min-role": "viewer",
                "security": [{ "bearerAuth": [] }],
                "responses": {
                    "200": {
                        "description": "Prometheus metrics payload",
                        "content": { "text/plain; version=0.0.4; charset=utf-8": { "schema": { "type": "string" } } }
                    },
                    "401": error_response("Missing or invalid Bearer token")
                }
            }
        }),
    );
    paths.insert(
        "/api/v1/auth/login".to_owned(),
        json!({
            "post": {
                "summary": "Authenticate administrator account with Argon2id and issue session Bearer token",
                "operationId": "authLogin",
                "x-valleyd-min-role": "public",
                "requestBody": json_request_body("LoginRequest"),
                "responses": {
                    "200": json_response("Authenticated session issued", "LoginResponse"),
                    "400": error_response("Invalid login payload"),
                    "401": error_response("Invalid credentials"),
                    "413": error_response("Request body exceeded max_body_bytes"),
                    "429": error_response("Login rate limit or active session cap exceeded")
                }
            }
        }),
    );
    paths.insert(
        "/api/v1/auth/logout".to_owned(),
        json!({
            "post": {
                "summary": "Revoke the active dynamic Bearer session token",
                "operationId": "authLogout",
                "x-valleyd-min-role": "viewer",
                "security": [{ "bearerAuth": [] }],
                "responses": {
                    "200": json_response("Logout confirmation", "LogoutResponse"),
                    "401": error_response("Missing or invalid Bearer token")
                }
            }
        }),
    );
    paths.insert(
        "/api/v1/auth/me".to_owned(),
        json!({
            "get": {
                "summary": "Inspect currently authenticated principal and RBAC role",
                "operationId": "authMe",
                "x-valleyd-min-role": "viewer",
                "security": [{ "bearerAuth": [] }],
                "responses": {
                    "200": json_response("Current principal", "PrincipalResponse"),
                    "401": error_response("Missing or invalid Bearer token")
                }
            }
        }),
    );
}

fn insert_status_and_player_paths(paths: &mut serde_json::Map<String, Value>) {
    paths.insert(
        "/api/v1/status".to_owned(),
        json!({
            "get": {
                "summary": "Live server status (TPS, online count, world clock, memory, plugins)",
                "operationId": "getStatus",
                "x-valleyd-min-role": "viewer",
                "security": [{ "bearerAuth": [] }],
                "responses": protected_responses("StatusResponse")
            }
        }),
    );
    paths.insert(
        "/api/v1/players".to_owned(),
        json!({
            "get": {
                "summary": "List online in-world players",
                "operationId": "listPlayers",
                "x-valleyd-min-role": "viewer",
                "security": [{ "bearerAuth": [] }],
                "responses": protected_responses("PlayersResponse")
            }
        }),
    );
    paths.insert(
        "/api/v1/players/{id}/kick".to_owned(),
        json!({
            "post": {
                "summary": "Kick an online player by FarmerId",
                "operationId": "kickPlayer",
                "x-valleyd-min-role": "moderator",
                "security": [{ "bearerAuth": [] }],
                "parameters": [{
                    "name": "id",
                    "in": "path",
                    "required": true,
                    "schema": { "type": "integer", "format": "int64" }
                }],
                "requestBody": json_request_body("KickPlayerRequest"),
                "responses": {
                    "200": json_response("Player kicked", "KickPlayerResponse"),
                    "400": error_response("Invalid kick reason"),
                    "401": error_response("Unauthorized"),
                    "403": error_response("Requires moderator role or higher"),
                    "404": error_response("Online player not found"),
                    "413": error_response("Request body exceeded max_body_bytes"),
                    "503": error_response("Control channel saturated or unavailable"),
                    "504": error_response("Control channel timed out")
                }
            }
        }),
    );
    paths.insert(
        "/api/v1/world".to_owned(),
        json!({
            "get": {
                "summary": "Inspect authoritative world time, day-sync phase, and public locations",
                "operationId": "getWorld",
                "x-valleyd-min-role": "viewer",
                "security": [{ "bearerAuth": [] }],
                "responses": protected_responses("WorldSummaryResponse")
            }
        }),
    );
    paths.insert(
        "/api/v1/world/time".to_owned(),
        json!({
            "post": {
                "summary": "Update in-game timeOfDay and/or manual pause flag",
                "operationId": "setWorldTime",
                "x-valleyd-min-role": "admin",
                "security": [{ "bearerAuth": [] }],
                "requestBody": json_request_body("SetWorldTimeRequest"),
                "responses": {
                    "200": json_response("World clock updated", "SetWorldTimeResponse"),
                    "400": error_response("Invalid timeOfDay or empty payload"),
                    "401": error_response("Unauthorized"),
                    "403": error_response("Requires admin role or higher"),
                    "413": error_response("Request body exceeded max_body_bytes"),
                    "503": error_response("Control channel saturated or unavailable"),
                    "504": error_response("Control channel timed out")
                }
            }
        }),
    );
}

fn insert_world_and_plugin_paths(paths: &mut serde_json::Map<String, Value>) {
    paths.insert(
        "/api/v1/world/save".to_owned(),
        json!({
            "post": {
                "summary": "Trigger a non-blocking world snapshot save",
                "operationId": "saveWorld",
                "x-valleyd-min-role": "admin",
                "security": [{ "bearerAuth": [] }],
                "requestBody": optional_json_request_body("SaveWorldRequest"),
                "responses": {
                    "200": json_response("World save queued or completed", "SaveWorldResponse"),
                    "400": error_response("Invalid save reason"),
                    "401": error_response("Unauthorized"),
                    "403": error_response("Requires admin role or higher"),
                    "413": error_response("Request body exceeded max_body_bytes"),
                    "503": error_response("Control channel saturated or unavailable"),
                    "504": error_response("Control channel timed out")
                }
            }
        }),
    );
    paths.insert(
        "/api/v1/commands".to_owned(),
        json!({
            "post": {
                "summary": "Execute a console/plugin command as CommandSender::ControlApi",
                "operationId": "executeCommand",
                "x-valleyd-min-role": "admin",
                "security": [{ "bearerAuth": [] }],
                "requestBody": json_request_body("ExecuteCommandRequest"),
                "responses": {
                    "200": json_response("Command execution result", "ExecuteCommandResponse"),
                    "400": error_response("Invalid command syntax or unknown command"),
                    "401": error_response("Unauthorized"),
                    "403": error_response("Requires admin role or higher"),
                    "413": error_response("Request body exceeded max_body_bytes"),
                    "503": error_response("Control channel saturated or unavailable"),
                    "504": error_response("Control channel timed out")
                }
            }
        }),
    );
    paths.insert(
        "/api/v1/plugins".to_owned(),
        json!({
            "get": {
                "summary": "List registered plugins, lifecycle states, and isolated error telemetry",
                "operationId": "listPlugins",
                "x-valleyd-min-role": "viewer",
                "security": [{ "bearerAuth": [] }],
                "responses": protected_responses("PluginsResponse")
            }
        }),
    );
    paths.insert(
        "/api/v1/plugins/{id}/reload".to_owned(),
        json!({
            "post": {
                "summary": "Reload a registered plugin by plugin_id",
                "operationId": "reloadPlugin",
                "x-valleyd-min-role": "owner",
                "security": [{ "bearerAuth": [] }],
                "parameters": [{
                    "name": "id",
                    "in": "path",
                    "required": true,
                    "schema": { "type": "string" }
                }],
                "responses": {
                    "200": json_response("Plugin reloaded", "ReloadPluginResponse"),
                    "400": error_response("Invalid plugin_id"),
                    "401": error_response("Unauthorized"),
                    "403": error_response("Requires owner role"),
                    "404": error_response("Plugin not found"),
                    "409": error_response("Plugin cannot be reloaded in its current state"),
                    "503": error_response("Control channel saturated or unavailable"),
                    "504": error_response("Control channel timed out")
                }
            }
        }),
    );
}

fn insert_stream_path(paths: &mut serde_json::Map<String, Value>) {
    paths.insert(
        "/api/v1/stream".to_owned(),
        json!({
            "get": {
                "summary": "WebSocket live stream of logs, chat, player events, metrics, and audit entries",
                "operationId": "streamEvents",
                "x-valleyd-min-role": "viewer",
                "security": [{ "bearerAuth": [] }],
                "parameters": [{
                    "name": "topics",
                    "in": "query",
                    "required": false,
                    "description": "Comma-separated list of topics: logs,chat,players,metrics,audit,system (defaults to all)",
                    "schema": { "type": "string" }
                }],
                "responses": {
                    "101": { "description": "Switching Protocols to WebSocket JSON StreamServerFrame stream" },
                    "400": error_response("Unknown stream topic requested"),
                    "401": error_response("Unauthorized"),
                    "403": error_response("WebSocket Origin not permitted by allowed_origins"),
                    "429": error_response("Maximum concurrent WebSocket connections reached")
                }
            }
        }),
    );
}

fn json_request_body(schema_name: &str) -> Value {
    json!({
        "required": true,
        "content": {
            "application/json": {
                "schema": { "$ref": format!("#/components/schemas/{schema_name}") }
            }
        }
    })
}

fn optional_json_request_body(schema_name: &str) -> Value {
    json!({
        "required": false,
        "content": {
            "application/json": {
                "schema": { "$ref": format!("#/components/schemas/{schema_name}") }
            }
        }
    })
}

fn json_response(description: &str, schema_name: &str) -> Value {
    json!({
        "description": description,
        "content": {
            "application/json": {
                "schema": { "$ref": format!("#/components/schemas/{schema_name}") }
            }
        }
    })
}

fn error_response(description: &str) -> Value {
    json_response(description, "ErrorBody")
}

fn protected_responses(schema_name: &str) -> Value {
    json!({
        "200": json_response("Successful response", schema_name),
        "401": error_response("Unauthorized"),
        "503": error_response("Control channel saturated or unavailable"),
        "504": error_response("Control channel timed out")
    })
}

fn build_schemas() -> Value {
    let mut schemas = serde_json::Map::new();
    insert_core_schemas(&mut schemas);
    insert_status_and_player_schemas(&mut schemas);
    insert_world_schemas(&mut schemas);
    insert_plugin_schemas(&mut schemas);
    insert_stream_schemas(&mut schemas);
    Value::Object(schemas)
}

fn insert_core_schemas(schemas: &mut serde_json::Map<String, Value>) {
    schemas.insert(
        "ErrorBody".to_owned(),
        json!({
            "type": "object",
            "required": ["code", "message"],
            "properties": {
                "code": { "type": "string" },
                "message": { "type": "string" }
            }
        }),
    );
    schemas.insert(
        "Role".to_owned(),
        json!({
            "type": "string",
            "enum": ["viewer", "moderator", "admin", "owner"]
        }),
    );
    schemas.insert(
        "HealthResponse".to_owned(),
        json!({
            "type": "object",
            "required": ["status", "api_version", "engine_version", "target_game_version", "uptime_secs", "control_channel_open"],
            "properties": {
                "status": { "type": "string", "enum": ["ok", "degraded"] },
                "api_version": { "type": "string" },
                "engine_version": { "type": "string" },
                "target_game_version": { "type": "string" },
                "uptime_secs": { "type": "integer", "minimum": 0 },
                "control_channel_open": { "type": "boolean" }
            }
        }),
    );
    schemas.insert(
        "LoginRequest".to_owned(),
        json!({
            "type": "object",
            "required": ["username", "password"],
            "properties": {
                "username": { "type": "string", "minLength": 1, "maxLength": 64 },
                "password": { "type": "string", "minLength": 1, "maxLength": 256 }
            }
        }),
    );
    schemas.insert(
        "PrincipalResponse".to_owned(),
        json!({
            "type": "object",
            "required": ["subject", "role", "auth_kind", "token_id"],
            "properties": {
                "subject": { "type": "string" },
                "role": { "$ref": "#/components/schemas/Role" },
                "auth_kind": { "type": "string", "enum": ["session_token", "static_token"] },
                "token_id": { "type": "string" },
                "expires_at_ms": { "type": ["integer", "null"] }
            }
        }),
    );
    schemas.insert(
        "LoginResponse".to_owned(),
        json!({
            "type": "object",
            "required": ["access_token", "token_type", "expires_at_ms", "principal"],
            "properties": {
                "access_token": { "type": "string" },
                "token_type": { "type": "string" },
                "expires_at_ms": { "type": "integer" },
                "principal": { "$ref": "#/components/schemas/PrincipalResponse" }
            }
        }),
    );
    schemas.insert(
        "LogoutResponse".to_owned(),
        json!({
            "type": "object",
            "required": ["revoked"],
            "properties": { "revoked": { "type": "boolean" } }
        }),
    );
}

fn insert_status_and_player_schemas(schemas: &mut serde_json::Map<String, Value>) {
    schemas.insert(
        "WorldTimeSummary".to_owned(),
        json!({
            "type": "object",
            "required": ["year", "season", "day_of_month", "time_of_day", "formatted_time", "paused", "manually_paused"],
            "properties": {
                "year": { "type": "integer" },
                "season": { "type": "string" },
                "day_of_month": { "type": "integer" },
                "time_of_day": { "type": "integer" },
                "formatted_time": { "type": "string" },
                "paused": { "type": "boolean" },
                "manually_paused": { "type": "boolean" }
            }
        }),
    );
    schemas.insert(
        "StatusResponse".to_owned(),
        json!({
            "type": "object",
            "required": ["tps", "tick_duration", "online_players", "max_players", "lobby_sessions", "world_time", "memory_rss_bytes", "uptime_secs", "plugins_enabled", "plugins_total"],
            "properties": {
                "tps": { "type": "number" },
                "tick_duration": {
                    "type": "object",
                    "required": ["p50_ms", "p95_ms", "p99_ms"],
                    "properties": {
                        "p50_ms": { "type": "number" },
                        "p95_ms": { "type": "number" },
                        "p99_ms": { "type": "number" }
                    }
                },
                "online_players": { "type": "integer" },
                "max_players": { "type": "integer" },
                "lobby_sessions": { "type": "integer" },
                "world_time": { "$ref": "#/components/schemas/WorldTimeSummary" },
                "memory_rss_bytes": { "type": "integer" },
                "uptime_secs": { "type": "integer" },
                "plugins_enabled": { "type": "integer" },
                "plugins_total": { "type": "integer" }
            }
        }),
    );
    schemas.insert(
        "PlayerSummary".to_owned(),
        json!({
            "type": "object",
            "required": ["session_id", "farmer_id", "name", "location_id", "tile_x", "tile_y", "is_smapi", "mods_count", "joined_at_ms"],
            "properties": {
                "session_id": { "type": "integer", "minimum": 0 },
                "farmer_id": { "type": "integer", "format": "int64" },
                "name": { "type": "string" },
                "location_id": { "type": "string" },
                "tile_x": { "type": "integer" },
                "tile_y": { "type": "integer" },
                "is_smapi": { "type": "boolean" },
                "mods_count": { "type": "integer", "minimum": 0 },
                "joined_at_ms": { "type": "integer", "minimum": 0 }
            }
        }),
    );
    schemas.insert(
        "PlayersResponse".to_owned(),
        json!({
            "type": "object",
            "required": ["players", "total", "max_players"],
            "properties": {
                "players": { "type": "array", "items": { "$ref": "#/components/schemas/PlayerSummary" } },
                "total": { "type": "integer" },
                "max_players": { "type": "integer" }
            }
        }),
    );
    schemas.insert(
        "KickPlayerRequest".to_owned(),
        json!({
            "type": "object",
            "properties": { "reason": { "type": ["string", "null"], "maxLength": 256 } }
        }),
    );
    schemas.insert(
        "KickPlayerResponse".to_owned(),
        json!({
            "type": "object",
            "required": ["farmer_id", "session_id", "name", "reason"],
            "properties": {
                "farmer_id": { "type": "integer" },
                "session_id": { "type": "integer" },
                "name": { "type": "string" },
                "reason": { "type": "string" }
            }
        }),
    );
}

fn insert_world_schemas(schemas: &mut serde_json::Map<String, Value>) {
    schemas.insert(
        "LocationSummary".to_owned(),
        json!({
            "type": "object",
            "required": ["location_id", "kind", "is_outdoors", "is_structure", "player_count"],
            "properties": {
                "location_id": { "type": "string" },
                "kind": { "type": "string", "enum": ["persistent", "interior_instance"] },
                "is_outdoors": { "type": "boolean" },
                "is_structure": { "type": "boolean" },
                "player_count": { "type": "integer", "minimum": 0 },
                "template_id": { "type": ["string", "null"] },
                "owner_farmer_id": { "type": ["integer", "null"], "format": "int64" }
            }
        }),
    );
    schemas.insert(
        "WorldSummaryResponse".to_owned(),
        json!({
            "type": "object",
            "required": ["world_id", "server_name", "time", "ten_minute_tick_ms", "day_sync_phase", "state_revision", "world_now_ms", "locations"],
            "properties": {
                "world_id": { "type": "string" },
                "server_name": { "type": "string" },
                "time": { "$ref": "#/components/schemas/WorldTimeSummary" },
                "ten_minute_tick_ms": { "type": "integer" },
                "day_sync_phase": { "type": "string" },
                "state_revision": { "type": "integer" },
                "world_now_ms": { "type": "integer" },
                "locations": { "type": "array", "items": { "$ref": "#/components/schemas/LocationSummary" } }
            }
        }),
    );
    schemas.insert(
        "SetWorldTimeRequest".to_owned(),
        json!({
            "type": "object",
            "properties": {
                "time_of_day": { "type": ["integer", "null"], "minimum": 600, "maximum": 2600 },
                "paused": { "type": ["boolean", "null"] }
            }
        }),
    );
    schemas.insert(
        "SetWorldTimeResponse".to_owned(),
        json!({
            "type": "object",
            "required": ["time"],
            "properties": { "time": { "$ref": "#/components/schemas/WorldTimeSummary" } }
        }),
    );
    schemas.insert(
        "SaveWorldRequest".to_owned(),
        json!({
            "type": "object",
            "properties": { "reason": { "type": ["string", "null"], "maxLength": 128 } }
        }),
    );
    schemas.insert(
        "SaveWorldResponse".to_owned(),
        json!({
            "type": "object",
            "required": ["status", "world_id", "state_revision", "captured_at_ms"],
            "properties": {
                "status": { "type": "string", "enum": ["queued", "completed"] },
                "world_id": { "type": "string" },
                "state_revision": { "type": "integer" },
                "captured_at_ms": { "type": "integer" }
            }
        }),
    );
    schemas.insert(
        "ExecuteCommandRequest".to_owned(),
        json!({
            "type": "object",
            "required": ["command"],
            "properties": { "command": { "type": "string", "minLength": 1, "maxLength": 1024 } }
        }),
    );
    schemas.insert(
        "ExecuteCommandResponse".to_owned(),
        json!({
            "type": "object",
            "required": ["handled", "messages", "effects_applied"],
            "properties": {
                "handled": { "type": "boolean" },
                "messages": { "type": "array", "items": { "type": "string" } },
                "effects_applied": { "type": "integer" }
            }
        }),
    );
}

fn insert_plugin_schemas(schemas: &mut serde_json::Map<String, Value>) {
    schemas.insert(
        "PluginState".to_owned(),
        json!({
            "type": "string",
            "enum": ["registered", "loaded", "enabled", "disabled", "failed"]
        }),
    );
    schemas.insert(
        "PluginTelemetrySummary".to_owned(),
        json!({
            "type": "object",
            "required": ["event_errors", "command_errors", "scheduler_errors", "channel_errors", "lifecycle_errors", "monitor_violations"],
            "properties": {
                "event_errors": { "type": "integer", "minimum": 0 },
                "command_errors": { "type": "integer", "minimum": 0 },
                "scheduler_errors": { "type": "integer", "minimum": 0 },
                "channel_errors": { "type": "integer", "minimum": 0 },
                "lifecycle_errors": { "type": "integer", "minimum": 0 },
                "monitor_violations": { "type": "integer", "minimum": 0 }
            }
        }),
    );
    schemas.insert(
        "PluginSummary".to_owned(),
        json!({
            "type": "object",
            "required": ["id", "version", "api_version", "state", "description", "authors", "dependencies", "telemetry"],
            "properties": {
                "id": { "type": "string" },
                "version": { "type": "string" },
                "api_version": { "type": "string" },
                "state": { "$ref": "#/components/schemas/PluginState" },
                "description": { "type": "string" },
                "authors": { "type": "array", "items": { "type": "string" } },
                "dependencies": { "type": "array", "items": { "type": "string" } },
                "telemetry": { "$ref": "#/components/schemas/PluginTelemetrySummary" }
            }
        }),
    );
    schemas.insert(
        "PluginsResponse".to_owned(),
        json!({
            "type": "object",
            "required": ["plugins", "enabled", "total"],
            "properties": {
                "plugins": { "type": "array", "items": { "$ref": "#/components/schemas/PluginSummary" } },
                "enabled": { "type": "integer" },
                "total": { "type": "integer" }
            }
        }),
    );
    schemas.insert(
        "ReloadPluginResponse".to_owned(),
        json!({
            "type": "object",
            "required": ["plugin_id", "state"],
            "properties": {
                "plugin_id": { "type": "string" },
                "state": { "$ref": "#/components/schemas/PluginState" }
            }
        }),
    );
}

fn insert_stream_schemas(schemas: &mut serde_json::Map<String, Value>) {
    schemas.insert(
        "StreamTopic".to_owned(),
        json!({
            "type": "string",
            "enum": ["logs", "chat", "players", "metrics", "audit", "system"]
        }),
    );
    schemas.insert(
        "StreamEvent".to_owned(),
        json!({
            "type": "object",
            "required": ["type", "timestamp_ms"],
            "properties": {
                "type": {
                    "type": "string",
                    "enum": ["log", "chat", "player_join", "player_leave", "player_kick", "metrics", "audit", "system"]
                },
                "timestamp_ms": { "type": "integer", "minimum": 0 },
                "level": { "type": "string" },
                "target": { "type": "string" },
                "message": { "type": "string" },
                "farmer_id": { "type": ["integer", "null"], "format": "int64" },
                "sender": { "type": "string" },
                "session_id": { "type": "integer", "minimum": 0 },
                "name": { "type": "string" },
                "location_id": { "type": "string" },
                "actor": { "type": "string" },
                "reason": { "type": "string" },
                "tps": { "type": "number" },
                "tick_p99_ms": { "type": "number" },
                "online_players": { "type": "integer", "minimum": 0 },
                "memory_rss_bytes": { "type": "integer", "minimum": 0 },
                "action": { "type": "string" },
                "outcome": { "type": "string" },
                "kind": { "type": "string" },
                "detail": { "type": "string" }
            }
        }),
    );
    schemas.insert(
        "StreamServerFrame".to_owned(),
        json!({
            "type": "object",
            "required": ["frame"],
            "properties": {
                "frame": { "type": "string", "enum": ["subscribed", "event", "lagged"] },
                "topics": { "type": "array", "items": { "$ref": "#/components/schemas/StreamTopic" } },
                "event": { "$ref": "#/components/schemas/StreamEvent" },
                "skipped": { "type": "integer", "minimum": 0 }
            }
        }),
    );
}

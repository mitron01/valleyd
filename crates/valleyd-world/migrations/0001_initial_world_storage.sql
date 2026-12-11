-- valleyd-world storage schema v1 (SQLite + PostgreSQL parity)
-- Covers worlds, persistent locations & dynamic interior instances, durable player profiles,
-- and forward-compatible plugin_kv / entity_pdc tables for M4.1.

CREATE TABLE IF NOT EXISTS worlds (
    world_id TEXT PRIMARY KEY NOT NULL,
    schema_version INTEGER NOT NULL,
    world_name TEXT NOT NULL,
    protocol_version TEXT NOT NULL,
    unique_id_for_this_game BIGINT NOT NULL,
    spawn_location TEXT NOT NULL,
    sim_now_ms BIGINT NOT NULL,
    day_epoch BIGINT NOT NULL,
    next_location_generation BIGINT NOT NULL,
    next_instance_seq BIGINT NOT NULL,
    next_slot_id BIGINT NOT NULL,
    snapshot_seq BIGINT NOT NULL,
    year INTEGER NOT NULL,
    season TEXT NOT NULL,
    day_of_month INTEGER NOT NULL,
    time_of_day INTEGER NOT NULL,
    is_raining BOOLEAN NOT NULL,
    next_day_is_raining BOOLEAN NOT NULL,
    clock_manual_paused BOOLEAN NOT NULL,
    clock_accumulated_ms BIGINT NOT NULL,
    clock_ten_minute_tick_ms BIGINT NOT NULL,
    clock_auto_pause_when_empty BOOLEAN NOT NULL,
    use_separate_wallets BOOLEAN NOT NULL,
    shared_money INTEGER NOT NULL,
    source_kind TEXT NOT NULL DEFAULT 'runtime',
    metadata_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS world_locations (
    world_id TEXT NOT NULL REFERENCES worlds(world_id) ON DELETE CASCADE,
    location_id TEXT NOT NULL,
    is_outdoors BOOLEAN NOT NULL DEFAULT FALSE,
    is_structure BOOLEAN NOT NULL,
    location_kind TEXT NOT NULL,
    template_id TEXT,
    instance_seq BIGINT,
    owner_farmer_id BIGINT,
    auto_cleanup_when_empty BOOLEAN NOT NULL DEFAULT FALSE,
    generation BIGINT NOT NULL,
    revision BIGINT NOT NULL,
    message_count BIGINT NOT NULL,
    root_xml TEXT NOT NULL,
    root_clock_tick INTEGER,
    field_values_json TEXT NOT NULL,
    PRIMARY KEY (world_id, location_id)
);

CREATE INDEX IF NOT EXISTS idx_world_locations_template
    ON world_locations (world_id, template_id);

CREATE TABLE IF NOT EXISTS world_players (
    world_id TEXT NOT NULL REFERENCES worlds(world_id) ON DELETE CASCADE,
    farmer_id BIGINT NOT NULL,
    name TEXT NOT NULL,
    location_id TEXT NOT NULL,
    location_generation BIGINT,
    tile_x INTEGER NOT NULL,
    tile_y INTEGER NOT NULL,
    position_x DOUBLE PRECISION NOT NULL,
    position_y DOUBLE PRECISION NOT NULL,
    position_paused BOOLEAN NOT NULL,
    facing INTEGER NOT NULL,
    health INTEGER NOT NULL,
    max_health INTEGER NOT NULL,
    max_stamina INTEGER NOT NULL,
    max_items INTEGER NOT NULL,
    is_sitting BOOLEAN NOT NULL,
    revision BIGINT NOT NULL,
    field_values_json TEXT NOT NULL,
    profile_xml TEXT,
    PRIMARY KEY (world_id, farmer_id)
);

CREATE INDEX IF NOT EXISTS idx_world_players_location
    ON world_players (world_id, location_id);

CREATE TABLE IF NOT EXISTS plugin_kv (
    world_id TEXT NOT NULL REFERENCES worlds(world_id) ON DELETE CASCADE,
    plugin_id TEXT NOT NULL,
    storage_key TEXT NOT NULL,
    value_json TEXT NOT NULL,
    updated_seq BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (world_id, plugin_id, storage_key)
);

CREATE TABLE IF NOT EXISTS entity_pdc (
    world_id TEXT NOT NULL REFERENCES worlds(world_id) ON DELETE CASCADE,
    target_kind TEXT NOT NULL,
    target_id TEXT NOT NULL,
    namespace TEXT NOT NULL,
    data_key TEXT NOT NULL,
    value_json TEXT NOT NULL,
    PRIMARY KEY (world_id, target_kind, target_id, namespace, data_key)
);

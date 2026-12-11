//! Custom SMAPI messaging channels (`CustomChannelRegistry`) over
//! `sdv_protocol::smapi::SmapiModMessage (254)` (`FR-08.1`).

use std::collections::{BTreeMap, BTreeSet};

use bytes::Bytes;
use sdv_protocol::envelope::OutgoingMessage;
use sdv_protocol::smapi::{SmapiModMessage, SmapiModMessageCodec};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use valleyd_world::{FarmerId, LocationId, SessionId};

use crate::error::PluginError;

/// Maximum UTF-8 byte length of a SMAPI `mod_id` or `message_type` channel identifier.
pub const MAX_CHANNEL_ID_BYTES: usize = 128;

/// Sender identity delivered to plugins handling an inbound SMAPI channel message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelSender {
    /// Transport session identifier.
    pub session_id: SessionId,
    /// Verified originating `FarmerId`.
    pub farmer_id: FarmerId,
    /// Sender's current authoritative location.
    pub location: LocationId,
}

/// WIT-friendly, serializable custom channel message backed by SMAPI `ModMessage (254)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelMessage {
    /// Originating SMAPI mod identifier (e.g. `"Author.ProximityVoice"`).
    pub from_mod_id: String,
    /// Channel / message type identifier (e.g. `"VoiceHandshake"`).
    pub message_type: String,
    /// Optional target mod identifiers (empty broadcasts to all listening mods).
    pub to_mod_ids: Vec<String>,
    /// Optional target farmer IDs (empty broadcasts to all online SMAPI players).
    pub to_player_ids: Vec<FarmerId>,
    /// Lossless payload bytes (typically UTF-8 JSON).
    pub payload: Vec<u8>,
}

impl ChannelMessage {
    /// Creates a raw [`ChannelMessage`] with arbitrary payload bytes.
    #[must_use]
    pub fn new(
        from_mod_id: impl Into<String>,
        message_type: impl Into<String>,
        payload: impl Into<Vec<u8>>,
    ) -> Self {
        Self {
            from_mod_id: from_mod_id.into(),
            message_type: message_type.into(),
            to_mod_ids: Vec::new(),
            to_player_ids: Vec::new(),
            payload: payload.into(),
        }
    }

    /// Creates a JSON-encoded [`ChannelMessage`] from a [`serde_json::Value`].
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::ChannelPayload`] if JSON serialization fails.
    pub fn from_json(
        from_mod_id: impl Into<String>,
        message_type: impl Into<String>,
        value: &Value,
    ) -> Result<Self, PluginError> {
        let payload = serde_json::to_vec(value)
            .map_err(|err| PluginError::ChannelPayload(err.to_string()))?;
        Ok(Self::new(from_mod_id, message_type, payload))
    }

    /// Creates a JSON-encoded [`ChannelMessage`] from any [`Serialize`] type.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::ChannelPayload`] if JSON serialization fails.
    pub fn from_typed<T: Serialize>(
        from_mod_id: impl Into<String>,
        message_type: impl Into<String>,
        value: &T,
    ) -> Result<Self, PluginError> {
        let payload = serde_json::to_vec(value)
            .map_err(|err| PluginError::ChannelPayload(err.to_string()))?;
        Ok(Self::new(from_mod_id, message_type, payload))
    }

    /// Restricts target SMAPI mods.
    #[must_use]
    pub fn with_to_mods(mut self, mod_ids: Vec<String>) -> Self {
        self.to_mod_ids = mod_ids;
        self
    }

    /// Restricts target online SMAPI players.
    #[must_use]
    pub fn with_to_players(mut self, player_ids: Vec<FarmerId>) -> Self {
        self.to_player_ids = player_ids;
        self
    }

    /// Decodes [`Self::payload`] as a [`serde_json::Value`].
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::ChannelPayload`] if the payload is not valid JSON.
    pub fn payload_as_json(&self) -> Result<Value, PluginError> {
        serde_json::from_slice(&self.payload)
            .map_err(|err| PluginError::ChannelPayload(err.to_string()))
    }

    /// Decodes [`Self::payload`] into a strongly typed [`DeserializeOwned`] struct.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::ChannelPayload`] if JSON deserialization fails.
    pub fn payload_as_typed<T: DeserializeOwned>(&self) -> Result<T, PluginError> {
        serde_json::from_slice(&self.payload)
            .map_err(|err| PluginError::ChannelPayload(err.to_string()))
    }

    /// Converts this [`ChannelMessage`] into a protocol-level [`SmapiModMessage`].
    #[must_use]
    pub fn to_smapi_message(&self) -> SmapiModMessage {
        SmapiModMessage {
            from_mod_id: self.from_mod_id.clone(),
            message_type: self.message_type.clone(),
            to_mod_ids: self.to_mod_ids.clone(),
            to_player_ids: self.to_player_ids.iter().map(|f| f.0).collect(),
            data: Bytes::copy_from_slice(&self.payload),
        }
    }

    /// Converts a protocol-level [`SmapiModMessage`] into a [`ChannelMessage`].
    #[must_use]
    pub fn from_smapi_message(msg: &SmapiModMessage) -> Self {
        Self {
            from_mod_id: msg.from_mod_id.clone(),
            message_type: msg.message_type.clone(),
            to_mod_ids: msg.to_mod_ids.clone(),
            to_player_ids: msg.to_player_ids.iter().copied().map(FarmerId).collect(),
            payload: msg.data.to_vec(),
        }
    }

    /// Encodes this [`ChannelMessage`] into a wire [`OutgoingMessage`] (`254`) via `codec`.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::ChannelPayload`] if wire limits are exceeded.
    pub fn encode_envelope<C: SmapiModMessageCodec>(
        &self,
        codec: &C,
        source_farmer_id: FarmerId,
    ) -> Result<OutgoingMessage, PluginError> {
        codec
            .encode_envelope(source_farmer_id.0, &self.to_smapi_message())
            .map_err(|err| PluginError::ChannelPayload(err.to_string()))
    }
}

/// Subscription filter targeting a SMAPI `mod_id` and optional `message_type`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ChannelSubscription {
    /// Target SMAPI mod identifier (matched ASCII case-insensitively).
    pub mod_id: String,
    /// Optional specific message type (`None` matches every message type for `mod_id`).
    pub message_type: Option<String>,
}

impl ChannelSubscription {
    /// Subscribes to exact `(mod_id, message_type)` messages.
    #[must_use]
    pub fn exact(mod_id: impl Into<String>, message_type: impl Into<String>) -> Self {
        Self {
            mod_id: mod_id.into(),
            message_type: Some(message_type.into()),
        }
    }

    /// Subscribes to all message types associated with `mod_id`.
    #[must_use]
    pub fn all_for_mod(mod_id: impl Into<String>) -> Self {
        Self {
            mod_id: mod_id.into(),
            message_type: None,
        }
    }

    fn normalized_key(&self) -> Result<(String, Option<String>), PluginError> {
        validate_channel_part("mod_id", &self.mod_id)?;
        let normalized_mod = self.mod_id.to_ascii_lowercase();
        let normalized_type = match &self.message_type {
            Some(msg_type) => {
                validate_channel_part("message_type", msg_type)?;
                Some(msg_type.clone())
            }
            None => None,
        };
        Ok((normalized_mod, normalized_type))
    }
}

fn validate_channel_part(kind: &str, value: &str) -> Result<(), PluginError> {
    if value.trim().is_empty()
        || value.trim() != value
        || value.len() > MAX_CHANNEL_ID_BYTES
        || value.chars().any(char::is_control)
    {
        return Err(PluginError::ChannelRegistration {
            reason: format!(
                "{kind} must be 1..={MAX_CHANNEL_ID_BYTES} trimmed bytes without control characters"
            ),
        });
    }
    Ok(())
}

/// Registry mapping `(mod_id, message_type)` subscriptions to plugins (`FR-08.1`).
#[derive(Debug, Clone, Default)]
pub struct CustomChannelRegistry {
    /// Keyed by `(lowercase_mod_id, Option<message_type>)` -> ordered set of `plugin_id`s.
    subscriptions: BTreeMap<(String, Option<String>), BTreeSet<String>>,
    /// Reverse index for `O(k)` cleanup on `on_disable`.
    by_plugin: BTreeMap<String, BTreeSet<(String, Option<String>)>>,
}

impl CustomChannelRegistry {
    /// Creates an empty [`CustomChannelRegistry`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Subscribes `plugin_id` to `subscription`.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::ChannelRegistration`] if `mod_id` or `message_type` is invalid.
    pub fn subscribe(
        &mut self,
        plugin_id: &str,
        subscription: ChannelSubscription,
    ) -> Result<(), PluginError> {
        let key = subscription.normalized_key()?;
        self.subscriptions
            .entry(key.clone())
            .or_default()
            .insert(plugin_id.to_owned());
        self.by_plugin
            .entry(plugin_id.to_owned())
            .or_default()
            .insert(key);
        Ok(())
    }

    /// Returns `true` if `plugin_id` is already subscribed to `subscription`.
    #[must_use]
    pub fn contains(&self, plugin_id: &str, subscription: &ChannelSubscription) -> bool {
        let Ok(key) = subscription.normalized_key() else {
            return false;
        };
        self.by_plugin
            .get(plugin_id)
            .is_some_and(|keys| keys.contains(&key))
    }

    /// Removes a single channel subscription registered by `plugin_id`.
    pub fn unsubscribe_single(
        &mut self,
        plugin_id: &str,
        subscription: &ChannelSubscription,
    ) -> bool {
        let Ok(key) = subscription.normalized_key() else {
            return false;
        };
        let removed_from_plugin = if let Some(keys) = self.by_plugin.get_mut(plugin_id) {
            let had = keys.remove(&key);
            if keys.is_empty() {
                self.by_plugin.remove(plugin_id);
            }
            had
        } else {
            false
        };
        if !removed_from_plugin {
            return false;
        }
        if let Some(plugins) = self.subscriptions.get_mut(&key) {
            plugins.remove(plugin_id);
            if plugins.is_empty() {
                self.subscriptions.remove(&key);
            }
        }
        true
    }

    /// Removes all channel subscriptions registered by `plugin_id`.
    pub fn unsubscribe_plugin(&mut self, plugin_id: &str) -> usize {
        let Some(keys) = self.by_plugin.remove(plugin_id) else {
            return 0;
        };
        let mut removed = 0usize;
        for key in keys {
            if let Some(plugins) = self.subscriptions.get_mut(&key)
                && plugins.remove(plugin_id)
            {
                removed = removed.saturating_add(1);
                if plugins.is_empty() {
                    self.subscriptions.remove(&key);
                }
            }
        }
        removed
    }

    /// Returns the deterministic, deduplicated list of `plugin_id`s subscribed to `message`.
    ///
    /// When `message.to_mod_ids` is non-empty, only subscriptions matching those explicit target
    /// mod IDs (ASCII case-insensitive) receive the message; when `message.to_mod_ids` is empty
    /// (mod-broadcast), matching uses `message.from_mod_id`. In both cases `message.message_type`
    /// matches either an exact subscription or a mod-wide wildcard (`message_type == None`).
    #[must_use]
    pub fn matching_plugins(&self, message: &ChannelMessage) -> Vec<String> {
        let mut candidate_mods = BTreeSet::new();
        if message.to_mod_ids.is_empty() {
            candidate_mods.insert(message.from_mod_id.to_ascii_lowercase());
        } else {
            for target_mod in &message.to_mod_ids {
                candidate_mods.insert(target_mod.to_ascii_lowercase());
            }
        }

        let mut matched = BTreeSet::new();
        for mod_key in candidate_mods {
            if let Some(exact_plugins) = self
                .subscriptions
                .get(&(mod_key.clone(), Some(message.message_type.clone())))
            {
                matched.extend(exact_plugins.iter().cloned());
            }
            if let Some(wild_plugins) = self.subscriptions.get(&(mod_key, None)) {
                matched.extend(wild_plugins.iter().cloned());
            }
        }
        matched.into_iter().collect()
    }

    /// Returns the total number of active `(plugin_id, subscription)` registrations.
    #[must_use]
    pub fn subscription_count(&self) -> usize {
        self.by_plugin.values().map(BTreeSet::len).sum()
    }
}

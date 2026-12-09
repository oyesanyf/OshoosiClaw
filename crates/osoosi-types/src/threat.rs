//! Threat intelligence types: CVE (NVD) and KEV (CISA).
//!
//! Used for active threat detection and automated patching/tarpitting.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Recommended autonomous response action.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Default)]
pub enum ResponseAction {
    /// Log and alert only
    #[default]
    Alert,
    /// Materialize fake data (Honey-traps)
    Deception,
    /// Throttle CPU/Memory access
    Tarpit,
    /// Both deception and throttling
    GhostTarpit,
    /// Kill process and network
    Isolate,
    /// Deep memory scan (Windows only)
    MemoryScan,
    /// Rollback registry persistence
    RegistryRepair,
}

/// State of an autonomous action (Human-in-the-loop).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "lowercase")]
pub enum ActionState {
    #[default]
    Pending,
    Approved,
    Rejected,
    Executed,
    Failed,
}

impl std::str::FromStr for ResponseAction {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "alert" => Ok(ResponseAction::Alert),
            "deception" | "ghost" => Ok(ResponseAction::Deception),
            "tarpit" => Ok(ResponseAction::Tarpit),
            "ghosttarpit" | "ghost_tarpit" => Ok(ResponseAction::GhostTarpit),
            "isolate" | "kill" => Ok(ResponseAction::Isolate),
            "memoryscan" | "memory_scan" => Ok(ResponseAction::MemoryScan),
            "registryrepair" | "registry_repair" => Ok(ResponseAction::RegistryRepair),
            _ => Err(()),
        }
    }
}

/// CVE (Common Vulnerabilities and Exposures) from NVD.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Cve {
    pub cve_id: String,
    pub description: String,
    pub cvssv3_score: Option<f32>,
    pub published_date: DateTime<Utc>,
}

/// CISA KEV (Known Exploited Vulnerabilities) entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Kev {
    pub cve_id: String,
    pub vendor_project: String,
    pub product: String,
    pub vulnerability_name: String,
    pub date_added: DateTime<Utc>,
    pub required_action: String,
    pub due_date: DateTime<Utc>,
    pub known_exploited: bool,
    /// Version ranges for NVD-sourced vulnerabilities
    #[serde(default)]
    pub version_start_including: Option<String>,
    #[serde(default)]
    pub version_end_excluding: Option<String>,
}

/// NIST NSRL (National Software Reference Library) record.
/// Used for 'Known Good' file identification (allowlisting).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NsrlRecord {
    pub sha1: String,
    pub md5: Option<String>,
    pub sha256: Option<String>,
    pub file_name: String,
    pub file_size: u64,
    pub product_code: Option<String>,
    pub os_code: Option<String>,
}

/// Zero Day Defense: Autonomous response to trending deep-web vulnerabilities.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZeroDayDefense {
    pub cve_id: String,
    pub title: String,
    pub description: String,
    pub severity: f32,                    // 0.0 - 1.0
    pub learned_rule: String,             // YARA or Sigma rule content
    pub software_target: String,          // e.g. "nginx", "openssl"
    pub software_version: Option<String>, // e.g. "3.14"
    pub date_learned: DateTime<Utc>,
}

/// Malware sample for distributed classifier training (EMBER-style).
/// Shared across mesh for continuous learning. Features can be EMBER (2351) or legacy (54).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MalwareSample {
    /// Source host (peer_id or node identifier).
    pub source_node: String,
    /// File hash (SHA256 or Blake3) for deduplication.
    pub file_hash: String,
    /// Label: 0 = malware, 1 = legitimate.
    pub label: u8,
    /// Feature vector. EMBER v2: 2351 floats; legacy: 54 floats.
    pub features: Vec<f64>,
    /// Feature version: "ember_v2" | "legacy".
    #[serde(default = "default_feature_version")]
    pub feature_version: String,
    /// Timestamp when sample was created.
    pub timestamp: DateTime<Utc>,
}

fn default_feature_version() -> String {
    "legacy".to_string()
}

/// In-memory forensic result from HollowsHunter.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HollowsHunterResult {
    pub pid: u32,
    pub implants_detected: u64,
    pub replaced_modules: u64,
    pub shellcode_detected: u64,
    pub hooks_detected: u64,
    pub details: Vec<String>,
    pub success: bool,
}

/// Global Intelligence broadcast for mesh-wide "Gossip Sleuthing".
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GlobalIntelligence {
    pub source_url: String,
    pub summary: String,
    pub priority: f32, // 0.0 to 1.0
    pub defense: Option<ZeroDayDefense>,
    pub timestamp: DateTime<Utc>,
    pub source_node: String,
    /// Cryptographic proof that this intelligence is part of the sender's audit trail.
    #[serde(default)]
    pub merkle_proof: Option<crate::trust::MerkleProof>,
    /// Privacy budget (epsilon) used for differential privacy noise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub epsilon: Option<f32>,
}

impl GlobalIntelligence {
    pub fn is_critical(&self) -> bool {
        self.priority >= 0.8
    }
}

/// Federated Model Delta: Gossip-based shared feature weights (Privacy Preserving).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FederatedModelDelta {
    pub source_node: String,
    pub features: std::collections::HashMap<String, f32>,
    pub epsilon: f32, // DP noise level used
    pub timestamp: DateTime<Utc>,
}

impl FederatedModelDelta {
    /// Creates a differentially private trajectory delta update for mesh gossip.
    pub fn new_trajectory_update(
        source_node: impl Into<String>,
        pattern_name: &str,
        delta_weight: f32,
        epsilon: f32,
    ) -> Self {
        let mut features = std::collections::HashMap::new();
        features.insert(format!("agentic_trajectory:{}", pattern_name), delta_weight);
        Self {
            source_node: source_node.into(),
            features,
            epsilon,
            timestamp: Utc::now(),
        }
    }
}

/// A "Threat Signature" for P2P gossip.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ThreatSignature {
    pub id: String,
    pub cve_id: Option<String>,
    pub hash_blake3: Option<String>,
    pub process_name: Option<String>,
    pub parent_process: Option<String>,
    pub version: Option<String>,
    pub confidence: f32, // 0.0 - 1.0
    pub detector_count: u32,
    pub detected_at: DateTime<Utc>,
    pub source_node: String,
    pub signature: Option<String>,
    pub public_key: Option<String>,
    pub merkle_proof: Option<crate::trust::MerkleProof>,
    pub recommended_action: ResponseAction,
    /// Human-readable explanation of why this was flagged (explainable AI).
    #[serde(default)]
    pub reason: Option<String>,
    /// Predicted next attack step if not remediated (predictive remediation).
    #[serde(default)]
    pub predicted_next: Option<String>,
    /// Privacy budget (epsilon) spent on this signature (Differential Privacy).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub epsilon: Option<f32>,
    /// Whether this action requires manual human approval before execution.
    #[serde(default)]
    pub require_approval: bool,
    /// Current state of the recommended action.
    #[serde(default)]
    pub action_state: ActionState,
    /// Whether the originating binary is digitally signed.
    #[serde(default)]
    pub is_signed: bool,
    /// MITRE ATT&CK Tactic ID (e.g. "TA0002" or "Execution")
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mitre_tactic: Option<String>,
    /// MITRE ATT&CK Technique ID (e.g. "T1059.001")
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mitre_technique: Option<String>,
    /// MITRE ATT&CK Technique Name (e.g. "Command and Scripting Interpreter: PowerShell")
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mitre_technique_name: Option<String>,
}

impl ThreatSignature {
    pub fn new(source_node: String) -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            cve_id: None,
            hash_blake3: None,
            process_name: None,
            parent_process: None,
            version: None,
            confidence: 0.0,
            detector_count: 0,
            detected_at: Utc::now(),
            source_node,
            signature: None,
            public_key: None,
            merkle_proof: None,
            recommended_action: ResponseAction::Alert,
            reason: None,
            predicted_next: None,
            epsilon: None,
            require_approval: false,
            action_state: ActionState::Pending,
            is_signed: false,
            mitre_tactic: None,
            mitre_technique: None,
            mitre_technique_name: None,
        }
    }

    /// Append a reason (explainable AI). Chains multiple reasons.
    pub fn add_reason(&mut self, r: impl AsRef<str>) {
        let r = r.as_ref().trim();
        if r.is_empty() {
            return;
        }
        self.reason = Some(match &self.reason {
            Some(existing) => format!("{}; {}", existing, r),
            None => r.to_string(),
        });
    }

    /// Set predicted next attack step.
    pub fn set_predicted_next(&mut self, next: impl Into<String>) {
        self.predicted_next = Some(next.into());
    }

    /// Sign the threat signature using a private key.
    pub fn sign(&mut self, signing_key: &ed25519_dalek::SigningKey) -> anyhow::Result<()> {
        use ed25519_dalek::Signer;

        self.public_key = Some(hex::encode(signing_key.verifying_key().to_bytes()));
        let data = self.to_signing_bytes()?;
        let signature = signing_key.sign(&data);

        self.signature = Some(hex::encode(signature.to_bytes()));

        Ok(())
    }

    /// Verify the threat signature using its embedded public key and signature.
    pub fn verify(&self) -> bool {
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};

        let (sig_hex, pk_hex) = match (&self.signature, &self.public_key) {
            (Some(s), Some(p)) => (s, p),
            _ => return false,
        };

        let sig_bytes = match hex::decode(sig_hex) {
            Ok(b) => b,
            Err(_) => return false,
        };
        let pk_bytes = match hex::decode(pk_hex) {
            Ok(b) => b,
            Err(_) => return false,
        };

        let signature: Signature = match Signature::try_from(sig_bytes.as_slice()) {
            Ok(s) => s,
            Err(_) => return false,
        };
        let public_key: VerifyingKey = match VerifyingKey::try_from(pk_bytes.as_slice()) {
            Ok(p) => p,
            Err(_) => return false,
        };

        let data = match self.to_signing_bytes() {
            Ok(d) => d,
            Err(_) => return false,
        };

        public_key.verify(&data, &signature).is_ok()
    }

    fn to_signing_bytes(&self) -> anyhow::Result<Vec<u8>> {
        // Sign the core data except the signature and public key themselves
        let mut clone = self.clone();
        clone.signature = None;
        clone.public_key = None;
        Ok(serde_json::to_vec(&clone)?)
    }
}

/// OTX (Open Threat Exchange) indicator.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OtxIndicator {
    pub indicator_type: String,
    pub value: String,
    pub source: String,
}

/// A live gossip mesh feed item representing inbound or outbound peer intelligence.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GossipFeedItem {
    pub id: String,
    pub event_type: String,
    pub timestamp: String,
    pub summary: String,
    pub source_node: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mitre_technique: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mitre_technique_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mitre_tactic: Option<String>,
    pub confidence: f32,
    pub severity: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash_blake3: Option<String>,
    pub is_threat: bool,
}

impl GossipFeedItem {
    pub fn from_threat(sig: &ThreatSignature, event_type: &str) -> Self {
        let action_str = match sig.recommended_action {
            ResponseAction::Isolate => "Isolated & Terminated".to_string(),
            ResponseAction::Tarpit => "Tarpitted".to_string(),
            ResponseAction::GhostTarpit => "Ghost Tarpitted".to_string(),
            ResponseAction::MemoryScan => "Memory Scanned".to_string(),
            ResponseAction::Alert => "Alert".to_string(),
            _ => format!("{:?}", sig.recommended_action),
        };

        let severity =
            if sig.recommended_action == ResponseAction::Isolate || sig.confidence >= 0.85 {
                "CRITICAL".to_string()
            } else if sig.recommended_action == ResponseAction::Tarpit
                || sig.recommended_action == ResponseAction::GhostTarpit
                || sig.confidence >= 0.65
            {
                "HIGH".to_string()
            } else if sig.confidence >= 0.40 {
                "MEDIUM".to_string()
            } else {
                "LOW".to_string()
            };

        let proc_opt = sig.process_name.as_deref().map(str::trim).filter(|s| {
            !s.is_empty()
                && !s.eq_ignore_ascii_case("unknown")
                && !s.eq_ignore_ascii_case("unknown process")
                && !s.eq_ignore_ascii_case("system process")
        });

        let tech_label = match (
            sig.mitre_technique.as_deref(),
            sig.mitre_technique_name.as_deref(),
        ) {
            (Some(id), Some(name)) if !name.is_empty() => format!("[{} · {}] ", id, name),
            (Some(id), _) => format!("[{}] ", id),
            _ => String::new(),
        };

        // Clean sig.reason by stripping internal voter brackets like [Sigma-Engine]: or [CredentialGuard-Memory]:
        let mut issue_description = sig.reason.as_deref().unwrap_or("").trim().to_string();
        while let Some(open) = issue_description.find('[') {
            if let Some(close) = issue_description[open..].find(']') {
                let after_bracket = open + close + 1;
                let colon_space = if issue_description[after_bracket..].starts_with(": ") {
                    2
                } else if issue_description[after_bracket..].starts_with(':')
                    || issue_description[after_bracket..].starts_with(' ')
                {
                    1
                } else {
                    0
                };
                issue_description = format!(
                    "{}{}",
                    &issue_description[..open],
                    &issue_description[after_bracket + colon_space..]
                )
                .trim()
                .to_string();
            } else {
                break;
            }
        }
        let first_desc = issue_description
            .split(';')
            .next()
            .unwrap_or(&issue_description)
            .trim();
        let issue_str = if first_desc.is_empty() {
            "Threat Activity Detected"
        } else if first_desc.len() > 120 {
            &first_desc[..117]
        } else {
            first_desc
        };

        let summary = if let Some(proc) = proc_opt {
            match event_type {
                "MESH_THREAT_RECEIVED" => {
                    format!(
                        "Peer Threat: {}{}: {} — Action: {}",
                        tech_label, proc, issue_str, action_str
                    )
                }
                "MESH_THREAT_BROADCAST" => {
                    format!(
                        "Broadcast to Mesh: {}{}: {} — Action: {}",
                        tech_label, proc, issue_str, action_str
                    )
                }
                _ => format!(
                    "Threat Event: {}{}: {} — Action: {}",
                    tech_label, proc, issue_str, action_str
                ),
            }
        } else {
            match event_type {
                "MESH_THREAT_RECEIVED" => {
                    format!(
                        "Peer Threat: {}{} — Action: {}",
                        tech_label, issue_str, action_str
                    )
                }
                "MESH_THREAT_BROADCAST" => {
                    format!(
                        "Broadcast to Mesh: {}{} — Action: {}",
                        tech_label, issue_str, action_str
                    )
                }
                _ => format!(
                    "Threat Event: {}{} — Action: {}",
                    tech_label, issue_str, action_str
                ),
            }
        };

        Self {
            id: sig.id.clone(),
            event_type: event_type.to_string(),
            timestamp: sig.detected_at.to_rfc3339(),
            summary,
            source_node: sig.source_node.clone(),
            process_name: sig.process_name.clone(),
            mitre_technique: sig.mitre_technique.clone(),
            mitre_technique_name: sig.mitre_technique_name.clone(),
            mitre_tactic: sig.mitre_tactic.clone(),
            confidence: sig.confidence,
            severity,
            action: Some(action_str),
            status: match sig.action_state {
                ActionState::Executed => "REMEDIATED".to_string(),
                ActionState::Rejected => "FALSE_POSITIVE".to_string(),
                _ => "ACTIVE".to_string(),
            },
            hash_blake3: sig.hash_blake3.clone(),
            is_threat: true,
        }
    }
}

/// A recorded consensus verdict for an evaluated program or event.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ConsensusFinding {
    pub id: String,
    pub hash_blake3: String,
    pub process_name: Option<String>,
    pub file_path: Option<String>,
    pub verdict: String, // "malicious" or "benign"
    pub confidence: f32,
    pub detector_count: u32,
    pub voters_summary: String,
    pub action_taken: String, // e.g. "contained_and_quarantined", "detonated_in_sandbox", "ignored_and_allowed"
    pub evaluated_at: chrono::DateTime<chrono::Utc>,
}

/// Composite process key `(pid, start_time_ticks)` preventing PID-reuse collisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ProcessInstanceKey {
    pub pid: u32,
    pub start_time_ticks: u64,
}

impl ProcessInstanceKey {
    #[inline]
    pub fn new(pid: u32, start_time_ticks: u64) -> Self {
        Self {
            pid,
            start_time_ticks,
        }
    }

    #[inline]
    pub fn start_time_100ns(&self) -> u64 {
        self.start_time_ticks
    }

    #[inline]
    pub fn as_tuple(&self) -> (u32, u64) {
        (self.pid, self.start_time_ticks)
    }
}

impl std::fmt::Display for ProcessInstanceKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PID:{}:{}", self.pid, self.start_time_ticks)
    }
}

impl From<(u32, u64)> for ProcessInstanceKey {
    fn from((pid, start_time_ticks): (u32, u64)) -> Self {
        Self::new(pid, start_time_ticks)
    }
}

/// Alert emitted by consensus voters when a process reaches quarantine threshold.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoterQuorumAlert {
    pub target: ProcessInstanceKey,
    pub voter_confidence_bp: u16, // e.g. 6667 = 66.67% BFT quorum (0..=10000 basis points)
    pub trigger_reason: String,
}

impl VoterQuorumAlert {
    #[inline]
    pub fn new(
        target: ProcessInstanceKey,
        voter_confidence_bp: u16,
        trigger_reason: impl Into<String>,
    ) -> Self {
        Self {
            target,
            voter_confidence_bp,
            trigger_reason: trigger_reason.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;

    #[test]
    fn test_threat_signature_sign_and_verify_json_roundtrip() {
        let mut csprng = OsRng;
        let signing_key = {
            let mut __sk_seed = [0u8; 32];
            rand::RngCore::fill_bytes(&mut csprng, &mut __sk_seed);
            SigningKey::from_bytes(&__sk_seed)
        };

        let mut sig = ThreatSignature::new("did:key:z6MkuTestNode123".to_string());
        sig.process_name = Some("systeminfo.exe".to_string());
        sig.hash_blake3 = Some("abc123hash".to_string());
        sig.confidence = 0.85;
        sig.mitre_technique = Some("T1082".to_string());
        sig.mitre_technique_name = Some("System Information Discovery".to_string());
        sig.mitre_tactic = Some("Discovery".to_string());
        sig.recommended_action = ResponseAction::Alert;
        sig.reason = Some("Pentest discovery probe detected".to_string());

        assert!(!sig.verify());

        sig.sign(&signing_key).expect("signing must succeed");
        assert!(
            sig.verify(),
            "verify must succeed before JSON serialization"
        );

        // Simulate wire transit: serialize to JSON bytes, then deserialize on peer
        let wire_bytes = serde_json::to_vec(&sig).expect("serialize to JSON");
        let peer_sig: ThreatSignature =
            serde_json::from_slice(&wire_bytes).expect("deserialize from JSON");

        assert!(
            peer_sig.verify(),
            "verify must succeed after JSON wire roundtrip"
        );
        assert_eq!(peer_sig.id, sig.id);
        assert_eq!(peer_sig.source_node, sig.source_node);
        assert_eq!(peer_sig.process_name, sig.process_name);
        assert_eq!(peer_sig.mitre_technique, sig.mitre_technique);

        let feed_item = GossipFeedItem::from_threat(&peer_sig, "MESH_THREAT_RECEIVED");
        assert_eq!(feed_item.event_type, "MESH_THREAT_RECEIVED");
        assert_eq!(feed_item.process_name.as_deref(), Some("systeminfo.exe"));
        assert_eq!(feed_item.mitre_technique.as_deref(), Some("T1082"));
        assert!(feed_item.is_threat);
    }
}

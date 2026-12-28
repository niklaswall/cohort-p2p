use crate::error::{Error, Result};

pub type Id32 = [u8; 32];
pub type MemberId = Id32;
pub type EntryId = Id32;
pub type BlobId = Id32;
pub type NodeId = [u8; 16];
pub type VersionId = [u8; 16];

pub const ROOT_NODE: NodeId = [0u8; 16];
pub const ZERO32: Id32 = [0u8; 32];

pub const PROTOCOL: &str = "cohort/1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Role {
    Replica = 0,
    Reader = 1,
    Writer = 2,
    Admin = 3,
    Owner = 4,
}

impl Role {
    pub fn from_u64(v: u64) -> Result<Role> {
        Ok(match v {
            0 => Role::Replica,
            1 => Role::Reader,
            2 => Role::Writer,
            3 => Role::Admin,
            4 => Role::Owner,
            _ => return Err(Error::decode(format!("unknown role {v}"))),
        })
    }
    pub fn as_u64(self) -> u64 {
        self as u64
    }
    pub fn name(self) -> &'static str {
        match self {
            Role::Replica => "replica",
            Role::Reader => "reader",
            Role::Writer => "writer",
            Role::Admin => "admin",
            Role::Owner => "owner",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    Genesis,
    Invite,
    Join,
    RoleChange,
    Remove,
    Leave,
    Rekey,
    KeyShare,
    Content,
    RoomSettings,
    InviteRevoke,
    KeyUpdate,
    Purge,
    Profile,
    Unknown(u64),
}

impl Kind {
    pub fn from_u64(v: u64) -> Kind {
        match v {
            0 => Kind::Genesis,
            1 => Kind::Invite,
            2 => Kind::Join,
            3 => Kind::RoleChange,
            4 => Kind::Remove,
            5 => Kind::Leave,
            6 => Kind::Rekey,
            7 => Kind::KeyShare,
            8 => Kind::Content,
            9 => Kind::RoomSettings,
            10 => Kind::InviteRevoke,
            11 => Kind::KeyUpdate,
            12 => Kind::Purge,
            13 => Kind::Profile,
            n => Kind::Unknown(n),
        }
    }
    pub fn as_u64(self) -> u64 {
        match self {
            Kind::Genesis => 0,
            Kind::Invite => 1,
            Kind::Join => 2,
            Kind::RoleChange => 3,
            Kind::Remove => 4,
            Kind::Leave => 5,
            Kind::Rekey => 6,
            Kind::KeyShare => 7,
            Kind::Content => 8,
            Kind::RoomSettings => 9,
            Kind::InviteRevoke => 10,
            Kind::KeyUpdate => 11,
            Kind::Purge => 12,
            Kind::Profile => 13,
            Kind::Unknown(n) => n,
        }
    }
    /// Entries that change membership state (§6.4).
    pub fn is_membership(self) -> bool {
        matches!(
            self,
            Kind::Genesis
                | Kind::Invite
                | Kind::Join
                | Kind::RoleChange
                | Kind::Remove
                | Kind::Leave
                | Kind::InviteRevoke
                | Kind::KeyUpdate
        )
    }
}

/// Room parameters (genesis / RoomSettings public body).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoomParams {
    pub cdc_min: u64,
    pub cdc_avg: u64,
    pub cdc_max: u64,
    pub retention_days: u64,
    pub max_entry_size: u64,
    pub invite_ttl_days: u64,
}

impl Default for RoomParams {
    fn default() -> Self {
        Self {
            cdc_min: 262_144,
            cdc_avg: 1_048_576,
            cdc_max: 4_194_304,
            retention_days: 30,
            max_entry_size: 1_048_576,
            invite_ttl_days: 30,
        }
    }
}

pub fn hex32(id: &[u8]) -> String {
    hex::encode(id)
}

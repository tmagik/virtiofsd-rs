// Copyright 2024 Red Hat, Inc. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

pub mod id_types;

use btree_range_map::RangeMap;
pub use id_types::{GuestGid, GuestId, GuestUid, HostGid, HostId, HostUid, Id};
use std::fmt::{self, Display, Formatter};
use std::ops::{Add, Range, Sub};

/// Translates a UID or GID between host and guest
pub struct IdMap<Guest: GuestId<HostType = Host>, Host: HostId<GuestType = Guest>> {
    /// Guest-to-host mapping
    guest_to_host: RangeMap<Guest::Inner, MapEntry<Guest, Host>>,
    /// Host-to-guest mapping
    host_to_guest: RangeMap<Host::Inner, MapEntry<Host, Guest>>,
}

/// Maps some IDs to other IDs (e.g. host to guest or guest to host)
#[derive(Clone, Debug, PartialEq)]
enum MapEntry<Source: Id, Target: Id> {
    /// Squash a range of IDs onto a single one
    #[allow(dead_code)] // to be removed when we allow parsing from the command line
    Squash { from: Range<Source>, to: Target },

    /// 1:1 map a range of IDs to another range (of the same length)
    #[allow(dead_code)] // to be removed when we allow parsing from the command line
    Range {
        from: Range<Source>,
        to_base: Target,
    },
}

impl<Guest, Host> IdMap<Guest, Host>
where
    Guest: GuestId<HostType = Host>,
    Host: HostId<GuestType = Guest>,
{
    /// Create an empty map.  Note that unmapped ranges default to identity mapping, i.e. an empty
    /// map will map everything to itself.
    pub fn empty() -> Self {
        IdMap {
            guest_to_host: RangeMap::new(),
            host_to_guest: RangeMap::new(),
        }
    }

    /// Map a guest UID/GID to one for the host
    pub fn map_guest(&self, guest_id: Guest) -> Host {
        self.guest_to_host
            .get(guest_id.unwrap())
            .map(|e| e.map(guest_id))
            .unwrap_or(guest_id.id_mapped())
    }

    /// Map a host UID/GID to one for the guest
    pub fn map_host(&self, host_id: Host) -> Guest {
        self.host_to_guest
            .get(host_id.unwrap())
            .map(|e| e.map(host_id))
            .unwrap_or(host_id.id_mapped())
    }
}

impl<Source: Id, Target: Id> MapEntry<Source, Target>
where
    Source: Sub<Source>,
    Target: Add<<Source as Sub>::Output, Output = Target>,
{
    /// Map an element from the source domain into the target domain
    fn map(&self, id: Source) -> Target {
        match self {
            MapEntry::Squash { from, to } => {
                assert!(from.contains(&id));
                *to
            }

            MapEntry::Range { from, to_base } => {
                assert!(from.contains(&id));
                *to_base + (id - from.start)
            }
        }
    }
}

impl<Source: Id, Target: Id> Display for MapEntry<Source, Target>
where
    Source: Sub<Source>,
    Target: Add<<Source as Sub>::Output, Output = Target>,
{
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            MapEntry::Squash { from, to } => {
                write!(f, "squash [{}, {}) to {}", from.start, from.end, to)
            }
            MapEntry::Range { from, to_base } => {
                write!(
                    f,
                    "map [{}, {}) to [{}, {})",
                    from.start,
                    from.end,
                    to_base,
                    *to_base + (from.end - from.start)
                )
            }
        }
    }
}

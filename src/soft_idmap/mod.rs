// Copyright 2024 Red Hat, Inc. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

pub mod cmdline;
pub mod id_types;

use crate::util::other_io_error;
use btree_range_map::RangeMap;
pub use id_types::{GuestGid, GuestId, GuestUid, HostGid, HostId, HostUid, Id};
use std::convert::TryFrom;
use std::fmt::{self, Display, Formatter};
use std::io;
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
    Squash { from: Range<Source>, to: Target },

    /// 1:1 map a range of IDs to another range (of the same length)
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

    fn do_push<Source, Target>(
        map: &mut RangeMap<Source::Inner, MapEntry<Source, Target>>,
        map_name: &str,
        entry: MapEntry<Source, Target>,
    ) -> io::Result<()>
    where
        Source: Id + Sub<Source>,
        Target: Id + Add<<Source as Sub>::Output, Output = Target>,
    {
        let wrapped_range = entry.source_range();
        let inner_range = Range {
            start: wrapped_range.start.unwrap(),
            end: wrapped_range.end.unwrap(),
        };
        if map.intersects(inner_range.clone()) {
            return Err(other_io_error(format!(
                "{map_name} mapping '{entry}' intersects previously added entry"
            )));
        }

        map.insert(inner_range, entry);
        Ok(())
    }

    fn push_guest_to_host(&mut self, entry: MapEntry<Guest, Host>) -> io::Result<()> {
        Self::do_push(&mut self.guest_to_host, "Guest-to-host", entry)
    }

    fn push_host_to_guest(&mut self, entry: MapEntry<Host, Guest>) -> io::Result<()> {
        Self::do_push(&mut self.host_to_guest, "Host-to-guest", entry)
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

    fn source_range(&self) -> &Range<Source> {
        match self {
            MapEntry::Squash { from, to: _ } => from,
            MapEntry::Range { from, to_base: _ } => from,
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

impl<Guest, Host> TryFrom<Vec<cmdline::IdMap>> for IdMap<Guest, Host>
where
    Guest: GuestId<HostType = Host> + From<u32>,
    Host: HostId<GuestType = Guest> + From<u32>,
{
    type Error = io::Error;

    fn try_from(cmdline: Vec<cmdline::IdMap>) -> io::Result<Self> {
        let mut map = IdMap::empty();

        for entry in cmdline {
            match entry {
                cmdline::IdMap::Guest {
                    from_guest,
                    to_host,
                    count,
                } => map.push_guest_to_host(MapEntry::Range {
                    from: (from_guest.into())..((from_guest + count).into()),
                    to_base: to_host.into(),
                })?,

                cmdline::IdMap::Host {
                    from_host,
                    to_guest,
                    count,
                } => map.push_host_to_guest(MapEntry::Range {
                    from: (from_host.into())..((from_host + count).into()),
                    to_base: to_guest.into(),
                })?,

                cmdline::IdMap::SquashGuest {
                    from_guest,
                    to_host,
                    count,
                } => map.push_guest_to_host(MapEntry::Squash {
                    from: (from_guest.into())..((from_guest + count).into()),
                    to: to_host.into(),
                })?,

                cmdline::IdMap::SquashHost {
                    from_host,
                    to_guest,
                    count,
                } => map.push_host_to_guest(MapEntry::Squash {
                    from: (from_host.into())..((from_host + count).into()),
                    to: to_guest.into(),
                })?,

                cmdline::IdMap::Bidirectional { guest, host, count } => {
                    map.push_guest_to_host(MapEntry::Range {
                        from: (guest.into())..((guest + count).into()),
                        to_base: host.into(),
                    })?;

                    map.push_host_to_guest(MapEntry::Range {
                        from: (host.into())..((host + count).into()),
                        to_base: guest.into(),
                    })?;
                }
            }
        }

        Ok(map)
    }
}

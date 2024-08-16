// Copyright 2024 Red Hat, Inc. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use std::fmt::{self, Display, Formatter};
use std::num::ParseIntError;
use std::str::FromStr;

/// Command-line configuration for UID/GID translation between host and guest
#[derive(Clone, Debug)]
pub enum IdMap {
    /// 1:1 translate a guest ID range to a host ID range
    Guest {
        from_guest: u32,
        to_host: u32,
        count: u32,
    },

    /// 1:1 translate a host ID range to a guest ID range
    Host {
        from_host: u32,
        to_guest: u32,
        count: u32,
    },

    /// n:1 translate a guest ID range to a single host ID
    SquashGuest {
        from_guest: u32,
        to_host: u32,
        count: u32,
    },

    /// n:1 translate a host ID range to a single guest ID
    SquashHost {
        from_host: u32,
        to_guest: u32,
        count: u32,
    },

    /// 1:1 translate between a guest ID range and a host ID range, both directions
    Bidirectional { guest: u32, host: u32, count: u32 },
}

/// Errors that can occur when parsing an `IdMap` argument
#[derive(Debug)]
pub enum IdMapError {
    /// Invalid/unknown mapping type prefix
    InvalidPrefix(String),

    /// Invalid number of arguments
    InvalidLength { expected: usize, seen: usize },

    /// Error parsing an integer; `value` containing the original value
    InvalidValue { value: String, error: ParseIntError },
}

impl std::error::Error for IdMapError {}

impl Display for IdMapError {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        match self {
            IdMapError::InvalidPrefix(prefix) => write!(f, "Invalid ID map prefix {prefix}"),
            IdMapError::InvalidLength { expected, seen } => write!(
                f,
                "Invalid ID map length (expected {expected} elements, got {seen} elements)"
            ),
            IdMapError::InvalidValue { value, error } => {
                write!(f, "Invalid value {value} in ID map: {error}")
            }
        }
    }
}

impl FromStr for IdMap {
    type Err = IdMapError;

    fn from_str(s: &str) -> Result<Self, IdMapError> {
        let (prefix, fields) = parse_idmap(s, 3)?;

        match prefix.as_str() {
            "guest" => Ok(IdMap::Guest {
                from_guest: fields[0],
                to_host: fields[1],
                count: fields[2],
            }),

            "host" => Ok(IdMap::Host {
                from_host: fields[0],
                to_guest: fields[1],
                count: fields[2],
            }),

            "squash-guest" => Ok(IdMap::SquashGuest {
                from_guest: fields[0],
                to_host: fields[1],
                count: fields[2],
            }),

            "squash-host" => Ok(IdMap::SquashHost {
                from_host: fields[0],
                to_guest: fields[1],
                count: fields[2],
            }),

            "" => Ok(IdMap::Bidirectional {
                guest: fields[0],
                host: fields[1],
                count: fields[2],
            }),

            _ => Err(IdMapError::InvalidPrefix(prefix)),
        }
    }
}

/// Pre-parse an `IdMap` argument of the form /^[a-zA-Z0-9_-]*(:[0-9]+){expected_len}$/ (separator
/// given as a colon here, but can be any non-alphanumeric separator in practice).
/// The prefix is returned as a string, the remaining numerical values as a parsed vector.
/// `expected_len` gives the expected number of numerical fields, and that is checked, so a
/// successfully returned vector is always of length `expected_len`.
fn parse_idmap(s: &str, expected_len: usize) -> Result<(String, Vec<u32>), IdMapError> {
    let mut chars = s.chars();
    let mut prefix = String::new();

    let separator = loop {
        let Some(c) = chars.next() else {
            return Err(IdMapError::InvalidLength {
                expected: expected_len,
                seen: 0,
            });
        };

        if c.is_alphanumeric() || c == '-' || c == '_' {
            for c in c.to_lowercase() {
                prefix.push(c);
            }
        } else {
            break c;
        }
    };

    let values: Vec<&str> = chars.as_str().split(separator).collect();

    if values.len() != expected_len {
        return Err(IdMapError::InvalidLength {
            expected: expected_len,
            seen: values.len(),
        });
    }

    let values = values
        .into_iter()
        .map(|v| {
            v.parse().map_err(|error| IdMapError::InvalidValue {
                value: String::from(v),
                error,
            })
        })
        .collect::<Result<Vec<u32>, IdMapError>>()?;

    Ok((prefix, values))
}

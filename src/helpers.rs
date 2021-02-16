// Copyright 2021 Red Hat, Inc. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use std::io;

use orion::hazardous::hash::blake2b;


// For foreign types, we can only implement traits defined in this crate, so we
// cannot implement From<TryFromIntResult> for io::Result, but have to come up
// with our own trait.
pub trait IntoIoResult<OkType> {
    fn into_io_result(self, info: &str) -> io::Result<OkType>;
}

impl<T, E: std::fmt::Display> IntoIoResult<T> for Result<T, E> {
    fn into_io_result(self, info: &str) -> io::Result<T> {
        self.or_else(|e| {
            let msg = format!("{}: {}", info, e.to_string());
            Err(io::Error::new(io::ErrorKind::Other, msg))
        })
    }
}

impl<T> IntoIoResult<T> for Option<T> {
    fn into_io_result(self, info: &str) -> io::Result<T> {
        self.ok_or_else(|| io::Error::new(io::ErrorKind::Other, info))
    }
}

pub fn authenticate(secret_key: &orion::auth::SecretKey, data: &[u8])
    -> Result<blake2b::Digest, orion::errors::UnknownCryptoError>
{
    if secret_key.len() < 32 {
        return Err(orion::errors::UnknownCryptoError);
    }
    let blake2b_secret_key = blake2b::SecretKey::from_slice(secret_key.unprotected_as_bytes())?;
    let mut state = blake2b::Blake2b::new(Some(&blake2b_secret_key), 8)?;
    state.update(data)?;
    state.finalize()
}

pub fn authenticate_verify(
    expected: &blake2b::Digest,
    secret_key: &orion::auth::SecretKey,
    data: &[u8]
)
    -> Result<(), orion::errors::UnknownCryptoError>
{
    if secret_key.len() < 32 {
        return Err(orion::errors::UnknownCryptoError);
    }
    let blake2b_secret_key = blake2b::SecretKey::from_slice(secret_key.unprotected_as_bytes())?;
    blake2b::Blake2b::verify(expected, &blake2b_secret_key, 8, data)
}

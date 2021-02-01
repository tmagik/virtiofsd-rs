// Copyright 2021 Red Hat, Inc. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use std::io;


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

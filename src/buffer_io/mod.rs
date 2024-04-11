// Copyright 2024 Red Hat, Inc. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

// Provide traits for reading FUSE requests and writing FUSE responses from abstract source and
// sink types.
// Includes implementations for these traits in submodules.

use crate::file_traits::FileReadWriteAtVolatile;
use crate::oslib::WritevFlags;
use std::mem::{size_of, MaybeUninit};
use std::{io, slice};
use vm_memory::bitmap::BitmapSlice;
use vm_memory::ByteValued;

pub mod buffer;
pub mod vring;

/// Trait to read data (FUSE requests) from some form of buffer
pub trait Reader: io::Read + Sized {
    /// Internal error type; some methods use `io::Result<_>` as their result type, others use
    /// `Result<_, <Self as Reader>::Error>`
    type Error: std::error::Error;

    /// Bitmap type for the underlying memory
    type Bitmap: BitmapSlice;

    /// Returns number of bytes available for reading.
    fn available_bytes(&self) -> usize;

    /// Returns number of bytes already read.
    fn bytes_read(&self) -> usize;

    /// Reads an object.
    fn read_obj<T: ByteValued>(&mut self) -> io::Result<T> {
        let mut obj = MaybeUninit::<T>::uninit();

        // Safe because `MaybeUninit` guarantees that the pointer is valid for
        // `size_of::<T>()` bytes.
        let buf = unsafe { slice::from_raw_parts_mut(obj.as_mut_ptr() as *mut u8, size_of::<T>()) };

        self.read_exact(buf)?;

        // Safe because any type that implements `ByteValued` can be considered initialized
        // even if it is filled with random data.
        Ok(unsafe { obj.assume_init() })
    }

    /// Reads data from the `Reader` into a file at offset `off`.
    /// Returns the number of bytes read from the `Reader`.
    /// The number of bytes read can be less than `count` if there isn't enough data available.
    fn read_to_at<F: FileReadWriteAtVolatile<Self::Bitmap>>(
        &mut self,
        dst: F,
        count: usize,
        off: u64,
        flags: Option<WritevFlags>,
    ) -> io::Result<usize>;

    /// Splits this `Reader` into two at the given offset.
    /// After the split, `self` will be able to read up to `offset` bytes while the returned
    /// `Reader` can read up to `available_bytes() - offset` bytes.  Returns an error if
    /// `offset > self.available_bytes()`.
    fn split_at(&mut self, offset: usize) -> Result<Self, Self::Error>;
}

/// Trait to write data (FUSE responses) to some form of buffer
pub trait Writer: io::Write + Sized {
    /// Internal error type; some methods use `io::Result<_>` as their result type, others use
    /// `Result<_, <Self as Writer>::Error>`
    type Error: std::error::Error;

    /// Bitmap type for the underlying memory
    type Bitmap: BitmapSlice;

    /// Returns number of bytes available for writing.
    fn available_bytes(&self) -> usize;

    /// Returns number of bytes already written.
    fn bytes_written(&self) -> usize;

    /// Writes an object.
    fn write_obj<T: ByteValued>(&mut self, val: T) -> io::Result<()> {
        self.write_all(val.as_slice())
    }

    /// Writes data to the `Writer` from a file at offset `off`.
    /// Returns the number of bytes written to the `Writer`.
    /// The number of bytes written can be less than `count` if there isn't enough data available.
    fn write_from_at<F: FileReadWriteAtVolatile<Self::Bitmap>>(
        &mut self,
        src: F,
        count: usize,
        off: u64,
    ) -> io::Result<usize>;

    /// Splits this `Writer` into two at the given offset.
    /// After the split, `self` will be able to write up to `offset` bytes while the returned
    /// `Writer` can write up to `available_bytes() - offset` bytes.  Returns an error if
    /// `offset > self.available_bytes()`.
    fn split_at(&mut self, offset: usize) -> Result<Self, Self::Error>;
}

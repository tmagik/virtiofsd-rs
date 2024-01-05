// Copyright 2024 Red Hat, Inc. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

// Provide traits for reading FUSE requests and writing FUSE responses from abstract source and
// sink types.
// Includes implementations for these traits in submodules.

use crate::oslib::WritevFlags;
use crate::util::other_io_error;
use std::fs::File;
use std::mem::{size_of, MaybeUninit};
use std::{io, slice};
use vhost_user_backend::bitmap::BitmapMmapRegion;
use vm_memory::ByteValued;

pub mod buffer;
pub mod vring;

/// Trait to read data (FUSE requests) from some form of buffer
pub trait Reader: io::Read + Sized {
    /// Internal error type; some methods use `io::Result<_>` as their result type, others use
    /// `Result<_, <Self as Reader>::Error>`
    type Error: std::error::Error;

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
    fn read_to_at(
        &mut self,
        dst: &File,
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
    fn write_from_at(&mut self, src: &File, count: usize, off: u64) -> io::Result<usize>;

    /// Splits this `Writer` into two at the given offset.
    /// After the split, `self` will be able to write up to `offset` bytes while the returned
    /// `Writer` can write up to `available_bytes() - offset` bytes.  Returns an error if
    /// `offset > self.available_bytes()`.
    fn split_at(&mut self, offset: usize) -> Result<Self, Self::Error>;
}

pub trait TypeableWriter<'a>: Writer {
    /// Wrap `self` in an `InternallyTypedWriter`, i.e. so it is no longer generic, but has a fixed
    /// type (which can then be handed out via FFI).
    fn internally_typed<'b>(&'b mut self) -> InternallyTypedWriter<'b, 'a>;
}

pub enum InternallyTypedWriter<'a, 'b> {
    BufferRef(&'a mut buffer::ReadWrite<'b>),
    BufferOwned(buffer::ReadWrite<'b>),
    VRingRef(&'a mut vring::Writer<'b, BitmapMmapRegion>),
    VRingOwned(vring::Writer<'b, BitmapMmapRegion>),
}

impl<'a> TypeableWriter<'a> for buffer::ReadWrite<'a> {
    fn internally_typed(&mut self) -> InternallyTypedWriter<'_, 'a> {
        InternallyTypedWriter::BufferRef(self)
    }
}

impl<'a> TypeableWriter<'a> for vring::Writer<'a, BitmapMmapRegion> {
    fn internally_typed(&mut self) -> InternallyTypedWriter<'_, 'a> {
        InternallyTypedWriter::VRingRef(self)
    }
}

impl io::Write for InternallyTypedWriter<'_, '_> {
    fn write(&mut self, src: &[u8]) -> io::Result<usize> {
        match self {
            InternallyTypedWriter::BufferRef(w) => w.write(src),
            InternallyTypedWriter::BufferOwned(w) => w.write(src),
            InternallyTypedWriter::VRingRef(w) => w.write(src),
            InternallyTypedWriter::VRingOwned(w) => w.write(src),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            InternallyTypedWriter::BufferRef(w) => w.flush(),
            InternallyTypedWriter::BufferOwned(w) => w.flush(),
            InternallyTypedWriter::VRingRef(w) => w.flush(),
            InternallyTypedWriter::VRingOwned(w) => w.flush(),
        }
    }
}

impl Writer for InternallyTypedWriter<'_, '_> {
    type Error = io::Error;

    fn available_bytes(&self) -> usize {
        match self {
            InternallyTypedWriter::BufferRef(w) => {
                <buffer::ReadWrite as Writer>::available_bytes(w)
            }
            InternallyTypedWriter::BufferOwned(w) => {
                <buffer::ReadWrite as Writer>::available_bytes(w)
            }
            InternallyTypedWriter::VRingRef(w) => w.available_bytes(),
            InternallyTypedWriter::VRingOwned(w) => w.available_bytes(),
        }
    }

    fn bytes_written(&self) -> usize {
        match self {
            InternallyTypedWriter::BufferRef(w) => w.bytes_written(),
            InternallyTypedWriter::BufferOwned(w) => w.bytes_written(),
            InternallyTypedWriter::VRingRef(w) => w.bytes_written(),
            InternallyTypedWriter::VRingOwned(w) => w.bytes_written(),
        }
    }

    fn write_obj<T: ByteValued>(&mut self, val: T) -> io::Result<()> {
        match self {
            InternallyTypedWriter::BufferRef(w) => w.write_obj(val),
            InternallyTypedWriter::BufferOwned(w) => w.write_obj(val),
            InternallyTypedWriter::VRingRef(w) => w.write_obj(val),
            InternallyTypedWriter::VRingOwned(w) => w.write_obj(val),
        }
    }

    fn write_from_at(&mut self, src: &File, count: usize, off: u64) -> io::Result<usize> {
        match self {
            InternallyTypedWriter::BufferRef(w) => w.write_from_at(src, count, off),
            InternallyTypedWriter::BufferOwned(w) => w.write_from_at(src, count, off),
            InternallyTypedWriter::VRingRef(w) => w.write_from_at(src, count, off),
            InternallyTypedWriter::VRingOwned(w) => w.write_from_at(src, count, off),
        }
    }

    fn split_at(&mut self, offset: usize) -> io::Result<Self> {
        match self {
            InternallyTypedWriter::BufferRef(w) => {
                <buffer::ReadWrite as Writer>::split_at(w, offset)
                    .map(InternallyTypedWriter::BufferOwned)
            }

            InternallyTypedWriter::BufferOwned(w) => {
                <buffer::ReadWrite as Writer>::split_at(w, offset)
                    .map(InternallyTypedWriter::BufferOwned)
            }

            InternallyTypedWriter::VRingRef(w) => w
                .split_at(offset)
                .map(InternallyTypedWriter::VRingOwned)
                .map_err(other_io_error),

            InternallyTypedWriter::VRingOwned(w) => w
                .split_at(offset)
                .map(InternallyTypedWriter::VRingOwned)
                .map_err(other_io_error),
        }
    }
}

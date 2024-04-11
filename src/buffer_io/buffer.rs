// Copyright 2024 Red Hat, Inc. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

// Provide a type abstracting a vector of concatenated memory buffers that implements the
// `buffer_io::{Reader, Writer}` traits.

use super::{Reader, Writer};
use crate::file_traits::FileReadWriteAtVolatile;
use crate::oslib::WritevFlags;
use std::io;
use vm_memory::VolatileSlice;

/// Vector of mutable memory buffers.
/// We use the same object both for reading and writing, because the contained buffers need to be
/// mutable anyway: Both for reading and writing, we need to be able to generate `VolatileSlice`
/// objects from them, which requires them to be mutable.  That isn't great, but, well, it works.
pub struct ReadWrite<'a> {
    bufs: Vec<&'a mut [u8]>,
    current_len: usize,
    original_len: usize,
}

/// Consuming iterator over the head of a memory buffer vector, i.e. every buffer returned by
/// `next()` is removed from the `ReadWrite` object.
pub struct ReadWriteConsumeIter<'a, 'b> {
    data: &'b mut ReadWrite<'a>,
    remaining: usize,
}

impl<'a> ReadWrite<'a> {
    pub fn new(bufs: Vec<&'a mut [u8]>) -> Self {
        let original_len = bufs.iter().map(|b| b.len()).sum();

        ReadWrite {
            bufs,
            current_len: original_len,
            original_len,
        }
    }

    /// Return a consuming iterator over the first `count` bytes (or less, if less bytes are
    /// available)
    fn consume<'b>(&'b mut self, count: usize) -> ReadWriteConsumeIter<'a, 'b> {
        ReadWriteConsumeIter {
            data: self,
            remaining: count,
        }
    }

    /// Keep the head in `self`, return the tail
    pub fn split_off(&mut self, offset: usize) -> io::Result<Self> {
        let mut head = ReadWrite {
            bufs: Vec::new(),
            current_len: 0,
            original_len: 0,
        };
        for buf in self.consume(offset) {
            head.current_len += buf.len();
            head.bufs.push(buf);
        }
        head.original_len = head.current_len;
        Ok(std::mem::replace(self, head))
    }
}

impl<'a, 'b> Iterator for ReadWriteConsumeIter<'a, 'b> {
    type Item = &'a mut [u8];

    /// Consume the next (partial) buffer from the referenced `ReadWrite` object and return it
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }

        let front = self.data.bufs.first()?;
        if front.len() <= self.remaining {
            let front = self.data.bufs.pop().unwrap();
            self.data.current_len -= front.len();
            self.remaining -= front.len();
            Some(front)
        } else {
            let front = std::mem::take(&mut self.data.bufs[0]);
            let (head, tail) = front.split_at_mut(self.remaining);
            self.data.bufs[0] = tail;
            self.data.current_len -= self.remaining;
            self.remaining = 0;
            Some(head)
        }
    }
}

impl<'a> io::Read for ReadWrite<'a> {
    fn read(&mut self, mut dst: &mut [u8]) -> io::Result<usize> {
        let mut copied = 0;
        for src in self.consume(dst.len()) {
            let (head, tail) = dst.split_at_mut(src.len());
            head.copy_from_slice(src);
            dst = tail;
            copied += src.len();
        }
        Ok(copied)
    }
}

impl<'a> io::Write for ReadWrite<'a> {
    fn write(&mut self, mut src: &[u8]) -> io::Result<usize> {
        let mut copied = 0;
        for dst in self.consume(src.len()) {
            let (head, tail) = src.split_at(src.len());
            dst.copy_from_slice(head);
            src = tail;
            copied += dst.len();
        }
        Ok(copied)
    }

    fn flush(&mut self) -> io::Result<()> {
        // Nothing to do, everything is in memory
        Ok(())
    }
}

impl<'a> Reader for ReadWrite<'a> {
    type Error = io::Error;
    type Bitmap = ();

    fn available_bytes(&self) -> usize {
        self.current_len
    }

    fn bytes_read(&self) -> usize {
        self.original_len - self.current_len
    }

    fn read_to_at<F: FileReadWriteAtVolatile<()>>(
        &mut self,
        dst: F,
        count: usize,
        off: u64,
        flags: Option<WritevFlags>,
    ) -> io::Result<usize> {
        let vol_slices: Vec<VolatileSlice<'_, ()>> = self.consume(count).map(Into::into).collect();
        let vol_slices_refs: Vec<&VolatileSlice<'_, ()>> = vol_slices.iter().collect();
        dst.write_vectored_at_volatile(&vol_slices_refs, off, flags)
    }

    fn split_at(&mut self, offset: usize) -> io::Result<Self> {
        self.split_off(offset)
    }
}

impl<'a> Writer for ReadWrite<'a> {
    type Error = io::Error;
    type Bitmap = ();

    fn available_bytes(&self) -> usize {
        self.current_len
    }

    fn bytes_written(&self) -> usize {
        self.original_len - self.current_len
    }

    fn write_from_at<F: FileReadWriteAtVolatile<()>>(
        &mut self,
        src: F,
        count: usize,
        off: u64,
    ) -> io::Result<usize> {
        let vol_slices: Vec<VolatileSlice<'_, ()>> = self.consume(count).map(Into::into).collect();
        let vol_slices_refs: Vec<&VolatileSlice<'_, ()>> = vol_slices.iter().collect();
        src.read_vectored_at_volatile(&vol_slices_refs, off)
    }

    fn split_at(&mut self, offset: usize) -> io::Result<Self> {
        self.split_off(offset)
    }
}

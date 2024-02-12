use crate::passthrough::file_handle::OpenableFileHandle;
use crate::passthrough::util::other_io_err;

use std::fs::File;
use std::sync::{mpsc, OnceLock};
use std::{fmt, io};

static GLOBAL_PRIVILEGED_THREAD: OnceLock<PrivilegedThread> = OnceLock::new();

pub struct PrivilegedThread {
    channel: mpsc::Sender<PrivilegedCommand>,
}

struct PrivilegedThreadData {
    channel: mpsc::Receiver<PrivilegedCommand>,
}

enum PrivilegedCommand {
    FileHandle {
        // Sender must guarantee this lives until the result is received through `fd_channel`
        fh: &'static OpenableFileHandle,
        flags: libc::c_int,
        fd_channel: mpsc::SyncSender<io::Result<File>>,
    },
}

impl PrivilegedThread {
    /*
    pub fn create_global() {
        let (sender, receiver) = mpsc::channel();

        eprintln!(
            "thread: {:?}",
            std::thread::current()
        );

        let (wake, wait) = mpsc::sync_channel(1);

        let _handle = std::thread::spawn(move || {
            let mut stack: *mut libc::c_void = std::ptr::null_mut();
            let ret = unsafe { libc::posix_memalign(&mut stack as *mut *mut libc::c_void, 4096, 1048576) };
            if ret < 0 {
                panic!("Failed to align privileged thread stack: {}", io::Error::last_os_error());
            }
            let stack = (stack as usize + 1048576) as *mut libc::c_void;

            if false {
                let mut tid: libc::pid_t = 0;
                let clone_params = libc::clone_args {
                    flags: (libc::CLONE_CHILD_CLEARTID
                            | libc::CLONE_FILES
                            | libc::CLONE_PARENT_SETTID
                            | libc::CLONE_SIGHAND
                            | libc::CLONE_SYSVSEM
                            | libc::CLONE_THREAD
                            | libc::CLONE_VM) as u64,
                            pidfd: 0,
                            child_tid: &mut tid as *mut libc::pid_t as usize as u64,
                            parent_tid: &mut tid as *mut libc::pid_t as usize as u64,
                            exit_signal: 0,
                            stack: stack as usize as u64,
                            stack_size: 1048576,
                            tls: 0,
                            set_tid: 0,
                            set_tid_size: 0,
                            cgroup: 0,
                };
                let ret = unsafe { libc::syscall(libc::SYS_clone3, &clone_params, std::mem::size_of::<libc::clone_args>()) };
                match ret {
                    err if err < 0 => panic!("Failed to spawn privileged thread: {}", io::Error::last_os_error()),
                    0 => {
                        let thread_data = PrivilegedThreadData { channel: receiver };
                        thread_data.run();
                    }
                    pid => {
                        wake.send(0).unwrap();
                        // FIXME: Do something with the result, I guess
                        unsafe { libc::waitpid(pid as libc::pid_t, std::ptr::null_mut(), 0) };
                    }
                }
            } else {
                let thread_data = Box::new(PrivilegedThreadData { channel: receiver });
                let ret = unsafe { libc::clone(privileged_thread_entry, stack, libc::CLONE_FILES | libc::CLONE_SIGHAND | libc::CLONE_SYSVSEM | libc::CLONE_THREAD | libc::CLONE_VM, Box::into_raw(thread_data) as *mut libc::c_void) };
                if ret < 0 {
                    panic!("Failed to spawn privileged thread: {}", io::Error::last_os_error());
                }
                wake.send(0).unwrap();
                // FIXME: Do something with the result, I guess
                unsafe { libc::waitpid(ret as libc::pid_t, std::ptr::null_mut(), 0) };
            }
        });
        wait.recv().unwrap();

        let pt = PrivilegedThread { channel: sender };
        if let Err(_) = GLOBAL_PRIVILEGED_THREAD.set(pt) {
            panic!("PrivilegedThread::create_global() called twice");
        }
    }
    */

    pub fn create_global() {
        let (sender, receiver) = mpsc::channel();

        eprintln!(
            "thread: {:?}; uid: {}; euid: {}",
            std::thread::current(),
            unsafe { libc::getuid() },
            unsafe { libc::geteuid() },
        );

        let mut stack: *mut libc::c_void = std::ptr::null_mut();
        let ret = unsafe { libc::posix_memalign(&mut stack as *mut *mut libc::c_void, 4096, 1048576) };
        if ret < 0 {
            panic!("Failed to align privileged thread stack: {}", io::Error::last_os_error());
        }
        let stack = (stack as usize + 1048576) as *mut libc::c_void;

        let thread_data = Box::new(PrivilegedThreadData { channel: receiver });
        let ret = unsafe { libc::clone(privileged_thread_entry, stack, libc::CLONE_FILES | libc::CLONE_SIGHAND | libc::CLONE_SYSVSEM | libc::CLONE_THREAD | libc::CLONE_VM, Box::into_raw(thread_data) as *mut libc::c_void) };
        if ret < 0 {
            panic!("Failed to spawn privileged thread: {}", io::Error::last_os_error());
        }

        let pt = PrivilegedThread { channel: sender };
        if let Err(_) = GLOBAL_PRIVILEGED_THREAD.set(pt) {
            panic!("PrivilegedThread::create_global() called twice");
        }
    }

    pub fn open_file_handle(
        &self,
        fh: &OpenableFileHandle,
        flags: libc::c_int,
    ) -> io::Result<File> {
        let (fd_send, fd_recv) = mpsc::sync_channel(1);
        // Increase the lifetime so we can send the reference to the privileged thread.  It
        // requires that this reference lives until we read the `fd_channel` result, which it will
        // (unless sending fails, in which case the privileged thread should not receive the
        // reference at all).
        let fh = unsafe {
            std::mem::transmute::<&'_ OpenableFileHandle, &'static OpenableFileHandle>(fh)
        };
        self.channel
            .send(PrivilegedCommand::FileHandle {
                fh,
                flags,
                fd_channel: fd_send,
            })
            .map_err(other_io_err)?;
        fd_recv.recv().map_err(other_io_err)?
    }
}

pub fn privileged_thread() -> Option<&'static PrivilegedThread> {
    GLOBAL_PRIVILEGED_THREAD.get()
}

impl fmt::Debug for PrivilegedThread {
    fn fmt(&self, fmt: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error> {
        write!(fmt, "PrivilegedThread {{ channel: <opaque> }}")
    }
}

extern "C" fn privileged_thread_entry(opaque: *mut libc::c_void) -> libc::c_int {
    // Caller guarantees this is the right type
    let thread_data = unsafe { Box::from_raw(opaque as *mut PrivilegedThreadData) };
    // `clone()` gives us an extremely bare-bones environment.  Both Rust's `std::thread` and
    // pthreads underneath require a lot of set-up (like TLS), which we cannot reasonably
    // replicate.  What we can do is just spawn a new thread here and forget that the original one
    // even existed.  Because we did not specify `CLONE_FS` when creating this thread, the new
    // thread transitively will not share an FS context with the original thread either.
    std::thread::spawn(move || thread_data.run());
    0
}

impl PrivilegedThreadData {
    fn run(self) {
        eprintln!("[privileged thread]");
        eprintln!(
            "thread: {:?}; uid: {}, euid: {}",
            std::thread::current(),
            unsafe { libc::getuid() },
            unsafe { libc::geteuid() },
        );
        while let Ok(command) = self.channel.recv() {
            eprintln!("got command");
            match command {
                PrivilegedCommand::FileHandle {
                    fh,
                    flags,
                    fd_channel,
                } => {
                    if let Err(err) = fd_channel.send(fh.open(flags)) {
                        panic!(
                            "Failed to send file from privileged to main thread: {}",
                            err
                        );
                    }
                }
            }
        }
    }
}

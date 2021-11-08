use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use dbus::blocking::stdintf::org_freedesktop_dbus::RequestNameReply;
use dbus::blocking::Connection;
use dbus::channel::Channel;
use dbus_tree::{Access, Factory};

pub struct QemuDBus {
    con: Option<Connection>,
    vm_state: Arc<Mutex<Vec<u8>>>,
    thread: Option<thread::JoinHandle<Result<(), dbus::Error>>>,
    quit_thread: Arc<AtomicBool>,
}

impl QemuDBus {
    pub fn connect(path: &str, id: String) -> Result<Self, dbus::Error> {
        let mut con_chan = Channel::open_private(path)?;
        con_chan.register()?;

        let con: Connection = con_chan.into();

        // Do not care about replacing an existing service or being replaced: The only important
        // thing is that we get into the queue
        // (Therefore: allow replacement: true, replace: false, prevent queuing: false)
        match con.request_name("org.qemu.VMState1", true, false, false)? {
            RequestNameReply::PrimaryOwner | RequestNameReply::InQueue => (),
            RequestNameReply::Exists => {
                return Err(dbus::Error::new_failed(
                    "Failed to enter org.qemu.VMState1 DBus queue",
                ))
            }
            RequestNameReply::AlreadyOwner => {
                return Err(dbus::Error::new_failed(
                    "Invalid reply from DBus server (AlreadyOwner)",
                ))
            }
        }

        let f = Factory::new_sync::<()>();

        let vm_state = Arc::<Mutex<Vec<u8>>>::default();

        let id_property =
            f.property::<&str, _>("Id", ())
                .access(Access::Read)
                .on_get(move |iter, _| {
                    iter.append(&id);
                    Ok(())
                });

        let load_method = f.method("Load", (), {
            let vm_state = vm_state.clone();
            move |method_info| {
                let new_vm_state: &[u8] = method_info.msg.read1()?;
                let mret = method_info.msg.method_return();

                let mut vm_state = vm_state.lock().unwrap();
                *vm_state = new_vm_state.to_vec();

                Ok(vec![mret])
            }
        });

        let save_method = f.method("Save", (), {
            let vm_state = vm_state.clone();
            move |method_info| {
                let mret = method_info.msg.method_return();

                let vm_state = vm_state.lock().unwrap();
                let mret = mret.append1(&*vm_state);
                Ok(vec![mret])
            }
        });

        let interface = f
            .interface("org.qemu.VMState1", ())
            .add_p(id_property)
            .add_m(load_method)
            .add_m(save_method);

        let vmstate_object = f
            .object_path("/org/qemu/VMState1", ())
            .introspectable()
            .add(interface);

        let root_object = f.object_path("/", ()).introspectable();

        let tree = f.tree(()).add(vmstate_object).add(root_object);

        tree.start_receive_send(&con);

        Ok(QemuDBus {
            con: Some(con),
            vm_state,
            thread: None,
            quit_thread: Arc::new(false.into()),
        })
    }

    pub fn start(&mut self) -> Result<(), dbus::Error> {
        let con = self.con.take().ok_or_else(|| {
            dbus::Error::new_failed("Cannot call QemuDBus.start() more than once")
        })?;

        let thread = thread::Builder::new()
            .name(String::from("dbus-vmstate"))
            .spawn({
                let quit_thread = self.quit_thread.clone();
                move || {
                    while !quit_thread.load(Ordering::Relaxed) {
                        println!("loop");
                        if let Err(e) = con.process(Duration::from_millis(1000)) {
                            eprintln!("dbus-vmstate err: {}", e);
                            return Err(e);
                        }
                        println!("post");
                    }
                    Ok(())
                }
            })
            .map_err(|e| dbus::Error::new_failed(&e.to_string()))?;

        self.thread = Some(thread);

        Ok(())
    }

    pub fn quit(&mut self) -> Result<(), dbus::Error> {
        let thread = self
            .thread
            .take()
            .ok_or_else(|| dbus::Error::new_failed("No active DBus thread"))?;

        println!("joining thread");
        self.quit_thread.store(true, Ordering::Relaxed);
        thread.join().map_err(|e| {
            dbus::Error::new_failed(&format!("Joining the DBus thread failed: {:?}", e))
        })??;
        println!("thread joined");
        Ok(())
    }
}

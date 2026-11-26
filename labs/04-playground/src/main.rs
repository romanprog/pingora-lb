#![allow(unsafe_code)]

use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::io::{ErrorKind, Read};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, RawFd};
use std::pin::Pin;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};

// 1. Direct FFI to Linux kernel `poll(2)` syscall
#[repr(C)]
#[derive(Clone, Copy)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}
const POLLIN: i16 = 0x0001;

#[allow(unsafe_code)]
unsafe extern "C" {
    fn poll(fds: *mut PollFd, nfds: u64, timeout: i32) -> i32;
}

// ============================================================================
// 2. REAL WAKER & REACTOR HANDLE (Replaces global WAITING_FD and Waker::noop)
// ============================================================================

struct TaskWaker {
    task_id: usize,
    ready_queue: Arc<Mutex<VecDeque<usize>>>,
}

impl Wake for TaskWaker {
    fn wake(self: Arc<Self>) {
        // When kernel sees activity on an FD, `waker.wake()` pushes this task's ID
        // into `ready_queue` so the executor knows which state machine to poll next.
        self.ready_queue.lock().unwrap().push_back(self.task_id);
    }
}

type BoxFuture = Pin<Box<dyn Future<Output = ()>>>;

#[derive(Default)]
struct ReactorState {
    // Pairs of (socket_fd, task_waker) waiting for kernel POLLIN events:
    io_waiters: Vec<(RawFd, Waker)>,
    // Newly spawned tasks waiting to be assigned a `task_id`:
    spawned: Vec<BoxFuture>,
}

#[derive(Clone, Default)]
struct RuntimeHandle {
    state: Rc<RefCell<ReactorState>>,
}

impl RuntimeHandle {
    fn wait_for_pollin(&self, fd: RawFd, waker: Waker) {
        self.state.borrow_mut().io_waiters.push((fd, waker));
    }

    fn spawn(&self, fut: impl Future<Output = ()> + 'static) {
        // Pin the dynamically created state machine in the heap:
        self.state.borrow_mut().spawned.push(Box::pin(fut));
    }
}

// ============================================================================
// 3. LEAF FUTURES: Bind socket FD + current Task's `cx.waker()` on EAGAIN
// ============================================================================

struct AsyncAccept<'a> {
    listener: &'a TcpListener,
    rt: &'a RuntimeHandle,
}

impl<'a> Future for AsyncAccept<'a> {
    type Output = (TcpStream, SocketAddr);

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match self.listener.accept() {
            Ok((stream, addr)) => {
                stream.set_nonblocking(true).unwrap();
                Poll::Ready((stream, addr))
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                // Register listener FD along with THIS task's Waker:
                self.rt
                    .wait_for_pollin(self.listener.as_raw_fd(), cx.waker().clone());
                Poll::Pending
            }
            Err(e) => panic!("accept failed: {e}"),
        }
    }
}

struct AsyncRead<'a> {
    stream: &'a mut TcpStream,
    buf: &'a mut [u8],
    rt: &'a RuntimeHandle,
}

impl<'a> Future for AsyncRead<'a> {
    type Output = usize;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<usize> {
        let this = self.get_mut();
        match this.stream.read(this.buf) {
            Ok(n) => Poll::Ready(n),
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                // Register client socket FD along with THIS client task's Waker:
                this.rt
                    .wait_for_pollin(this.stream.as_raw_fd(), cx.waker().clone());
                Poll::Pending
            }
            Err(e) => panic!("read failed: {e}"),
        }
    }
}

// ============================================================================
// 4. ASYNC TASKS: Accept loop (Task #0) and per-client handler (Tasks #1..N)
// ============================================================================

async fn accept_loop(listener: TcpListener, rt: RuntimeHandle) {
    println!(
        "  [AcceptLoop] Listening on 127.0.0.1:8080 (fd={})...",
        listener.as_raw_fd()
    );

    loop {
        let (stream, addr) = AsyncAccept {
            listener: &listener,
            rt: &rt,
        }
        .await;

        println!(
            "  [AcceptLoop] Accepted client {addr} (fd={}) -> spawning client task",
            stream.as_raw_fd()
        );

        // Spawn an independent task for this client and immediately loop back to accept more!
        rt.spawn(handle_client(stream, addr, rt.clone()));
    }
}

async fn handle_client(mut stream: TcpStream, addr: SocketAddr, rt: RuntimeHandle) {
    let fd = stream.as_raw_fd();
    let mut buf = [0u8; 1024];

    loop {
        let n = AsyncRead {
            stream: &mut stream,
            buf: &mut buf,
            rt: &rt,
        }
        .await;

        if n == 0 {
            println!("  [Client {addr} | fd={fd}] Disconnected (EOF).");
            break;
        }

        let text = String::from_utf8_lossy(&buf[..n]);
        print!("  [Client {addr} | fd={fd}] Received {n} bytes: {text}");
    }
}

// ============================================================================
// 5. EXECUTOR + REACTOR EVENT LOOP
// ============================================================================

fn main() {
    let listener = TcpListener::bind("127.0.0.1:8080").unwrap();
    listener.set_nonblocking(true).unwrap();

    let rt = RuntimeHandle::default();
    let ready_queue: Arc<Mutex<VecDeque<usize>>> = Arc::new(Mutex::new(VecDeque::new()));
    let mut tasks: BTreeMap<usize, BoxFuture> = BTreeMap::new();
    let mut next_task_id: usize = 0;

    // Spawn Task #0 (the accept loop):
    rt.spawn(accept_loop(listener, rt.clone()));

    loop {
        // Step A: Register any newly spawned tasks and push their IDs into `ready_queue`
        for fut in rt.state.borrow_mut().spawned.drain(..) {
            let id = next_task_id;
            next_task_id += 1;
            tasks.insert(id, fut);
            ready_queue.lock().unwrap().push_back(id);
        }

        // Step B: Poll only the tasks whose IDs are in `ready_queue`
        while let Some(task_id) = ready_queue.lock().unwrap().pop_front() {
            if let Some(mut task) = tasks.remove(&task_id) {
                let waker = Waker::from(Arc::new(TaskWaker {
                    task_id,
                    ready_queue: Arc::clone(&ready_queue),
                }));
                let mut cx = Context::from_waker(&waker);

                println!(">>> [Executor] Polling task #{task_id}...");
                match task.as_mut().poll(&mut cx) {
                    Poll::Pending => {
                        // Still running (paused at .await) -> put back into active tasks
                        tasks.insert(task_id, task);
                    }
                    Poll::Ready(()) => {
                        // Completed -> do not re-insert; task & its socket drop right here!
                        println!(">>> [Executor] Task #{task_id} completed and dropped.");
                    }
                }
            }
        }

        // If `poll()` spawned new client tasks above, go back to Step A to poll them first:
        if !rt.state.borrow().spawned.is_empty() {
            continue;
        }

        // Step C: Build PollFd array for ALL waiting sockets and sleep in Linux kernel
        let mut poll_fds: Vec<PollFd> = rt
            .state
            .borrow()
            .io_waiters
            .iter()
            .map(|(fd, _)| PollFd {
                fd: *fd,
                events: POLLIN,
                revents: 0,
            })
            .collect();

        let watched_fds: Vec<RawFd> = poll_fds.iter().map(|p| p.fd).collect();
        println!(">>> [Reactor] Sleeping in kernel poll() watching FDs: {watched_fds:?}\n");

        #[allow(unsafe_code)]
        unsafe {
            poll(poll_fds.as_mut_ptr(), poll_fds.len() as u64, -1);
        }

        // Step D: Check which FDs woke up and call `waker.wake()` ONLY for those tasks
        let old_waiters: Vec<(RawFd, Waker)> =
            std::mem::take(&mut rt.state.borrow_mut().io_waiters);

        for (pfd, (fd, waker)) in poll_fds.into_iter().zip(old_waiters) {
            if pfd.revents != 0 {
                println!(">>> [Reactor] Event on fd={fd} -> calling waker.wake()!");
                waker.wake();
            } else {
                // No activity on this FD yet -> keep waiting on it
                rt.state.borrow_mut().io_waiters.push((fd, waker));
            }
        }
    }
}
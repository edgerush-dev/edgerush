//! An HTTP/1 try's TCP connect, carried on when the try lets go of it, so that an endpoint
//! whose connects hang is still set aside ([03 §6](../../docs/03-data-plane.md)).
//!
//! A try's clock includes its connect. Cut first — by its own clock, the request's, or its
//! client going — a connect inside the try's future went with it, and an endpoint whose
//! connects hang was never set aside: every try that drew it waited out its clock. So a
//! try connects through [`Connecting`], which, let go of before its connect ends and before
//! the try's own connect bound, hands the connect as it stands — the same future, never
//! begun again — to its worker's [`Watcher`], with the try's place and count at the endpoint
//! and the deadline the try gave it. The watcher sees it to that deadline: refused or out
//! of time sets the endpoint aside, and a connection made is closed.
//!
//! At most one connect is carried on for each destination on a worker, whether queued or
//! being watched: one is all setting it aside takes, and that is every worker's. Another let
//! go of meanwhile ends with its place, as before. So a destination whose connects hang is
//! set aside within the connect bound, while not every connect let go of is seen to its end:
//! an endpoint that fails now and then may not be. Each one carried on holds its place, so
//! the worker's places bound them all.
//!
//! A try that connects pays for none of this but a box for its connect, which is what lets
//! the connect move: the watcher's task, its timers and its queue are for the connects let
//! go of.

use super::Admitted;
use crate::descriptors::Descriptors;
use crate::unacked::Unacked;
use crate::unread::Unread;
use crate::upstream::destination::ReuseIdentity;
use crate::upstream::dial::{self, Counted, Receive, Resets, Unconnected};
use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use tokio::time::{Instant, Sleep};

/// A TCP connect, boxed so that it can move once begun.
type Connect = Pin<Box<dyn Future<Output = Result<Counted, Unconnected>>>>;

/// A worker's connects carried on for the tries that let go of them.
#[derive(Default)]
pub(super) struct Watcher {
    /// The destinations, by key, with a connect queued or watched.
    watched: RefCell<HashSet<u64>>,
    /// Handed over and not yet taken up by the task.
    queue: RefCell<Vec<Carried>>,
    /// The task that sees them through has been started.
    started: Cell<bool>,
    /// That task is there to take them: not yet ended with its worker.
    open: Cell<bool>,
    /// What wakes it.
    waker: RefCell<Option<Waker>>,
}

impl std::fmt::Debug for Watcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Watcher")
            .field("watched", &self.watched.borrow().len())
            .field("queued", &self.queue.borrow().len())
            .finish_non_exhaustive()
    }
}

impl Watcher {
    /// How many destinations have a connect queued or watched.
    #[cfg(test)]
    pub(super) fn watched(&self) -> usize {
        self.watched.borrow().len()
    }

    /// How many connects wait to be taken up.
    #[cfg(test)]
    pub(super) fn queued(&self) -> usize {
        self.queue.borrow().len()
    }

    /// Starts the task that sees connects through, once in the worker's life, from a try
    /// that is connecting: a place a task can be started from, which a try being dropped
    /// is not.
    fn start(self: &Rc<Self>) {
        if self.started.replace(true) {
            return;
        }
        self.open.set(true);
        // Made before the task, and moved into it: a task dropped before its first turn
        // still closes the watcher and lets go of what was queued.
        let closing = Closing(Rc::clone(self));
        let _detached = tokio::task::spawn_local(watch(Rc::clone(self), closing));
    }

    /// Takes over `connect`, let go of by a try: queued with what it holds, unless its
    /// destination already has one carried on, or the task has ended with its worker, and
    /// then dropped here, and all it holds with it. Never waits.
    fn adopt(
        self: &Rc<Self>,
        connect: Connect,
        identity: &Arc<ReuseIdentity>,
        deadline: Instant,
        admitted: Option<Admitted>,
    ) {
        if !self.open.get() {
            return;
        }
        let Some(registered) = Registered::of(self, identity.key()) else {
            return;
        };
        self.queue.borrow_mut().push(Carried {
            connect,
            identity: Arc::clone(identity),
            due: Box::pin(tokio::time::sleep_until(deadline)),
            _admitted: admitted,
            _registered: registered,
        });
        if let Some(waker) = self.waker.borrow_mut().take() {
            waker.wake();
        }
    }
}

/// A destination with a connect queued or watched, until this is dropped, with the connect.
struct Registered {
    watcher: Rc<Watcher>,
    key: u64,
}

impl Registered {
    /// The destination `key` registered, unless it already was.
    fn of(watcher: &Rc<Watcher>, key: u64) -> Option<Self> {
        watcher.watched.borrow_mut().insert(key).then(|| Self {
            watcher: Rc::clone(watcher),
            key,
        })
    }
}

impl Drop for Registered {
    fn drop(&mut self) {
        self.watcher.watched.borrow_mut().remove(&self.key);
    }
}

/// A connect carried on, with everything it holds: let go of when this is dropped.
struct Carried {
    connect: Connect,
    identity: Arc<ReuseIdentity>,
    /// The deadline its try gave it, its own timer only now that nobody else waits.
    due: Pin<Box<Sleep>>,
    _admitted: Option<Admitted>,
    _registered: Registered,
}

impl Carried {
    /// Whether it has ended, and if so what it came to, settled: refused or out of time
    /// sets its endpoint aside; a connection made is closed.
    fn poll_ended(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let ended = match self.connect.as_mut().poll(cx) {
            Poll::Ready(connected) => connected,
            Poll::Pending => match self.due.as_mut().poll(cx) {
                Poll::Ready(()) => Err(out_of_time()),
                Poll::Pending => return Poll::Pending,
            },
        };
        settle(&self.identity, ended);
        Poll::Ready(())
    }
}

/// A connect that ran out of its time.
fn out_of_time() -> Unconnected {
    Unconnected::Endpoint(std::io::ErrorKind::TimedOut.into())
}

/// What a connect nobody waits for came to: refused or out of time sets its endpoint
/// aside, as the try's would have; a connection made is closed.
fn settle(identity: &ReuseIdentity, ended: Result<Counted, Unconnected>) {
    if let Err(unconnected) = ended
        && let Some(why) = unconnected.aside()
    {
        identity.set_aside(why);
    }
}

/// Marks the watcher closed when its task ends, with its worker, and lets go of what was
/// still queued.
struct Closing(Rc<Watcher>);

impl Drop for Closing {
    fn drop(&mut self) {
        self.0.open.set(false);
        let queued = std::mem::take(&mut *self.0.queue.borrow_mut());
        drop(queued);
    }
}

/// Sees every connect handed over through to its end, each polled on every turn so that
/// none waits on another. Ends only with its worker.
async fn watch(watcher: Rc<Watcher>, closing: Closing) {
    let _closing = closing;
    let mut watching: Vec<Carried> = Vec::new();
    poll_fn(|cx| {
        watching.append(&mut watcher.queue.borrow_mut());
        watching.retain_mut(|carried| carried.poll_ended(cx).is_pending());
        *watcher.waker.borrow_mut() = Some(cx.waker().clone());
        Poll::<()>::Pending
    })
    .await;
}

/// A try's TCP connect to `identity`, made in the try's own future, and handed to
/// `watcher` with the try's place if the try lets go of it before it ends and before
/// `deadline` ([module docs](self)). The try's own bound on it is the try's to keep.
pub(super) struct Connecting<'a> {
    connect: Option<Connect>,
    identity: &'a Arc<ReuseIdentity>,
    deadline: Instant,
    admitted: &'a mut Option<Admitted>,
    watcher: &'a Rc<Watcher>,
}

impl<'a> Connecting<'a> {
    /// The connect begun, by `deadline`, for a try whose place is in `admitted`, its socket
    /// counted against the worker's `files`, what it is handed charged in `unacked`, what
    /// the kernel holds unread for it in `unread`, and its reset, if it is, in `resets`.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        identity: &'a Arc<ReuseIdentity>,
        deadline: Instant,
        admitted: &'a mut Option<Admitted>,
        watcher: &'a Rc<Watcher>,
        files: &Rc<Descriptors>,
        unacked: &Rc<Unacked>,
        unread: &Rc<Unread>,
        resets: &Resets,
    ) -> Self {
        watcher.start();
        let (address, upstream) = (identity.address(), identity.slot());
        let (files, unacked, resets) = (Rc::clone(files), Rc::clone(unacked), resets.clone());
        let receiving = unread.upstream();
        Self {
            connect: Some(Box::pin(async move {
                dial::connect_counted(
                    address,
                    Receive::Held,
                    &files,
                    &unacked,
                    receiving,
                    &resets,
                    upstream,
                )
                .await
            })),
            identity,
            deadline,
            admitted,
            watcher,
        }
    }
}

impl Future for Connecting<'_> {
    type Output = Result<Counted, Unconnected>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let Some(connect) = this.connect.as_mut() else {
            return Poll::Pending;
        };
        let connected = std::task::ready!(connect.as_mut().poll(cx));
        this.connect = None;
        Poll::Ready(connected)
    }
}

impl Drop for Connecting<'_> {
    fn drop(&mut self) {
        let Some(mut connect) = self.connect.take() else {
            return;
        };
        // Let go of past its bound: settled here as the try's own timeout would have
        // settled it, the connect looked at first and then the clock. A try dropped for
        // its client's reset need not have polled that timeout.
        if Instant::now() >= self.deadline {
            let mut cx = Context::from_waker(Waker::noop());
            let ended = match connect.as_mut().poll(&mut cx) {
                Poll::Ready(connected) => connected,
                Poll::Pending => Err(out_of_time()),
            };
            settle(self.identity, ended);
            return;
        }
        // The watcher only sees the connect to its end: no request goes on it, so the try's
        // slot in its endpoint's shared count is given back now (25 §6). The place and the
        // worker's own count go with the connect, as the load it still is.
        let mut admitted = self.admitted.take();
        if let Some(admitted) = &mut admitted {
            admitted.unprotect();
        }
        self.watcher
            .adopt(connect, self.identity, self.deadline, admitted);
    }
}

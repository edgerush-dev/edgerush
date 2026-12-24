//! What bounds the hash tables of a data plane's keys, local mode's and the asynchronous
//! mode's alike: they count toward its key cap (06 §8), and those that never shrank came to
//! pass it alone, so that every key was evicted at every look, for good.

use edgerush_memory::mimalloc::table;
use hashbrown::HashTable;

/// The tables of all the workers' handles may take one part in this many of the cap: past it,
/// workers let go of handles, live ones too, a part at a time as they prune. A handle only
/// saves finding its key in the registry, so letting go of it loses no count, where evicting a
/// key to make room for handles does: with a key's handles in 32 workers' tables, they take
/// several times what the key does.
pub(crate) const HANDLES_SHARE: u64 = 4;

/// A table whose items fill at most one in this many of its slots shrinks.
const SPARSE: usize = 4;

/// The room a table shrinks to, in times the items it holds: enough that it neither grows
/// again at the next few to come nor shrinks again at the next few to go.
const ROOM_KEPT: usize = 2;

/// Shrinks `held`, its items placed by `hash`, if it is sparse, an empty one to nothing: the
/// bytes given back, as mimalloc allocates them. Taken as items go.
pub(crate) fn shrink<T>(held: &mut HashTable<T>, hash: impl Fn(&T) -> u64) -> u64 {
    let size = held.allocation_size();
    // Its slots, each an item's place and a byte of its hash: `capacity` leaves out those that
    // items gone still mark, many just after a full table lets most of its items go.
    let slots = size / (size_of::<T>() + 1);
    if held.len() * SPARSE > slots {
        return 0;
    }
    held.shrink_to(held.len() * ROOM_KEPT, hash);
    // Shrinking never grows a table: never more than it was.
    table(size) - table(held.allocation_size())
}

//! The sessions of a `udp` listener that have had no answer, the one longest quiet first
//! ([24 §3](../../../../docs/24-udp-proxying.md)): which one a new client that finds no
//! room is given the place of.
//!
//! A list linked through the places of a vector, so that a session is added, moved to the
//! back as its client is heard from, and taken out as it is answered or ends, each in the
//! same few steps however many there are: a flood of new clients is when it is asked, and
//! a search of the sessions for each would be the flood's to pay for with ours.

/// Where in the order something is, until it is removed.
pub(super) type Place = u32;

#[derive(Debug)]
struct Node<T> {
    /// None once removed, until the place is given out again.
    value: Option<T>,
    before: Option<Place>,
    after: Option<Place>,
}

/// Values in the order they were last heard from.
#[derive(Debug)]
pub(super) struct Order<T> {
    nodes: Vec<Node<T>>,
    free: Vec<Place>,
    first: Option<Place>,
    last: Option<Place>,
}

impl<T> Default for Order<T> {
    fn default() -> Self {
        Self {
            nodes: Vec::new(),
            free: Vec::new(),
            first: None,
            last: None,
        }
    }
}

impl<T: Copy> Order<T> {
    /// Adds `value` at the back: its place, to move and remove it by. None, and it is not
    /// added, where there are more than a place can count, which no worker's room reaches.
    pub(super) fn add(&mut self, value: T) -> Option<Place> {
        let place = match self.free.pop() {
            Some(place) => place,
            None => {
                let place = Place::try_from(self.nodes.len()).ok()?;
                self.nodes.push(Node {
                    value: None,
                    before: None,
                    after: None,
                });
                place
            }
        };
        if let Some(node) = self.node(place) {
            node.value = Some(value);
        }
        self.link_last(place);
        Some(place)
    }

    /// What is at `place` was heard from: it goes to the back.
    pub(super) fn heard(&mut self, place: Place) {
        if self.last != Some(place) {
            self.unlink(place);
            self.link_last(place);
        }
    }

    /// Takes out what is at `place`, which is given out again.
    pub(super) fn remove(&mut self, place: Place) {
        self.unlink(place);
        if let Some(node) = self.node(place) {
            node.value = None;
            self.free.push(place);
        }
    }

    /// The one longest unheard from.
    pub(super) fn first(&self) -> Option<T> {
        self.nodes.get(at(self.first?))?.value
    }

    fn node(&mut self, place: Place) -> Option<&mut Node<T>> {
        self.nodes.get_mut(at(place))
    }

    fn link_last(&mut self, place: Place) {
        let before = self.last.replace(place);
        if let Some(node) = self.node(place) {
            node.before = before;
            node.after = None;
        }
        match before.and_then(|before| self.node(before)) {
            Some(before) => before.after = Some(place),
            None => self.first = Some(place),
        }
    }

    fn unlink(&mut self, place: Place) {
        let Some(node) = self.node(place) else {
            return;
        };
        let (before, after) = (node.before.take(), node.after.take());
        match before.and_then(|before| self.node(before)) {
            Some(before) => before.after = after,
            None => self.first = after,
        }
        match after.and_then(|after| self.node(after)) {
            Some(after) => after.before = before,
            None => self.last = before,
        }
    }

    /// Every one, from the longest unheard from.
    #[cfg(test)]
    pub(super) fn all(&self) -> Vec<T> {
        let mut all = Vec::new();
        let mut next = self.first;
        while let Some(node) = next.and_then(|place| self.nodes.get(at(place))) {
            all.extend(node.value);
            next = node.after;
        }
        all
    }
}

/// `place` as an index: a `u32` fits every target this builds for.
fn at(place: Place) -> usize {
    usize::try_from(place).unwrap_or(usize::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        /// Whatever is added, heard from and removed, the order is that of a plain list,
        /// and a place given up is used again before another is made.
        #[test]
        fn the_order_is_that_of_a_plain_list(
            ops in prop::collection::vec((0_u8..3, any::<prop::sample::Index>()), 0..200),
        ) {
            let mut order = Order::default();
            let mut model: Vec<(Place, usize)> = Vec::new();
            let mut most = 0;
            for (value, (op, which)) in ops.into_iter().enumerate() {
                match op {
                    0 => model.push((order.add(value).unwrap(), value)),
                    _ if model.is_empty() => {}
                    1 => {
                        let heard = model.remove(which.index(model.len()));
                        order.heard(heard.0);
                        model.push(heard);
                    }
                    _ => {
                        let (place, _) = model.remove(which.index(model.len()));
                        order.remove(place);
                    }
                }
                most = most.max(model.len());
                let expected: Vec<usize> = model.iter().map(|(_, value)| *value).collect();
                prop_assert_eq!(order.first(), expected.first().copied());
                prop_assert_eq!(order.all(), expected);
                prop_assert_eq!(order.nodes.len(), most);
            }
        }
    }
}

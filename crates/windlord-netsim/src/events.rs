use std::cmp::Reverse;
use std::collections::BinaryHeap;

use windlord::proto::Endpoint;

type Delivery = Reverse<(u64, u64, Vec<u8>)>;

#[derive(Default)]
pub(crate) struct Events {
    packets: BinaryHeap<Delivery>,
    serial: u64,
}

impl Events {
    pub fn schedule(&mut self, deadline: u64, packet: &[u8]) {
        self.packets
            .push(Reverse((deadline, self.serial, packet.to_vec())));
        self.serial += 1;
    }

    pub fn drain(&mut self, now: u64, ready: &mut Vec<Vec<u8>>) {
        while self.packets.peek().is_some_and(|p| p.0.0 <= now) {
            if let Some(Reverse((_, _, packet))) = self.packets.pop() {
                ready.push(packet);
            }
        }
    }

    pub fn next(&self, ep: &Endpoint, limit: u64) -> u64 {
        let delivery = self.packets.peek().map_or(limit, |p| p.0.0);
        limit.min(delivery).min(ep.next_deadline().unwrap_or(limit))
    }
}

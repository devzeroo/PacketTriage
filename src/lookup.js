/* ---------- lists that several detections ask for ----------
     Each one is made once, when the first detection asks, and answers by key. Reading all the conversations again for
     every finding made the time grow with the square of the capture. The order inside each list is that of the capture. */
function lookups(C, tcp, hev, byService) {
  const once = (make) => {
    let made;
    return () => made || (made = make());
  };
  const NONE = [];
  const listBy = (items, keysOf) =>
    once(() => {
      const lists = new Map();
      for (const item of items) {
        for (const key of keysOf(item)) {
          const list = lists.get(key);
          if (list) list.push(item);
          else lists.set(key, [item]);
        }
      }
      return lists;
    });
  const isOpen = (c) => c.saT !== undefined;
  const ends = (c) => (c.a === c.b ? [c.a] : [c.a, c.b]);
  const opened = listBy(tcp, (c) => (isOpen(c) ? [byService(c)] : NONE));
  const openedFrom = listBy(tcp, (c) => (isOpen(c) ? [c.a] : NONE));
  const from = listBy(C, (c) => [c.a]);
  const toward = listBy(C, (c) => (c.proto === 'ARP' ? NONE : [c.b]));
  const arp = listBy(C, (c) => (c.proto === 'ARP' ? ends(c) : NONE));
  const replies = listBy(hev, (h) => [h[0].id + '|' + h[1]]);
  const get = (lists, key) => lists().get(key) || NONE;
  return {
    opened: (service) => get(opened, service), // TCP connections that were accepted, by service
    openedFrom: (ip) => get(openedFrom, ip), // and by the machine that opened them
    from: (ip) => get(from, ip), // every conversation that a machine began
    toward: (ip) => get(toward, ip), // and that went to it, except ARP
    arp: (ip) => get(arp, ip), // ARP about an address
    arpOfAll: (ips) => [...new Set(ips.flatMap((ip) => get(arp, ip)))].sort((x, y) => x.id - y.id),
    reply: (c, i) => get(replies, c.id + '|' + i)[0], // the HTTP reply that is in packet i of a conversation
  };
}

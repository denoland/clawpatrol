import Foundation

/// Runs the blocking part of a tunnel flow's setup (DNS resolution and the
/// gVisor connect) off the Network Extension flow-handling queue.
///
/// `handleNewFlow` and the `flow.open` completion handler run on a serial
/// queue. Calling `wg_netstack_resolve` / `wg_netstack_tcp_connect` there
/// blocks that queue for one tunnel round trip per flow: N concurrent new
/// flows take N round trips, and already-open flows' readData / write
/// callbacks wait behind the connect chain. Give each setup its own thread,
/// for the same reason pumpTCP's recv loop bypasses the bounded GCD pool.
enum FlowSetup {
    static func run(name: String, _ work: @escaping () -> Void) {
        let thread = Thread(block: work)
        thread.stackSize = 256 * 1024
        thread.qualityOfService = .userInitiated
        thread.name = name
        thread.start()
    }
}

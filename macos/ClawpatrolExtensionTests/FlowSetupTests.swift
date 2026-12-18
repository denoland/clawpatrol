import Foundation
import XCTest

final class FlowSetupTests: XCTestCase {
    /// Regression: per-flow setup used to run synchronously on the Network
    /// Extension flow queue, so N new flows serialized into N tunnel round
    /// trips. Every setup must be able to block independently of the others.
    func testBlockingSetupsRunConcurrently() {
        let count = 8
        let entered = DispatchSemaphore(value: 0)
        let release = DispatchSemaphore(value: 0)
        let finished = DispatchSemaphore(value: 0)
        let lock = NSLock()
        var enteredCount = 0

        for i in 0..<count {
            FlowSetup.run(name: "test.setup.\(i)") {
                lock.lock()
                enteredCount += 1
                lock.unlock()
                entered.signal()
                // Stay blocked until every setup has entered. A serial
                // dispatcher never reaches `count` here and the wait below
                // times out instead.
                release.wait()
                finished.signal()
            }
        }

        for _ in 0..<count {
            XCTAssertEqual(entered.wait(timeout: .now() + 5), .success,
                           "blocking flow setups did not run concurrently")
        }
        lock.lock()
        XCTAssertEqual(enteredCount, count)
        lock.unlock()
        for _ in 0..<count { release.signal() }
        for _ in 0..<count { finished.wait() }
    }
}

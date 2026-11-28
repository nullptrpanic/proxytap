import Darwin
import Foundation
import NetworkExtension
import OSLog

/// Raises the soft `RLIMIT_NOFILE` above macOS `launchd`'s default 256-FD limit so system-wide
/// transparent TCP interception never hits `EMFILE (Too many open files)` under browser fan-out.
private func raiseNofileLimit() {
    let logger = Logger(subsystem: "com.nullptrpanic.proxytap.extension", category: "bootstrap")
    let target: rlim_t = 65_536

    var rl = rlimit(rlim_cur: 0, rlim_max: 0)
    guard getrlimit(RLIMIT_NOFILE, &rl) == 0 else {
        logger.warning("getrlimit(RLIMIT_NOFILE) failed (errno=\(errno))")
        return
    }
    let before = rl.rlim_cur
    if before >= target {
        logger.info("RLIMIT_NOFILE already \(before)")
        return
    }

    var maxPerProc: Int32 = 0
    var size = MemoryLayout<Int32>.size
    let kernelCap: rlim_t
    if sysctlbyname("kern.maxfilesperproc", &maxPerProc, &size, nil, 0) == 0, maxPerProc > 0 {
        kernelCap = rlim_t(maxPerProc)
    } else {
        kernelCap = 10_240
    }

    let rlimInfinity: rlim_t = 0x7fff_ffff_ffff_ffff
    let hardCap = rl.rlim_max == rlimInfinity ? kernelCap : min(rl.rlim_max, kernelCap)
    for candidate in [min(target, hardCap), 16_384, 10_240, 4_096] {
        let desired = min(candidate, hardCap)
        if desired <= before { continue }
        var next = rlimit(rlim_cur: desired, rlim_max: rl.rlim_max)
        if setrlimit(RLIMIT_NOFILE, &next) == 0 {
            logger.info("raised RLIMIT_NOFILE from \(before) to \(desired)")
            return
        }
    }

    logger.warning("failed to raise RLIMIT_NOFILE above \(before) (errno=\(errno))")
}

autoreleasepool {
    raiseNofileLimit()
    NEProvider.startSystemExtensionMode()
}

dispatchMain()

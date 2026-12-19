// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "PageProbe",
    platforms: [.iOS(.v18)],
    products: [.library(name: "PageProbe", targets: ["PageProbe"])],
    targets: [
        .target(name: "ProbeCore"),
        .target(name: "PageProbe", dependencies: ["ProbeCore"]),
        .testTarget(name: "PageProbeTests", dependencies: ["PageProbe"])
    ]
)

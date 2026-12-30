// swift-tools-version:6.0
// The manifest is at the repository root because Swift Package Manager requires it there.
import PackageDescription

let package = Package(
    name: "WhydahPQCVerify",
    // ML-DSA comes from Apple's CryptoKit, which has it from version 26.
    platforms: [.iOS("26.0"), .macOS("26.0")],
    products: [.library(name: "WhydahPQCVerify", targets: ["WhydahPQCVerify"])],
    dependencies: [.package(url: "https://github.com/apple/swift-crypto.git", "4.0.0"..<"4.5.2")],
    targets: [
        .target(
            name: "WhydahPQCVerify",
            dependencies: [
                .product(name: "Crypto", package: "swift-crypto"),
                .product(name: "CryptoExtras", package: "swift-crypto"),
            ],
            path: "swift/Sources/WhydahPQCVerify"),
        .testTarget(
            name: "WhydahPQCVerifyTests", dependencies: ["WhydahPQCVerify"],
            path: "swift/Tests/WhydahPQCVerifyTests"),
    ])

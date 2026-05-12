// swift-tools-version: 6.0
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

import PackageDescription

let package = Package(
    name: "swift-bearer",
    platforms: [.macOS(.v14)],
    products: [
        .library(name: "Bearer", targets: ["Bearer"])
    ],
    dependencies: [
        .package(url: "https://github.com/swiftlang/swift-docc-plugin.git", from: "1.4.0")
    ],
    targets: [
        .target(name: "Bearer"),
        .testTarget(
            name: "BearerTests",
            dependencies: ["Bearer"]
        )
    ]
)

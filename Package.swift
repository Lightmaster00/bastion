// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "Bastion",
    platforms: [.macOS(.v14)],
    targets: [
        .executableTarget(
            name: "Bastion",
            path: "Sources/Bastion",
            linkerSettings: [
                .linkedFramework("ServiceManagement"),
                .linkedFramework("Security"),
                .linkedFramework("UserNotifications"),
            ]
        ),
        .testTarget(
            name: "BastionTests",
            dependencies: ["Bastion"],
            path: "Tests/BastionTests"
        ),
    ]
)

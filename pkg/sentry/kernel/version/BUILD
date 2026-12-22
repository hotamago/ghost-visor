load("//tools:defs.bzl", "go_library", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "version",
    srcs = [
        "version.go",
    ],
    visibility = ["//pkg/sentry:internal"],
)

go_test(
    name = "version_test",
    size = "small",
    srcs = ["version_test.go"],
    embed = [":version"],
)
